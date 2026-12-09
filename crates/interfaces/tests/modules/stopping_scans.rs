use std::cell::Cell;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use debar_image::{
    ByteSet, Category, EngineAlert, Image, ImageBuilder, Indicator, KindDescription, MagicTable,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_interfaces::{EffectiveSettings, GivenSettings, Provenance, file_result, json_line};
use debar_platform::input::InputError;
use debar_platform::threads::ThreadCount;
use debar_scan::{
    Limit, ObjectBytes, ProcessSpill, ScanReport, ScanSettings, ScanStop, SpillOfTheProcess,
    StopReason, Unobserved, scan, scan_unless_stopped,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;

pub const WORK_AFTER_A_STOP: u64 = 131_072;
pub const EARLY: &str = "Test.Early";
pub const AT_THE_END: &str = "Test.AtTheEnd";
pub const SCAN_TIME_ALERT: &str = "Test.ScanTimeExceeded";
pub const NEVER: u64 = u64::MAX;

const RAW: SignatureGroup = SignatureGroup(0);
const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b, 0x08];
const EARLY_MARK: &[u8] = b"EARLY-MARK\n";
const END_MARK: &[u8] = b"MEMBER-END-MARK\n";
const LINES_OF_A_LARGE_FILE: u32 = 100_000;
const LINES_OF_A_SMALL_FILE: u32 = 1_000;

pub fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
    });
    builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
    for kind in [ObjectKind::Gzip, ObjectKind::Text, ObjectKind::BinaryData] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    for (name, body) in [(EARLY, EARLY_MARK), (AT_THE_END, END_MARK)] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RAW,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(body),
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    builder
        .name_engine_alert(
            EngineAlert::ScanTimeLimitExceeded,
            SCAN_TIME_ALERT,
            Indicator::Strong,
        )
        .unwrap();
    builder.finish().unwrap()
}

fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn lines(count: u32) -> Vec<u8> {
    let mut contents = Vec::new();
    for line in 0..count {
        contents.extend_from_slice(format!("line {line} of the content\n").as_bytes());
    }
    contents
}

pub fn clean_file() -> Vec<u8> {
    lines(LINES_OF_A_SMALL_FILE)
}

pub fn detected_file() -> Vec<u8> {
    [EARLY_MARK, &lines(LINES_OF_A_LARGE_FILE)[..], END_MARK].concat()
}

pub fn compressed_file() -> Vec<u8> {
    let contents = [&lines(LINES_OF_A_LARGE_FILE)[..], END_MARK].concat();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&contents).unwrap();
    encoder.finish().unwrap()
}

pub fn settings(given: &[(&str, &str)]) -> ScanSettings<'static> {
    let command_line = [("matching.every-match", "true")]
        .iter()
        .chain(given)
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    })
    .unwrap()
    .scan_settings();
    ScanSettings {
        alert_on_limits: true,
        spill: SpillOfTheProcess(room_for_one_scans_spill()),
        ..settings
    }
}

fn room_for_one_scans_spill() -> &'static Arc<ProcessSpill> {
    static SPILL: OnceLock<Arc<ProcessSpill>> = OnceLock::new();
    SPILL
        .get_or_init(|| ProcessSpill::in_directory(Path::new("/tmp"), ThreadCount::new(1).unwrap()))
}

struct StoppingAtRead<'b> {
    bytes: &'b [u8],
    stop: ScanStop,
    reason: StopReason,
    at_read: u64,
    reads: Cell<u64>,
}

impl ObjectBytes for StoppingAtRead<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let read = self.reads.get() + 1;
        self.reads.set(read);
        if read == self.at_read {
            self.stop.request(self.reason);
        }
        self.bytes.read_at(offset, into)
    }
}

pub struct Scanned {
    pub report: ScanReport,
    pub reads: u64,
}

impl Scanned {
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .report
            .reported
            .iter()
            .map(|reported| reported.name.clone())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    pub fn names_the_scan_time(&self) -> bool {
        self.report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::ScanTime)
            || self.names().iter().any(|name| name == SCAN_TIME_ALERT)
    }

    pub fn summary(&self) -> String {
        format!(
            "{:?} {:?} {:?} {:?} {}",
            self.report.verdict,
            self.names(),
            self.report.limits,
            self.report.completion,
            self.report.work_spent
        )
    }

    pub fn native_line(self) -> Value {
        let result = file_result(PathBuf::from("scanned"), self.report);
        let provenance = Provenance {
            image: String::new(),
            settings: String::new(),
        };
        serde_json::from_str(&json_line(&result, &provenance)).unwrap()
    }
}

pub fn unstopped(image: &Image<'_>, object: &[u8], given: &[(&str, &str)]) -> Scanned {
    let bytes = counting(object, ScanStop::new(), StopReason::ShuttingDown, NEVER);
    let report = scan(image, &bytes, &settings(given), &mut Unobserved);
    Scanned {
        report,
        reads: bytes.reads.get(),
    }
}

pub fn stopped_at(
    image: &Image<'_>,
    object: &[u8],
    given: &[(&str, &str)],
    stop: &ScanStop,
    at: (u64, StopReason),
) -> Scanned {
    let (at_read, reason) = at;
    let bytes = counting(object, stop.clone(), reason, at_read);
    let report = scan_unless_stopped(image, &bytes, &settings(given), stop, &mut Unobserved);
    Scanned {
        report,
        reads: bytes.reads.get(),
    }
}

fn counting(object: &[u8], stop: ScanStop, reason: StopReason, at_read: u64) -> StoppingAtRead<'_> {
    StoppingAtRead {
        bytes: object,
        stop,
        reason,
        at_read,
        reads: Cell::new(0),
    }
}
