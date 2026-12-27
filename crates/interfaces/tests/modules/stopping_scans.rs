use std::cell::Cell;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use debar::confinement::ConfinementInForce;
use debar::for_the_crates_own_tests::file_result;
use debar::{EffectiveSettings, GivenSettings, Provenance, json_line};
use debar_image::{
    Argument, ArgumentRange, ByteSet, Category, ContentSubsignature, EngineAlert, Expression,
    ExpressionAnchoring, ExpressionForm, ExpressionMatches, HookRules, HostCall, Image,
    ImageBuilder, Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature,
    MagicTable, MaskedByte, NameClasses, ObjectKind, Operand, OwnBytes, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, PointerNumbering, ProgramBody, ProgramFunction,
    ProgramGlobals, ProgramInstruction, ProgramKind, ProgramRules, RecognitionRank,
    RegularExpressionSubsignature, SectionRecord, SignatureGroup, SignatureProgram, Subsignature,
    TypingRules, Width, WithItsOptionsSwitchedOff, X86InstructionRecord,
};
use debar_platform::input::InputError;
use debar_platform::threads::ThreadCount;
use debar_scan::{
    FinishedObject, Limit, ObjectBytes, ObjectObserver, ProcessSpill, ScanReport, ScanSettings,
    ScanStop, SpillOfTheProcess, StopReason, scan, scan_unless_stopped,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;

pub const WORK_AFTER_A_STOP: u64 = 135_168;
pub const EARLY: &str = "Test.Early";
pub const AT_THE_END: &str = "Test.AtTheEnd";
pub const SCAN_TIME_ALERT: &str = "Test.ScanTimeExceeded";
pub const NEVER: u64 = u64::MAX;

const RAW: SignatureGroup = SignatureGroup(0);
const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b, 0x08];
const EARLY_MARK: &[u8] = b"EARLY-MARK\n";
const END_MARK: &[u8] = b"MEMBER-END-MARK\n";
const ENDLESS_PROGRAM_MARK: &[u8] = b"ENDLESS-PROGRAM-MARK\n";
const EXPRESSION_MARK: &[u8] = b"EXPRESSION-MARK\n";
const EXPRESSION_NEVER_FOUND: &str = "NEVER-[0-9]+-FOUND";
const EVERYWHERE_MARK: &[u8] = b"EVERYWHERE-MARK\n";
const EXPRESSION_FOUND_EVERYWHERE: &str = "ab";
const LONG_MATCH_MARK: &[u8] = b"LONG-MATCH-MARK\n";
const EXPRESSION_FOUND_LONG: &str = "LONG-[.]*-END";
const BYTES_OF_AN_OBJECT_HELD_WHOLE_FAR_PAST_A_STEP: usize = 80 << 20;
pub const WHOLE_OBJECT_BYTES_HOLDING_IT: [(&str, &str); 1] =
    [("memory.whole-object-bytes", "unbounded")];
pub const WHOLE_OBJECT_BYTES_HOLDING_MOST_PAGES: [(&str, &str); 1] =
    [("memory.whole-object-bytes", "64MiB")];
const LINES_OF_A_LARGE_FILE: u32 = 100_000;
const LINES_OF_A_SMALL_FILE: u32 = 1_000;
const LINES_OF_A_FILE_TOO_SHORT_FOR_A_DISK: u32 = 8;

pub fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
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
    add_a_program_reading_its_first_byte_forever(&mut builder);
    add_the_expressions_searching_whole_objects(&mut builder);
    builder
        .name_engine_alert(
            EngineAlert::ScanTimeLimitExceeded,
            SCAN_TIME_ALERT,
            Indicator::Strong,
        )
        .unwrap();
    builder.finish().unwrap()
}

fn add_a_program_reading_its_first_byte_forever(builder: &mut ImageBuilder) {
    builder.set_program_rules(ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: 7,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    });
    let program = builder
        .add_signature_program(SignatureProgram {
            identifier: "endless.cbc".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: Some(ProgramBody {
                globals: ProgramGlobals {
                    length: 0,
                    spans: Vec::new(),
                },
                functions: vec![ProgramFunction {
                    frame_bytes: 24,
                    constants_at: 16,
                    constants: vec![0],
                    instructions: vec![
                        ProgramInstruction::Host {
                            call: HostCall::ObjectByteAt,
                            width: Width::Word,
                            destination: 0,
                            arguments: ArgumentRange { first: 0, count: 1 },
                        },
                        ProgramInstruction::Jump { to: 0 },
                    ],
                    arguments: vec![Argument {
                        value: Operand::Frame(16),
                        width: Width::Word,
                        to: 0,
                    }],
                }],
            }),
        })
        .unwrap();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::RunProgram(program),
            group: RAW,
            category: Category::Malware,
            name: "Test.EndlessTrigger",
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[Subsignature::Content(ContentSubsignature {
                in_either_case: false,
                placement: Placement::Anywhere,
                patterns: vec![exact(ENDLESS_PROGRAM_MARK)],
            })],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
}

fn add_the_expressions_searching_whole_objects(builder: &mut ImageBuilder) {
    for (name, mark, pattern, matches) in [
        (
            "Test.ExpressionNeverFound",
            EXPRESSION_MARK,
            EXPRESSION_NEVER_FOUND,
            ExpressionMatches::First,
        ),
        (
            "Test.ExpressionFoundEverywhere",
            EVERYWHERE_MARK,
            EXPRESSION_FOUND_EVERYWHERE,
            ExpressionMatches::EveryOneNotOverlapping,
        ),
        (
            "Test.ExpressionFoundLong",
            LONG_MATCH_MARK,
            EXPRESSION_FOUND_LONG,
            ExpressionMatches::First,
        ),
    ] {
        add_an_expression_after_its_mark(builder, name, mark, pattern, matches);
    }
}

fn add_an_expression_after_its_mark(
    builder: &mut ImageBuilder,
    name: &'static str,
    mark: &[u8],
    pattern: &str,
    matches: ExpressionMatches,
) {
    let expression = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(pattern)
        .unwrap();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: RAW,
            category: Category::Malware,
            name,
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 1,
                count: None,
            },
            subsignatures: &[
                Subsignature::Content(ContentSubsignature {
                    in_either_case: false,
                    placement: Placement::Anywhere,
                    patterns: vec![exact(mark)],
                }),
                Subsignature::RegularExpression(RegularExpressionSubsignature {
                    trigger: Some(Expression::Subsignature {
                        index: 0,
                        count: None,
                    }),
                    placement: Placement::Anywhere,
                    expression: ExpressionForm::Linear(expression),
                    anchoring: ExpressionAnchoring::AtAnUnshiftedPlacement,
                    matches,
                    bounded_by_shift: false,
                    with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
                }),
            ],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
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

pub fn file_running_an_endless_program() -> Vec<u8> {
    [
        &lines(LINES_OF_A_FILE_TOO_SHORT_FOR_A_DISK)[..],
        ENDLESS_PROGRAM_MARK,
    ]
    .concat()
}

pub fn file_searched_whole_by_an_expression_never_found() -> Vec<u8> {
    let mut contents = EXPRESSION_MARK.to_vec();
    contents.resize(BYTES_OF_AN_OBJECT_HELD_WHOLE_FAR_PAST_A_STEP, b'.');
    contents
}

pub fn file_searched_whole_by_an_expression_found_everywhere() -> Vec<u8> {
    let mut contents = EVERYWHERE_MARK.to_vec();
    while contents.len() < BYTES_OF_AN_OBJECT_HELD_WHOLE_FAR_PAST_A_STEP {
        contents.extend_from_slice(b"ab");
    }
    contents
}

pub fn file_searched_whole_by_an_expression_found_long() -> Vec<u8> {
    let mut contents = LONG_MATCH_MARK.to_vec();
    contents.extend_from_slice(b"LONG-");
    contents.resize(BYTES_OF_AN_OBJECT_HELD_WHOLE_FAR_PAST_A_STEP - 4, b'.');
    contents.extend_from_slice(b"-END");
    contents
}

pub fn compressed_file() -> Vec<u8> {
    let contents = [&lines(LINES_OF_A_LARGE_FILE)[..], END_MARK].concat();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&contents).unwrap();
    encoder.finish().unwrap()
}

pub struct Scanning<'i> {
    image: &'i Image<'i>,
    spill: Arc<ProcessSpill>,
}

impl<'i> Scanning<'i> {
    pub fn with_room_for_one_scans_spill(image: &'i Image<'i>) -> Self {
        Self {
            image,
            spill: ProcessSpill::in_directory(Path::new("/tmp"), ThreadCount::new(1).unwrap()),
        }
    }

    pub fn unstopped(&self, object: &[u8], given: &[(&str, &str)]) -> Scanned {
        let stop = ScanStop::new();
        let bytes = counting(object, stop.clone(), StopReason::ShuttingDown, NEVER);
        let mut finishing = Finishing::watching(stop, None);
        let report = scan(self.image, &bytes, &self.settings(given), &mut finishing);
        Scanned::from(report, &bytes, &finishing)
    }

    pub fn stopped_as_an_object_finishes(
        &self,
        object: &[u8],
        given: &[(&str, &str)],
        at: (u32, StopReason),
    ) -> Scanned {
        let stop = ScanStop::new();
        let bytes = counting(object, stop.clone(), StopReason::ShuttingDown, NEVER);
        let mut finishing = Finishing::watching(stop.clone(), Some(at));
        let settings = self.settings(given);
        let report = scan_unless_stopped(self.image, &bytes, &settings, &stop, &mut finishing);
        Scanned::from(report, &bytes, &finishing)
    }

    pub fn unreadable_and_stopped_from(&self, object: &[u8], at: (u64, StopReason)) -> Scanned {
        let (at_read, reason) = at;
        let stop = ScanStop::new();
        let bytes = StoppingAtRead {
            unreadable_from: at_read,
            ..counting(object, stop.clone(), reason, at_read)
        };
        let mut finishing = Finishing::watching(stop.clone(), None);
        let settings = self.settings(&[]);
        let report = scan_unless_stopped(self.image, &bytes, &settings, &stop, &mut finishing);
        Scanned::from(report, &bytes, &finishing)
    }

    pub fn stopped_at(
        &self,
        object: &[u8],
        given: &[(&str, &str)],
        stop: &ScanStop,
        at: (u64, StopReason),
    ) -> Scanned {
        let (at_read, reason) = at;
        let bytes = counting(object, stop.clone(), reason, at_read);
        let mut finishing = Finishing::watching(stop.clone(), None);
        let settings = self.settings(given);
        let report = scan_unless_stopped(self.image, &bytes, &settings, stop, &mut finishing);
        Scanned::from(report, &bytes, &finishing)
    }

    fn settings(&self, given: &[(&str, &str)]) -> ScanSettings<'_> {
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
            spill: SpillOfTheProcess(&self.spill),
            ..settings
        }
    }
}

struct Finishing {
    stop: ScanStop,
    stopping_at: Option<(u32, StopReason)>,
    finished: u32,
    top_level_finished_as: Option<u32>,
    cacheable_once_asked_to_stop: u32,
}

impl Finishing {
    fn watching(stop: ScanStop, stopping_at: Option<(u32, StopReason)>) -> Self {
        Self {
            stop,
            stopping_at,
            finished: 0,
            top_level_finished_as: None,
            cacheable_once_asked_to_stop: 0,
        }
    }
}

impl ObjectObserver for Finishing {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.cacheable && self.stop.requested().is_some() {
            self.cacheable_once_asked_to_stop += 1;
        }
        self.finished += 1;
        if object.parent.is_none() {
            self.top_level_finished_as = Some(self.finished);
        }
        if let Some((at_finish, reason)) = self.stopping_at
            && at_finish == self.finished
        {
            self.stop.request(reason);
        }
    }
}

struct StoppingAtRead<'b> {
    bytes: &'b [u8],
    stop: ScanStop,
    reason: StopReason,
    at_read: u64,
    unreadable_from: u64,
    reads: Cell<u64>,
    largest_read: Cell<(usize, u64)>,
    last_read_reaching_the_end: Cell<u64>,
}

impl ObjectBytes for StoppingAtRead<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let read = self.reads.get() + 1;
        self.reads.set(read);
        if into.len() > self.largest_read.get().0 {
            self.largest_read.set((into.len(), read));
        }
        if offset + u64::try_from(into.len()).unwrap() == ObjectBytes::length(self.bytes) {
            self.last_read_reaching_the_end.set(read);
        }
        if read == self.at_read {
            self.stop.request(self.reason);
        }
        if read >= self.unreadable_from {
            return Err(InputError::Unreadable {
                offset,
                reason: io::Error::other("the device holding the file was removed"),
            });
        }
        self.bytes.read_at(offset, into)
    }
}

pub struct Scanned {
    pub report: ScanReport,
    pub reads: u64,
    pub largest_read: u64,
    pub last_read_reaching_the_end: u64,
    pub work_after_the_request: Option<u64>,
    pub cacheable_once_asked_to_stop: u32,
    pub finished: u32,
    pub top_level_finished_as: Option<u32>,
}

impl Scanned {
    fn from(report: ScanReport, bytes: &StoppingAtRead<'_>, finishing: &Finishing) -> Self {
        let work_after_the_request = bytes
            .stop
            .work_checked_before_the_request()
            .map(|checked| report.work_spent - checked);
        Self {
            report,
            reads: bytes.reads.get(),
            largest_read: bytes.largest_read.get().1,
            last_read_reaching_the_end: bytes.last_read_reaching_the_end.get(),
            work_after_the_request,
            cacheable_once_asked_to_stop: finishing.cacheable_once_asked_to_stop,
            finished: finishing.finished,
            top_level_finished_as: finishing.top_level_finished_as,
        }
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .report
            .reported
            .iter()
            .map(|reported| reported.name.to_string())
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
            image_from_a_shared_folder: false,
            settings: String::new(),
            confinement: ConfinementInForce::Unconfined,
            newer_image_refused: None,
            signatures_left_out: None,
        };
        serde_json::from_str(&json_line(&result, &provenance)).unwrap()
    }
}

fn counting(object: &[u8], stop: ScanStop, reason: StopReason, at_read: u64) -> StoppingAtRead<'_> {
    StoppingAtRead {
        bytes: object,
        stop,
        reason,
        at_read,
        unreadable_from: NEVER,
        reads: Cell::new(0),
        largest_read: Cell::new((0, 0)),
        last_read_reaching_the_end: Cell::new(0),
    }
}
