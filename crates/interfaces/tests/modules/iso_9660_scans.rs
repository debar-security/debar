use debar_formats::FormatModule;
use debar_image::{
    ByteSet, Category, EngineAlert, FoundAtAnOffset, FoundBy, Hosts, Image, ImageBuilder,
    Indicator, KindDescription, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding,
    TypingRules,
};
use debar_scan::{
    Completion, FinishedObject, FormatModules, Limits, NotScannedRecords, ObjectObserver,
    ScanReport, ScanSettings, scan_with_modules,
};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
pub const LARGEST_FILE_PASSED: &str = "Test.Limits.FileSize";
const MARK: &[u8] = b"\x01CD001";

fn image_knowing_iso_9660_images() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    for kind in [
        ObjectKind::Iso9660,
        ObjectKind::Text,
        ObjectKind::Script,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank {
                    priority: u32::from(kind.code()),
                    always_replaces: kind == ObjectKind::Iso9660,
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: kind == ObjectKind::BinaryData,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: (kind == ObjectKind::Iso9660)
                    .then_some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
                executable: false,
            },
        );
    }
    builder
        .name_engine_alert(
            EngineAlert::FileSizeLimitExceeded,
            LARGEST_FILE_PASSED,
            Indicator::Strong,
        )
        .unwrap();
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: MARK
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Iso9660,
                required: None,
            }),
        })
        .unwrap();
    builder.finish().unwrap()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedOn {
    pub contents: Vec<u8>,
    pub found_by: FoundBy,
}

#[derive(Default)]
struct Parts(Vec<HandedOn>);

impl ObjectObserver for Parts {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth == 1 && object.kind.is_some() {
            let mut contents = vec![0; usize::try_from(object.bytes.length()).unwrap()];
            object.bytes.read_at(0, &mut contents).unwrap();
            self.0.push(HandedOn {
                contents,
                found_by: object.found_by,
            });
        }
    }
}

pub struct Scanned {
    pub report: ScanReport,
    pub handed_on: Vec<HandedOn>,
}

impl Scanned {
    pub fn found_by(&self, found_by: FoundBy) -> Vec<&[u8]> {
        self.handed_on
            .iter()
            .filter(|part| part.found_by == found_by)
            .map(|part| part.contents.as_slice())
            .collect()
    }

    pub fn left(&self) -> Vec<String> {
        self.report
            .not_scanned
            .iter()
            .map(|left| format!("{:?} {:?}", left.what, left.cause))
            .chain(
                self.report
                    .limits
                    .iter()
                    .map(|limit| format!("{:?}", limit.limit)),
            )
            .collect()
    }
}

pub fn scanned_by(module: &dyn FormatModule, disc: &[u8]) -> Scanned {
    scanned_within(&Limits::default(), module, disc)
}

pub fn scanned_within(limits: &Limits, module: &dyn FormatModule, disc: &[u8]) -> Scanned {
    let settings = ScanSettings {
        limits: *limits,
        ..ScanSettings::default()
    };
    scanned_with(&settings, module, disc)
}

pub fn scanned_alerting_on_limits(module: &dyn FormatModule, disc: &[u8]) -> Scanned {
    let settings = ScanSettings {
        alert_on_limits: true,
        ..ScanSettings::default()
    };
    scanned_with(&settings, module, disc)
}

fn scanned_with(settings: &ScanSettings, module: &dyn FormatModule, disc: &[u8]) -> Scanned {
    let image = image_knowing_iso_9660_images();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..*settings
    };
    let mut parts = Parts::default();
    let report = scan_with_modules(
        &image,
        &disc,
        &settings,
        FormatModules::new(&[module]),
        &mut parts,
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    Scanned {
        report,
        handed_on: parts.0,
    }
}
