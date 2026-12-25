use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, PartSource,
    Stage,
};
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

fn image_knowing(marks: &[(ObjectKind, &[u8])]) -> Vec<u8> {
    let is_an_image = |kind| marks.iter().any(|(images, _)| *images == kind);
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
    let every_kind = marks.iter().map(|(images, _)| *images).chain([
        ObjectKind::Text,
        ObjectKind::Script,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ]);
    for kind in every_kind {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank {
                    priority: u32::from(kind.code()),
                    always_replaces: is_an_image(kind),
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: is_an_image(kind) || kind == ObjectKind::BinaryData,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: is_an_image(kind)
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
    for (images, mark) in marks {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &Pattern {
                    before: None,
                    elements: mark
                        .iter()
                        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                        .collect(),
                    after: None,
                },
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: *images,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedOn {
    pub contents: Vec<u8>,
    pub found_by: FoundBy,
}

const MARKS_OF_VOLUME_DESCRIPTORS: [&[u8]; 3] = [b"OSTA Compressed Unicode", b"+NSR02", b"+NSR03"];

fn is_the_text_of_a_volume_descriptor(part: &HandedOn) -> bool {
    let holds = |mark: &[u8]| part.contents.windows(mark.len()).any(|bytes| bytes == mark);
    part.contents.len() < 512 && MARKS_OF_VOLUME_DESCRIPTORS.into_iter().any(holds)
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
    pub texts_of_volume_descriptors: Vec<HandedOn>,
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
    scanned_within(&Limits::default(), &[module], disc)
}

pub fn scanned_within(limits: &Limits, modules: &[&dyn FormatModule], disc: &[u8]) -> Scanned {
    let settings = ScanSettings {
        limits: *limits,
        ..ScanSettings::default()
    };
    scanned_with(&settings, modules, disc)
}

pub fn scanned_alerting_on_limits(module: &dyn FormatModule, disc: &[u8]) -> Scanned {
    let settings = ScanSettings {
        alert_on_limits: true,
        ..ScanSettings::default()
    };
    scanned_with(&settings, &[module], disc)
}

fn scanned_with(settings: &ScanSettings, modules: &[&dyn FormatModule], disc: &[u8]) -> Scanned {
    let marks: Vec<(ObjectKind, &[u8])> = modules
        .iter()
        .map(|module| match module.kinds()[0] {
            ObjectKind::Udf => (ObjectKind::Udf, b"\x00BEA01\x01".as_slice()),
            kind => (kind, b"\x01CD001".as_slice()),
        })
        .collect();
    let image = image_knowing(&marks);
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
        FormatModules::new(modules),
        &mut parts,
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    let (texts_of_volume_descriptors, handed_on) = parts
        .0
        .into_iter()
        .partition(is_the_text_of_a_volume_descriptor);
    Scanned {
        report,
        handed_on,
        texts_of_volume_descriptors,
    }
}

pub struct Forgetting {
    pub module: &'static dyn FormatModule,
    pub the_part: usize,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    left_until_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        self.module.kinds()
    }

    fn stage(&self) -> Stage {
        self.module.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.module.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: self.module.open(object, context)?,
            left_until_the_part: Some(self.the_part),
        }))
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            match output {
                Some(ModuleOutput::Settling { owed, .. })
                    if self.left_until_the_part == Some(0) =>
                {
                    self.left_until_the_part = None;
                    owed.settled_by_the_scan();
                }
                output => {
                    if output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                        self.left_until_the_part = self
                            .left_until_the_part
                            .map(|parts| parts.saturating_sub(1));
                    }
                    return Ok(output);
                }
            }
        }
    }
}
