use debar_formats::{
    AccountsForItself, AfterTheEntry, AroundAMark, ContainerEntry, EndTold, FormatModule,
    HeaderCheck, ModuleContext, ModuleError, ModuleOutput, Object, OpenedByAMarkAlone,
    PARTITIONS_OF_ANY_KIND, PartSource, ReadByAProgram, Stage,
};
use debar_image::{
    ByteSet, Category, EngineFeature, FoundAtAnOffset, Hosts, Image, ImageBuilder, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{
    ContentNotScanned, FinishedObject, FormatModules, Limits, NotScannedCause, ObjectObserver,
    ScanReport, ScanSettings, UnprovedExtraContent, WhatWasNotScanned,
    scan_for_a_comparison_report, scan_with_modules,
};

pub struct Scanned {
    #[allow(dead_code)]
    pub finished: usize,
    pub report: ScanReport,
    pub objects: Vec<Vec<u8>>,
}

const OPENED_AND_NAMED_ALL_THE_SAME: [WhatWasNotScanned; 6] = [
    WhatWasNotScanned::Content("hfs-plus-partition"),
    WhatWasNotScanned::Content("mbr-partition-table"),
    WhatWasNotScanned::Content("gpt-partition-table"),
    WhatWasNotScanned::Content("apple-partition-map"),
    WhatWasNotScanned::Content("partition"),
    WhatWasNotScanned::Content("xfs-volume"),
];

impl Scanned {
    pub fn is_silent(&self) -> bool {
        self.named().is_empty()
    }

    pub fn times_holding(&self, bytes: &[u8]) -> usize {
        self.objects
            .iter()
            .filter(|object| *object == bytes)
            .count()
    }

    pub fn left_unscanned(&self) -> impl Iterator<Item = &ContentNotScanned> {
        self.report.not_scanned.iter().filter(|left| {
            left.cause != NotScannedCause::NotBuilt
                || !OPENED_AND_NAMED_ALL_THE_SAME.contains(&left.what)
        })
    }

    pub fn named(&self) -> Vec<String> {
        self.left_unscanned()
            .map(|left| format!("{:?}", left.what))
            .chain(
                self.report
                    .limits
                    .iter()
                    .map(|event| format!("{:?}", event.limit)),
            )
            .collect()
    }
}

#[allow(dead_code)]
pub const MARK: [u8; 16] = [0xda; 16];

struct FirstLevel {
    objects: Vec<Vec<u8>>,
    finished: usize,
}

impl ObjectObserver for FirstLevel {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.finished += 1;
        if object.depth == 1 {
            let mut bytes = vec![0u8; usize::try_from(object.bytes.length()).unwrap()];
            object.bytes.read_at(0, &mut bytes).unwrap();
            self.objects.push(bytes);
        }
    }
}

pub struct OneFormat {
    pub modules: &'static [&'static dyn FormatModule],
    pub for_any_kind: &'static [&'static dyn OpenedByAMarkAlone],
    pub typed_by: (u32, &'static [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TheForgotten {
    IsStillOwed,
    IsSettledAsIfScanned,
}

#[derive(Debug, Clone, Copy)]
struct Forgetfulness {
    the_part: Option<usize>,
    then: TheForgotten,
}

const FORGETTING_NOTHING: Forgetfulness = Forgetfulness {
    the_part: None,
    then: TheForgotten::IsStillOwed,
};

struct Forgetting {
    module: &'static dyn FormatModule,
    forgets: Forgetfulness,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
    then: TheForgotten,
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
            to_the_part: self.forgets.the_part,
            then: self.forgets.then,
        }))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        self.module.header_check(from, entries)
    }

    fn read_by_a_program(
        &self,
        from: &Object<'_>,
        around: &mut dyn AroundAMark,
    ) -> Result<ReadByAProgram, ModuleError> {
        self.module.read_by_a_program(from, around)
    }

    fn end_told_by_a_header(
        &self,
        object: &Object<'_>,
        header_at: u64,
    ) -> Result<EndTold, ModuleError> {
        self.module.end_told_by_a_header(object, header_at)
    }

    fn what_follows_a_member_ends_at(
        &self,
        object: &Object<'_>,
        at: u64,
    ) -> Result<bool, ModuleError> {
        self.module.what_follows_a_member_ends_at(object, at)
    }

    fn refined_kind(
        &self,
        object: &Object<'_>,
        typed_as: ObjectKind,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        self.module.refined_kind(object, typed_as, entries)
    }
}

struct ForgettingForAnyKind {
    marked: &'static dyn OpenedByAMarkAlone,
    forgetting: Forgetting,
}

impl FormatModule for ForgettingForAnyKind {
    fn kinds(&self) -> &[ObjectKind] {
        self.forgetting.kinds()
    }

    fn stage(&self) -> Stage {
        self.forgetting.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.forgetting.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        self.forgetting.open(object, context)
    }
}

impl OpenedByAMarkAlone for ForgettingForAnyKind {
    fn is_marked(&self, object: &Object<'_>) -> Result<bool, InputError> {
        self.marked.is_marked(object)
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            if !output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                return Ok(output);
            }
            match self.to_the_part {
                Some(0) => {
                    self.to_the_part = None;
                    if let Some(ModuleOutput::Settling { owed, .. }) = output
                        && self.then == TheForgotten::IsSettledAsIfScanned
                    {
                        owed.settled_by_the_scan();
                    }
                }
                Some(left) => {
                    self.to_the_part = Some(left - 1);
                    return Ok(output);
                }
                None => return Ok(output),
            }
        }
    }
}

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);

fn retype_where_it_is_found(builder: &mut ImageBuilder, marked: ObjectKind, mark: &[u8], at: u32) {
    let pattern = Pattern {
        before: None,
        elements: mark
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: at,
                shift: 0,
            },
            report_rank: 0,
            pattern: &pattern,
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: marked,
                required: None,
            }),
        })
        .unwrap();
}

type Mark = (u32, &'static [u8]);

fn image_typing_marked_files(
    marked: ObjectKind,
    modules: &[&dyn FormatModule],
    (at, mark): Mark,
    also_marked: Option<(ObjectKind, Mark)>,
) -> Vec<u8> {
    let is_opened_where_its_mark_is_found = modules
        .iter()
        .any(|module| module.stage() == Stage::WhereItsMarkIsFound);
    let mut builder = ImageBuilder::new();
    builder.set_engine_features(&[
        EngineFeature::ArchiveMbr,
        EngineFeature::ArchiveGpt,
        EngineFeature::ArchiveApm,
        EngineFeature::ArchiveHfsPlus,
        EngineFeature::ArchiveDmg,
        EngineFeature::DocumentScript,
    ]);
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, at, mark, marked);
    if is_opened_where_its_mark_is_found {
        retype_where_it_is_found(&mut builder, marked, mark, at);
    }
    if let Some((kind, (at, mark))) = also_marked {
        retype_where_it_is_found(&mut builder, kind, mark, at);
    }
    let described_anyway = [ObjectKind::AnyPartition, ObjectKind::HfsPlusPartition];
    let marked_alone = (!described_anyway.contains(&marked)).then_some(marked);
    let marked_kinds = also_marked
        .map(|(kind, _)| kind)
        .into_iter()
        .chain(marked_alone);
    for kind in marked_kinds.chain(described_anyway).chain([
        ObjectKind::Text,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ]) {
        let is_retyped_at_its_mark = (is_opened_where_its_mark_is_found && kind == marked)
            || also_marked.is_some_and(|(also, _)| also == kind);
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![GENERIC],
                recognition: RecognitionRank {
                    priority: u32::from(kind.code()),
                    always_replaces: is_retyped_at_its_mark && also_marked.is_some(),
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: is_opened_where_its_mark_is_found,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: is_retyped_at_its_mark
                    .then_some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
                executable: false,
            },
        );
    }
    builder.finish().unwrap()
}

impl OneFormat {
    fn kind(&self) -> ObjectKind {
        self.modules[0].kinds()[0]
    }

    #[allow(dead_code)]
    pub fn scanned_within(&self, file: &[u8], limits: &Limits) -> Scanned {
        self.scanned_under(file, |settings| settings.limits = *limits)
    }

    #[allow(dead_code)]
    pub fn scanned_typed_as(&self, kind: ObjectKind, file: &[u8]) -> Scanned {
        self.scanned_as(kind, file, FORGETTING_NOTHING, None, |_| {})
    }

    #[allow(dead_code)]
    pub fn scanned_typed_as_forgetting(
        &self,
        kind: ObjectKind,
        file: &[u8],
        the_part: usize,
    ) -> Scanned {
        let forgets = Forgetfulness {
            the_part: Some(the_part),
            ..FORGETTING_NOTHING
        };
        self.scanned_as(kind, file, forgets, None, |_| {})
    }

    pub fn scanned(&self, file: &[u8]) -> Scanned {
        self.scanned_with(file, FORGETTING_NOTHING, None, |_| {})
    }

    #[allow(dead_code)]
    pub fn scanned_under(
        &self,
        file: &[u8],
        limited: impl FnOnce(&mut ScanSettings<'_>),
    ) -> Scanned {
        self.scanned_with(file, FORGETTING_NOTHING, None, limited)
    }

    #[allow(dead_code)]
    pub fn scanned_also_retyped_by(
        &self,
        file: &[u8],
        module: &'static dyn FormatModule,
        mark: Mark,
    ) -> Scanned {
        self.scanned_with(file, FORGETTING_NOTHING, Some((module, mark)), |_| {})
    }

    pub fn scanned_forgetting(&self, file: &[u8], the_part: usize) -> Scanned {
        let forgets = Forgetfulness {
            the_part: Some(the_part),
            ..FORGETTING_NOTHING
        };
        self.scanned_with(file, forgets, None, |_| {})
    }

    #[allow(dead_code)]
    pub fn scanned_settling_what_it_forgets(&self, file: &[u8], the_part: usize) -> Scanned {
        let forgets = Forgetfulness {
            the_part: Some(the_part),
            then: TheForgotten::IsSettledAsIfScanned,
        };
        self.scanned_with(file, forgets, None, |_| {})
    }

    #[allow(dead_code)]
    pub fn compared(&self, file: &[u8]) -> Scanned {
        self.compared_within(file, &Limits::default())
    }

    #[allow(dead_code)]
    pub fn compared_within(&self, file: &[u8], limits: &Limits) -> Scanned {
        let image = image_typing_marked_files(self.kind(), self.modules, self.typed_by, None);
        let image = Image::open(&image).unwrap();
        let mut seen = FirstLevel {
            objects: Vec::new(),
            finished: 0,
        };
        let report = scan_for_a_comparison_report(
            &image,
            &file,
            &ScanSettings {
                limits: *limits,
                ..ScanSettings::default()
            },
            UnprovedExtraContent::LeftOut,
            &mut seen,
        );
        Scanned {
            report,
            objects: seen.objects,
            finished: seen.finished,
        }
    }

    fn scanned_with(
        &self,
        file: &[u8],
        forgets: Forgetfulness,
        also: Option<(&'static dyn FormatModule, Mark)>,
        limited: impl FnOnce(&mut ScanSettings<'_>),
    ) -> Scanned {
        self.scanned_as(self.kind(), file, forgets, also, limited)
    }

    fn scanned_as(
        &self,
        typed_as: ObjectKind,
        file: &[u8],
        forgets: Forgetfulness,
        also: Option<(&'static dyn FormatModule, Mark)>,
        limited: impl FnOnce(&mut ScanSettings<'_>),
    ) -> Scanned {
        let image = image_typing_marked_files(
            typed_as,
            self.modules,
            self.typed_by,
            also.map(|(module, mark)| (module.kinds()[0], mark)),
        );
        let image = Image::open(&image).unwrap();
        let forgetting: Vec<_> = self
            .modules
            .iter()
            .copied()
            .chain(also.map(|(module, _)| module))
            .map(|module| Forgetting { module, forgets })
            .collect();
        let mut modules: Vec<&dyn FormatModule> = vec![&PARTITIONS_OF_ANY_KIND];
        for module in &forgetting {
            modules.push(module);
        }
        let forgetting_for_any_kind: Vec<_> = self
            .for_any_kind
            .iter()
            .map(|marked| ForgettingForAnyKind {
                marked: *marked,
                forgetting: Forgetting {
                    module: *marked,
                    forgets,
                },
            })
            .collect();
        let for_any_kind: Vec<_> = forgetting_for_any_kind
            .iter()
            .map(|marked| -> &dyn OpenedByAMarkAlone { marked })
            .collect();
        let mut seen = FirstLevel {
            objects: Vec::new(),
            finished: 0,
        };
        let mut settings = ScanSettings::default();
        limited(&mut settings);
        let report = scan_with_modules(
            &image,
            &file,
            &settings,
            FormatModules::new(&modules).with_those_for_any_kind(&for_any_kind),
            &mut seen,
        );
        Scanned {
            report,
            objects: seen.objects,
            finished: seen.finished,
        }
    }
}
