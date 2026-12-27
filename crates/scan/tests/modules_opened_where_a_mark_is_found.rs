#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_formats::{
    AccountsForItself, AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleContext,
    ModuleError, ModuleOutput, Object, OpenedByAMarkAlone, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_image::{ContainerSignature, KindCondition, SizeCondition};
use debar_platform::input::{InputError, ObjectBytes as _};
use debar_scan::{
    FinishedObject, FormatModules, Limit, Matching, ObjectObserver, ScanSettings, scan_with_modules,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const DISK_MARK: &[u8] = b"DISKMARK";
const ARCHIVE_MARK: &[u8] = b"ARCHIVEMARK";
const TYPED_AS_A_DISK: &[u8] = b"\x01disk";
const TYPED_AS_AN_EXECUTABLE: &[u8] = b"MZ\x01";
const TYPED_AS_BINARY_DATA: &[u8] = b"\x00\x00\x00\x00data";
const OWN_BODY: &[u8] = b"OWNBODY";
const DISK: ObjectKind = ObjectKind::AppleDiskImage;
const REFINED: ObjectKind = ObjectKind::Iso9660;
const ENTRY_DETECTION: &str = "ENTRYNAME";
const ENTRY_SIZE: u32 = 7;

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

fn add(builder: &mut ImageBuilder, group: SignatureGroup, body: &[u8], outcome: PatternOutcome) {
    builder
        .add_pattern_signature(&PatternSignature {
            group,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(body),
            outcome,
        })
        .unwrap();
}

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, found: Option<FoundAtAnOffset>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                always_replaces: found.is_some(),
                left_for_the_full_scan: true,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: found,
            executable: false,
        },
    );
}

fn image(modules: &[Opened]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, TYPED_AS_A_DISK, DISK);
    builder.add_type_magic(
        MagicTable::Files,
        0,
        TYPED_AS_AN_EXECUTABLE,
        ObjectKind::WindowsExecutable,
    );
    for kind in [
        ObjectKind::Text,
        ObjectKind::BinaryData,
        ObjectKind::WindowsExecutable,
        ObjectKind::Rar,
        REFINED,
    ] {
        describe(&mut builder, kind, None);
    }
    describe(
        &mut builder,
        DISK,
        Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
    );
    describe(
        &mut builder,
        ObjectKind::RarSelfExtracting,
        Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: ObjectKind::Rar,
                starts_before_the_match: 0,
                recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: Hosts::Any,
        }),
    );
    for (mark, found) in [
        (DISK_MARK, DISK),
        (ARCHIVE_MARK, ObjectKind::RarSelfExtracting),
    ] {
        add(
            &mut builder,
            RECOGNITION,
            mark,
            PatternOutcome::TypeFound(TypeFinding {
                found,
                required: None,
            }),
        );
    }
    for body in modules
        .iter()
        .map(|module| module.hands_on)
        .chain([std::str::from_utf8(OWN_BODY).unwrap()])
    {
        add(
            &mut builder,
            GENERIC,
            body.as_bytes(),
            PatternOutcome::Detection {
                name: body,
                indicator: Indicator::Strong,
            },
        );
    }
    builder
        .add_container_signature(&ContainerSignature {
            name: ENTRY_DETECTION,
            indicator: Indicator::Strong,
            container: KindCondition::Kind(ObjectKind::BinaryData),
            container_size: SizeCondition::Any,
            entry_name: None,
            compressed_size: SizeCondition::Exactly(ENTRY_SIZE),
            real_size: SizeCondition::Any,
            encrypted: None,
            position: SizeCondition::Any,
            stated_check: None,
        })
        .unwrap();
    builder.finish().unwrap()
}

#[derive(Debug, Clone)]
struct Opened {
    kinds: Vec<ObjectKind>,
    stage: Stage,
    hands_on: &'static str,
    header: HeaderCheck,
    refined: Option<ObjectKind>,
    header_is_damaged: bool,
    entry_its_header_lists: Option<ContainerEntry>,
    refining_is_damaged: bool,
    opens_again_at_each_mark: bool,
}

impl Opened {
    fn of(kind: ObjectKind, stage: Stage, hands_on: &'static str) -> Self {
        Self {
            kinds: vec![kind],
            stage,
            hands_on,
            header: HeaderCheck::NotNeeded,
            refined: None,
            header_is_damaged: false,
            entry_its_header_lists: None,
            refining_is_damaged: false,
            opens_again_at_each_mark: false,
        }
    }

    const fn whose_header_is_damaged(mut self) -> Self {
        self.header_is_damaged = true;
        self
    }

    fn whose_header_lists_an_entry(mut self) -> Self {
        self.entry_its_header_lists = Some(ContainerEntry {
            name: None,
            compressed_size: ENTRY_SIZE.into(),
            real_size: ENTRY_SIZE.into(),
            encrypted: false,
            position: 1,
            stated_check: None,
        });
        self
    }

    const fn whose_refining_is_damaged(mut self) -> Self {
        self.refining_is_damaged = true;
        self
    }

    const fn again_at_each_mark(mut self) -> Self {
        self.opens_again_at_each_mark = true;
        self
    }

    const fn whose_header(mut self, header: HeaderCheck) -> Self {
        self.header = header;
        self
    }

    const fn refined_to(mut self, kind: ObjectKind) -> Self {
        self.refined = Some(kind);
        self
    }
}

impl FormatModule for Opened {
    fn kinds(&self) -> &[ObjectKind] {
        &self.kinds
    }

    fn stage(&self) -> Stage {
        self.stage
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn opens_an_object_again_at_each_mark(&self) -> bool {
        self.opens_again_at_each_mark
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(OnePart(Some(self.hands_on))))
    }

    fn header_check(
        &self,
        _from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        if let Some(entry) = &self.entry_its_header_lists {
            entries(entry.clone());
        }
        if self.header_is_damaged {
            return Err(ModuleError::Damaged { at: 0 });
        }
        Ok(self.header)
    }

    fn refined_kind(
        &self,
        _object: &Object<'_>,
        _typed_as: ObjectKind,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        if self.refining_is_damaged {
            return Err(ModuleError::Damaged { at: 0 });
        }
        Ok(self.refined)
    }
}

struct OnePart(Option<&'static str>);

impl<'o> PartSource<'o> for OnePart {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.take().map(|text| {
            ModuleOutput::Part(Part {
                bytes: PartBytes::Produced(text.as_bytes().to_vec()),
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            })
        }))
    }
}

#[derive(Default)]
struct KindOfTheFile(Option<ObjectKind>);

impl ObjectObserver for KindOfTheFile {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth == 0 {
            self.0 = object.kind;
        }
    }
}

struct Seen {
    kind: ObjectKind,
    in_order: Vec<String>,
    names_a_broken_structure: bool,
}

struct AtAMarkAlone(Opened);

const LONE_MARK: &[u8] = b"LONEMARK";

impl FormatModule for AtAMarkAlone {
    fn kinds(&self) -> &[ObjectKind] {
        &[]
    }

    fn stage(&self) -> Stage {
        self.0.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.0.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        self.0.open(object, context)
    }
}

impl OpenedByAMarkAlone for AtAMarkAlone {
    fn is_marked(&self, object: &Object<'_>) -> Result<bool, InputError> {
        let mut bytes = vec![0; usize::try_from(object.length()).unwrap()];
        object.read_at(0, &mut bytes)?;
        Ok(bytes
            .windows(LONE_MARK.len())
            .any(|window| window == LONE_MARK))
    }
}

fn scanned_matching(matching: Matching, object: &[u8], modules: &[Opened]) -> Seen {
    let at_a_mark_alone = AtAMarkAlone(Opened::of(
        ObjectKind::Untyped,
        Stage::AfterOwnBytes,
        "LONEBODY",
    ));
    let every_module: Vec<_> = modules
        .iter()
        .chain([&at_a_mark_alone.0])
        .cloned()
        .collect();
    let image = image(&every_module);
    let modules: Vec<&dyn FormatModule> = modules
        .iter()
        .map(|module| -> &dyn FormatModule { module })
        .collect();
    let mut kind = KindOfTheFile::default();
    let report = scan_with_modules(
        &Image::open(&image).unwrap(),
        &object,
        &ScanSettings {
            matching,
            ..ScanSettings::default()
        },
        FormatModules::new(&modules).with_those_for_any_kind(&[&at_a_mark_alone]),
        &mut kind,
    );
    Seen {
        kind: kind.0.unwrap(),
        names_a_broken_structure: report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::DamagedStructure),
        in_order: report
            .reported
            .into_iter()
            .map(|reported| reported.name.to_string())
            .collect(),
    }
}

fn scanned(object: &[u8], modules: &[Opened]) -> Seen {
    scanned_matching(Matching::EveryMatch, object, modules)
}

fn of(parts: &[&[u8]]) -> Vec<u8> {
    parts.join(b" .. ".as_slice())
}

fn at_each_stage(kind: ObjectKind) -> Vec<Opened> {
    vec![
        Opened::of(kind, Stage::AfterOwnBytes, "AFTERBODY"),
        Opened::of(kind, Stage::WhereItsMarkIsFound, "WHEREBODY"),
        Opened::of(kind, Stage::BeforeOwnBytes, "BEFOREBODY"),
    ]
}

#[test]
fn an_object_without_its_mark_is_opened_before_and_after_its_own_bytes_only() {
    let seen = scanned(&of(&[TYPED_AS_A_DISK, OWN_BODY]), &at_each_stage(DISK));

    assert_eq!(seen.kind, DISK);
    assert_eq!(seen.in_order, ["BEFOREBODY", "OWNBODY", "AFTERBODY"]);
}

#[test]
fn an_object_retyped_at_a_mark_is_opened_before_own_bytes_modules_first_and_never_by_later_ones() {
    let object = of(&[TYPED_AS_BINARY_DATA, OWN_BODY, DISK_MARK]);

    let seen = scanned(&object, &at_each_stage(DISK));

    assert_eq!(seen.kind, DISK);
    assert_eq!(seen.in_order, ["OWNBODY", "BEFOREBODY", "WHEREBODY"]);
}

#[test]
fn the_modules_of_the_kind_an_object_is_typed_as_first_still_run_after_it_is_retyped() {
    let mut modules = at_each_stage(DISK);
    modules.push(Opened::of(
        ObjectKind::WindowsExecutable,
        Stage::AfterOwnBytes,
        "EXECUTABLEBODY",
    ));

    let seen = scanned(&of(&[TYPED_AS_AN_EXECUTABLE, DISK_MARK]), &modules);

    assert_eq!(seen.kind, DISK);
    assert_eq!(seen.in_order, ["BEFOREBODY", "WHEREBODY", "EXECUTABLEBODY"]);
}

#[test]
fn a_header_that_is_not_needed_or_holds_lets_the_mark_retype_the_object() {
    let object = of(&[TYPED_AS_BINARY_DATA, DISK_MARK]);
    for header in [
        HeaderCheck::NotNeeded,
        HeaderCheck::Holds { length: 1 },
        HeaderCheck::HoldsToTheEnd,
    ] {
        let modules = at_each_stage(DISK).into_iter();
        let modules: Vec<_> = modules.map(|module| module.whose_header(header)).collect();

        let seen = scanned(&object, &modules);

        assert_eq!(seen.kind, DISK, "{header:?}");
        assert_eq!(seen.in_order, ["BEFOREBODY", "WHEREBODY"], "{header:?}");
    }
}

#[test]
fn a_mark_whose_header_fails_is_passed_over_and_the_finds_behind_it_are_not() {
    let modules = [
        Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY")
            .whose_header(HeaderCheck::HoldsNothingOfItsFormat { because: "a test" }),
        Opened::of(DISK, Stage::BeforeOwnBytes, "BEFOREBODY"),
        Opened::of(ObjectKind::Rar, Stage::BeforeOwnBytes, "ARCHIVEBODY"),
        Opened::of(ObjectKind::BinaryData, Stage::AfterOwnBytes, "DATABODY"),
    ];

    let seen = scanned(
        &of(&[TYPED_AS_BINARY_DATA, DISK_MARK, ARCHIVE_MARK]),
        &modules,
    );

    assert_eq!(seen.kind, ObjectKind::BinaryData);
    assert_eq!(seen.in_order, ["ARCHIVEBODY", "DATABODY"]);
}

#[test]
fn an_object_is_opened_among_the_other_finds_in_the_order_of_their_offsets() {
    let modules = [
        Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY"),
        Opened::of(ObjectKind::Rar, Stage::BeforeOwnBytes, "ARCHIVEBODY"),
    ];
    let disk_first = of(&[TYPED_AS_BINARY_DATA, DISK_MARK, ARCHIVE_MARK]);
    let archive_first = of(&[TYPED_AS_BINARY_DATA, ARCHIVE_MARK, DISK_MARK]);

    assert_eq!(
        scanned(&disk_first, &modules).in_order,
        ["WHEREBODY", "ARCHIVEBODY"]
    );
    assert_eq!(
        scanned(&archive_first, &modules).in_order,
        ["ARCHIVEBODY", "WHEREBODY"]
    );
    assert_eq!(
        scanned_matching(Matching::FirstMatch, &disk_first, &modules).in_order,
        ["WHEREBODY"]
    );
}

#[test]
fn an_object_typed_from_its_first_bytes_is_opened_once_where_its_mark_is_found() {
    let modules = [Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY")];

    let seen = scanned(&of(&[TYPED_AS_A_DISK, OWN_BODY, DISK_MARK]), &modules);

    assert_eq!(seen.kind, DISK);
    assert_eq!(seen.in_order, ["OWNBODY", "WHEREBODY"]);
}

fn refining_and_refined() -> Vec<Opened> {
    let mut modules = at_each_stage(REFINED);
    modules.push(Opened::of(DISK, Stage::WhereItsMarkIsFound, "MARKEDBODY").refined_to(REFINED));
    modules.push(Opened::of(DISK, Stage::BeforeOwnBytes, "MARKEDBEFOREBODY"));
    modules
}

#[test]
fn a_mark_retypes_the_object_to_the_kind_the_marked_one_is_refined_to() {
    let seen = scanned(
        &of(&[TYPED_AS_BINARY_DATA, DISK_MARK]),
        &refining_and_refined(),
    );

    assert_eq!(seen.kind, REFINED);
    assert_eq!(seen.in_order, ["BEFOREBODY", "WHEREBODY"]);
}

#[test]
fn an_object_refined_to_the_kind_it_has_is_not_opened_again_before_its_own_bytes() {
    let seen = scanned(
        &of(&[TYPED_AS_A_DISK, OWN_BODY, DISK_MARK]),
        &refining_and_refined(),
    );

    assert_eq!(seen.kind, REFINED);
    assert_eq!(
        seen.in_order,
        ["BEFOREBODY", "OWNBODY", "WHEREBODY", "AFTERBODY"]
    );
}

#[test]
fn an_object_is_opened_once_however_many_marks_of_a_kind_are_found_in_it() {
    let object = of(&[
        TYPED_AS_BINARY_DATA,
        DISK_MARK,
        OWN_BODY,
        DISK_MARK,
        DISK_MARK,
    ]);

    for modules in [at_each_stage(DISK), refining_and_refined()] {
        let seen = scanned(&object, &modules);

        assert_eq!(seen.in_order, ["OWNBODY", "BEFOREBODY", "WHEREBODY"]);
    }
}

#[test]
fn an_object_typed_from_its_first_bytes_is_not_opened_before_its_own_bytes_again_at_a_mark() {
    let object = of(&[TYPED_AS_A_DISK, OWN_BODY, DISK_MARK, DISK_MARK]);

    let seen = scanned(&object, &at_each_stage(DISK));

    assert_eq!(
        seen.in_order,
        ["BEFOREBODY", "OWNBODY", "WHEREBODY", "AFTERBODY"]
    );
}

#[test]
fn a_module_that_reads_from_its_mark_opens_the_object_at_each_one() {
    let object = of(&[TYPED_AS_BINARY_DATA, DISK_MARK, ARCHIVE_MARK, DISK_MARK]);
    let modules = [
        Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY").again_at_each_mark(),
        Opened::of(DISK, Stage::BeforeOwnBytes, "BEFOREBODY"),
        Opened::of(ObjectKind::Rar, Stage::BeforeOwnBytes, "ARCHIVEBODY"),
    ];

    let seen = scanned(&object, &modules);

    assert_eq!(
        seen.in_order,
        ["BEFOREBODY", "WHEREBODY", "ARCHIVEBODY", "WHEREBODY"]
    );
}

#[test]
fn a_mark_whose_header_is_damaged_leaves_the_kind_and_is_named() {
    let modules = [
        Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY").whose_header_is_damaged(),
        Opened::of(ObjectKind::BinaryData, Stage::AfterOwnBytes, "DATABODY"),
    ];

    let seen = scanned(&of(&[TYPED_AS_BINARY_DATA, DISK_MARK]), &modules);

    assert_eq!(seen.kind, ObjectKind::BinaryData);
    assert_eq!(seen.in_order, ["DATABODY"]);
    assert!(seen.names_a_broken_structure);
}

#[test]
fn a_detection_on_an_entry_of_a_marked_header_ends_a_scan_for_the_first_match() {
    let modules =
        [Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY").whose_header_lists_an_entry()];
    let object = of(&[TYPED_AS_BINARY_DATA, DISK_MARK]);

    assert_eq!(
        scanned_matching(Matching::FirstMatch, &object, &modules).in_order,
        [ENTRY_DETECTION]
    );
    assert_eq!(
        scanned(&object, &modules).in_order,
        [ENTRY_DETECTION, "WHEREBODY"]
    );
}

#[test]
fn a_marked_kind_too_damaged_to_refine_is_opened_as_the_marked_one() {
    let modules =
        [Opened::of(DISK, Stage::WhereItsMarkIsFound, "WHEREBODY").whose_refining_is_damaged()];

    let seen = scanned(&of(&[TYPED_AS_BINARY_DATA, DISK_MARK]), &modules);

    assert_eq!(seen.kind, DISK);
    assert_eq!(seen.in_order, ["WHEREBODY"]);
}

#[test]
fn a_module_for_any_kind_opens_an_object_of_whatever_kind_with_its_mark_last_and_no_other() {
    for typed_as in [
        TYPED_AS_A_DISK,
        TYPED_AS_AN_EXECUTABLE,
        TYPED_AS_BINARY_DATA,
        b"plain text",
    ] {
        let mut modules = at_each_stage(DISK);
        modules.push(Opened::of(
            ObjectKind::WindowsExecutable,
            Stage::AfterOwnBytes,
            "EXECUTABLEBODY",
        ));

        let marked = scanned(&of(&[typed_as, LONE_MARK]), &modules);
        let unmarked = scanned(&of(&[typed_as, OWN_BODY]), &modules);

        assert_eq!(marked.in_order.last().unwrap(), "LONEBODY", "{typed_as:?}");
        assert!(!unmarked.in_order.contains(&"LONEBODY".to_owned()));
    }
}
