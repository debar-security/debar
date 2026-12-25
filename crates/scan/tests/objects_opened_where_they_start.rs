#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_formats::{
    AccountsForItself, AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleContext,
    ModuleError, ModuleOutput, Object, Part, PartBytes, PartRole, PartSource, Stage,
};
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::ObjectBytes;
use debar_scan::{FinishedObject, FormatModules, ObjectObserver, ScanSettings, scan_with_modules};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MARK: &[u8] = b"SETMARK\x01";
const CARRIER: ObjectKind = ObjectKind::Ole2;
const CARRIER_MARK: &[u8] = b"CARRIES:";
const DAMAGED: u8 = b'!';
const OPENED_AS: ObjectKind = ObjectKind::SymbianInstaller;
const FOUND_WHERE_AN_OBJECT_STARTS: ObjectKind = ObjectKind::SymbianPackageFoundByDebarAlone;
const FOUND_ONLY_INSIDE_AN_OBJECT: ObjectKind = ObjectKind::Rar5SelfExtracting;

struct Sets;

struct NoParts;

impl<'o> PartSource<'o> for NoParts {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

impl FormatModule for Sets {
    fn kinds(&self) -> &[ObjectKind] {
        &[OPENED_AS]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        _: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(NoParts))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        let mut after_the_mark = [0];
        from.read_at(MARK.length(), &mut after_the_mark)?;
        Ok(if after_the_mark == [DAMAGED] {
            HeaderCheck::HoldsNothingOfItsFormat {
                because: "a mark with no header behind it",
            }
        } else {
            HeaderCheck::NotNeeded
        })
    }
}

struct Carrying(PartRole);

struct OnePart<'o>(Option<Part<'o>>);

impl<'o> PartSource<'o> for OnePart<'o> {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.take().map(ModuleOutput::Part))
    }
}

impl FormatModule for Carrying {
    fn kinds(&self) -> &[ObjectKind] {
        &[CARRIER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(OnePart(Some(Part {
            bytes: PartBytes::Window {
                offset: CARRIER_MARK.length(),
                length: object.length().saturating_sub(CARRIER_MARK.length()),
            },
            role: self.0,
        }))))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scanned {
    kind: Option<ObjectKind>,
    found_by: FoundBy,
    depth: u32,
    length: u64,
}

#[derive(Default)]
struct EveryObject(Vec<Scanned>);

impl ObjectObserver for EveryObject {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0.push(Scanned {
            kind: object.kind,
            found_by: object.found_by,
            depth: object.depth,
            length: object.bytes.length(),
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypedByTheMark {
    AsItIsOpened,
    Not,
}

fn image(found: ObjectKind, typed_by_the_mark: TypedByTheMark) -> Vec<u8> {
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
    if typed_by_the_mark == TypedByTheMark::AsItIsOpened {
        builder.add_type_magic(MagicTable::Files, 0, MARK, OPENED_AS);
    }
    builder.add_type_magic(MagicTable::Files, 0, CARRIER_MARK, CARRIER);
    let embedded = FoundAtAnOffset::Embedded {
        object: EmbeddedObject {
            scanned_as: OPENED_AS,
            starts_before_the_match: 0,
            recorded: OffsetsRecorded::UpToTheTypingRulesCount,
            held_starts: HeldStarts::CompletingStartFirst,
        },
        hosts: Hosts::Any,
    };
    for (kind, found_at_an_offset, found_by) in [
        (ObjectKind::BinaryData, None, FoundBy::TheReference),
        (OPENED_AS, None, FoundBy::TheReference),
        (CARRIER, None, FoundBy::TheReference),
        (found, Some(embedded), FoundBy::DebarAlone),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank {
                    left_for_the_full_scan: found_at_an_offset.is_some(),
                    found_by,
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: true,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset,
                executable: false,
            },
        );
    }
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
                found,
                required: None,
            }),
        })
        .unwrap();
    builder.finish().unwrap()
}

fn scanned(found: ObjectKind, typed_by_the_mark: TypedByTheMark, file: &[u8]) -> Vec<Scanned> {
    let image = image(found, typed_by_the_mark);
    scanned_by(&[&Sets], &image, file)
}

fn below_a_carrier(role: PartRole, carried: &[u8]) -> Vec<Scanned> {
    let image = image(FOUND_WHERE_AN_OBJECT_STARTS, TypedByTheMark::Not);
    let file = [CARRIER_MARK, carried].concat();
    let mut objects = scanned_by(&[&Sets, &Carrying(role)], &image, &file);
    objects.retain(|object| {
        object.depth > 1 || object.depth == 1 && object.found_by == FoundBy::TheReference
    });
    objects
}

fn scanned_by(modules: &[&dyn FormatModule], image: &[u8], file: &[u8]) -> Vec<Scanned> {
    let image = Image::open(image).unwrap();
    let mut objects = EveryObject::default();
    scan_with_modules(
        &image,
        &file,
        &ScanSettings::default(),
        FormatModules::new(modules),
        &mut objects,
    );
    objects.0
}

fn set_of(length: usize) -> Vec<u8> {
    [MARK, vec![0; length].as_slice()].concat()
}

fn the_file(kind: ObjectKind, file: &[u8]) -> Scanned {
    Scanned {
        kind: Some(kind),
        found_by: FoundBy::TheReference,
        depth: 0,
        length: file.length(),
    }
}

fn a_set_only_debar_opens(length: u64) -> Scanned {
    Scanned {
        kind: Some(OPENED_AS),
        found_by: FoundBy::DebarAlone,
        depth: 1,
        length,
    }
}

#[test]
fn a_kind_named_for_it_is_opened_once_where_the_object_starts() {
    let file = set_of(100);

    let objects = scanned(FOUND_WHERE_AN_OBJECT_STARTS, TypedByTheMark::Not, &file);

    assert_eq!(
        objects,
        [
            a_set_only_debar_opens(file.length()),
            the_file(ObjectKind::BinaryData, &file)
        ]
    );
}

#[test]
fn a_kind_named_for_it_is_opened_at_every_place_it_starts() {
    let inside = set_of(20);
    let file = [set_of(100), inside.clone()].concat();

    let objects = scanned(FOUND_WHERE_AN_OBJECT_STARTS, TypedByTheMark::Not, &file);

    assert_eq!(
        objects,
        [
            a_set_only_debar_opens(file.length()),
            a_set_only_debar_opens(inside.length()),
            the_file(ObjectKind::BinaryData, &file)
        ]
    );
}

#[test]
fn any_other_kind_is_passed_over_where_the_object_starts() {
    let file = set_of(100);

    let objects = scanned(FOUND_ONLY_INSIDE_AN_OBJECT, TypedByTheMark::Not, &file);

    assert_eq!(objects, [the_file(ObjectKind::BinaryData, &file)]);
}

#[test]
fn an_object_already_typed_as_what_is_found_is_not_opened_again() {
    let file = set_of(100);

    let objects = scanned(
        FOUND_WHERE_AN_OBJECT_STARTS,
        TypedByTheMark::AsItIsOpened,
        &file,
    );

    assert_eq!(objects, [the_file(OPENED_AS, &file)]);
}

#[test]
fn a_mark_whose_header_the_format_refuses_opens_nothing_where_the_object_starts() {
    let file = [MARK, &[DAMAGED], &[0; 100]].concat();

    let objects = scanned(FOUND_WHERE_AN_OBJECT_STARTS, TypedByTheMark::Not, &file);

    assert_eq!(objects, [the_file(ObjectKind::BinaryData, &file)]);
}

#[test]
fn a_part_another_part_opens_is_scanned_and_only_that_format_is_not_opened_where_it_starts() {
    let inside = set_of(20);
    let carried = [set_of(100), inside.clone()].concat();
    let part = Scanned {
        depth: 1,
        ..the_file(ObjectKind::BinaryData, &carried)
    };
    let set = |bytes: &[u8]| Scanned {
        depth: 2,
        ..a_set_only_debar_opens(bytes.length())
    };

    let ordinary = PartRole::Child {
        kind: None,
        found_by: FoundBy::TheReference,
    };
    let opened_by_another = |format| PartRole::ChildAnotherPartOpensAs { format };

    for (role, expected) in [
        (ordinary, vec![set(&carried), set(&inside), part]),
        (opened_by_another(OPENED_AS), vec![set(&inside), part]),
        (
            opened_by_another(ObjectKind::Rar),
            vec![set(&carried), set(&inside), part],
        ),
    ] {
        let mut objects = below_a_carrier(role, &carried);
        objects.sort_by_key(|object| {
            (
                object.found_by == FoundBy::TheReference,
                u64::MAX - object.length,
            )
        });
        assert_eq!(objects, expected, "{role:?}");
    }
}
