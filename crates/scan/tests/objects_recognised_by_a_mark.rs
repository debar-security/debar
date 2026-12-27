#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::rc::Rc;
use std::sync::Mutex;

use debar_formats::{
    Accounts, AccountsForItself, AfterTheWindow, BoundedMemory, BytesInUse, DecodingEnd, Fact,
    FeatureSwitch, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, ObjectWindow,
    Part, PartBytes, PartRole, PartSource, PlaceOfAPart, PlacesHandedOn, ReadFrom, Stage,
    StatesBytesInUse, TakenByTheScan, nothing_left_unopened,
};
use debar_image::{
    ByteSet, Category, Digest, EngineFeature, FoundAtAnOffset, FoundBy, HashPurpose, HashSignature,
    HashedSize, Hosts, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, NotScannedRecords, ScanSettings, ScanTime, Unobserved, scan_with_modules,
};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MARK: &[u8] = b"DISKIMAGEMARK";
const OTHER_MARK: &[u8] = b"OTHERIMAGEMARK";
const DISK_IMAGE_START: &[u8] = b"DISKIMAGESTART";
const KINDS: [ObjectKind; 1] = [ObjectKind::AppleDiskImage];
const OTHER_KINDS: [ObjectKind; 1] = [ObjectKind::Iso9660];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    ToOpen { recognised_at: Option<u64> },
    ForBytesInUse { recognised_at: Option<u64> },
}

#[derive(Default)]
struct DiskImages {
    asked: Mutex<Vec<Asked>>,
    hands_on_a_disk_image: bool,
    is_switched_off: bool,
    opens_after_the_own_bytes: bool,
    hands_on: Vec<HandsOn>,
    learned_from_its_own_run: Mutex<Vec<bool>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandsOn {
    Window,
    ScatteredPart,
    PartTooLarge,
    OnlyAName,
    WindowWithoutItsPlace,
    PartFoundByDebarAlone,
    View,
    DamageAfterAWindow,
    WindowOfAChosenKind,
    PartCutShort,
    ProducedPartFoundByDebarAlone,
}

const LARGEST_FILE: usize = 500;
static CONTENT: [u8; LARGEST_FILE + 1] = [0; LARGEST_FILE + 1];
const WINDOW: ObjectWindow = ObjectWindow {
    offset: 4,
    length: 8,
};
const SCATTERED: PlaceOfAPart = PlaceOfAPart::Scattered {
    told_apart_by: [7; 32],
};

const MD5_OF_THE_SCATTERED_PART: [u8; 16] = [
    0x44, 0x10, 0x18, 0x52, 0x52, 0x08, 0x45, 0x77, 0x05, 0xbf, 0x09, 0xa8, 0xee, 0x3c, 0x10, 0x93,
];

struct OtherImages {
    asks_after: PlaceOfAPart,
    for_a_part_found_by: FoundBy,
    was_handed_on: Mutex<Vec<bool>>,
}

impl HandsOn {
    const fn place(self) -> PlaceOfAPart {
        match self {
            Self::ScatteredPart => SCATTERED,
            Self::Window
            | Self::PartTooLarge
            | Self::OnlyAName
            | Self::WindowWithoutItsPlace
            | Self::PartFoundByDebarAlone
            | Self::View
            | Self::DamageAfterAWindow
            | Self::WindowOfAChosenKind
            | Self::PartCutShort
            | Self::ProducedPartFoundByDebarAlone => PlaceOfAPart::Window(WINDOW),
        }
    }

    fn output<'o>(self, context: &ModuleContext) -> ModuleOutput<'o> {
        let window = child(PartBytes::Window {
            offset: WINDOW.offset,
            length: WINDOW.length,
        });
        let owed = context.content_owed().lying_at(self.place());
        match self {
            Self::Window | Self::DamageAfterAWindow => owed.handed_on_as(window),
            Self::PartFoundByDebarAlone => owed.handed_on_as(Part {
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                },
                ..decoded(20)
            }),
            Self::ProducedPartFoundByDebarAlone => owed.handed_on_as(Part {
                bytes: PartBytes::Produced(vec![0; 20]),
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                },
            }),
            Self::WindowOfAChosenKind => owed.handed_on_as(Part {
                role: PartRole::Child {
                    kind: Some(ObjectKind::BinaryData),
                    found_by: FoundBy::TheReference,
                },
                ..window
            }),
            Self::PartCutShort => owed.handed_on_as(child(PartBytes::Decoded {
                kept: Rc::new(CONTENT.get(..20).unwrap()),
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::BeforeIt,
            })),
            Self::View => owed.handed_on_as(Part {
                role: PartRole::View {
                    matched_as: ObjectKind::BinaryData,
                    of: debar_formats::ViewOf::TheObject,
                },
                ..window
            }),
            Self::ScatteredPart => owed.handed_on_as(decoded(20)),
            Self::PartTooLarge => owed.handed_on_as(decoded(LARGEST_FILE + 1)),
            Self::OnlyAName => owed.named_by(Fact::BrokenStructure { at: 4 }),
            Self::WindowWithoutItsPlace => {
                owed.was_never_of_this_format("the part goes on without saying where it lies");
                ModuleOutput::Part(window)
            }
        }
    }
}

fn child(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }
}

fn decoded<'o>(length: usize) -> Part<'o> {
    child(PartBytes::Decoded {
        kept: Rc::new(CONTENT.get(..length).unwrap()),
        from: ReadFrom::BytesOtherPartsHold,
        ended: DecodingEnd::WhereTheFormatEndsIt,
    })
}

struct DiskImageHandedOn {
    at: Option<u64>,
    then: std::vec::IntoIter<HandsOn>,
    is_damaged: bool,
}

impl<'o> PartSource<'o> for DiskImageHandedOn {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(offset) = self.at.take() {
            return Ok(Some(ModuleOutput::Part(Part {
                bytes: PartBytes::Window { offset, length: 8 },
                role: PartRole::Child {
                    kind: Some(ObjectKind::AppleDiskImage),
                    found_by: FoundBy::TheReference,
                },
            })));
        }
        if std::mem::take(&mut self.is_damaged) {
            return Err(ModuleError::Damaged { at: 0 });
        }
        Ok(self.then.next().map(|part| {
            self.is_damaged = part == HandsOn::DamageAfterAWindow;
            part.output(context)
        }))
    }
}

impl FormatModule for DiskImages {
    fn kinds(&self) -> &[ObjectKind] {
        &KINDS
    }

    fn stage(&self) -> Stage {
        if self.opens_after_the_own_bytes {
            Stage::AfterOwnBytes
        } else {
            Stage::BeforeOwnBytes
        }
    }

    fn opens_an_object_again_at_each_mark(&self) -> bool {
        true
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        self.is_switched_off.then_some(FeatureSwitch {
            feature: EngineFeature::ArchiveDmg,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let recognised_at = object.recognised_at();
        self.asked
            .lock()
            .unwrap()
            .push(Asked::ToOpen { recognised_at });
        Ok(Box::new(DiskImageHandedOn {
            at: recognised_at.filter(|_| self.hands_on_a_disk_image),
            then: self.hands_on.clone().into_iter(),
            is_damaged: false,
        }))
    }
}

impl StatesBytesInUse for DiskImages {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        _: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        self.asked.lock().unwrap().push(Asked::ForBytesInUse {
            recognised_at: object.recognised_at(),
        });
        let mut learned = self.learned_from_its_own_run.lock().unwrap();
        for part in &self.hands_on {
            learned.push(object.was_handed_on(&part.place(), FoundBy::DebarAlone)?);
        }
        Ok(BytesInUse::Stated)
    }
}

impl OtherImages {
    fn learn_from(&self, object: &Object<'_>) -> Result<(), InputError> {
        let was_handed_on = object.was_handed_on(&self.asks_after, self.for_a_part_found_by)?;
        self.was_handed_on.lock().unwrap().push(was_handed_on);
        Ok(())
    }
}

impl FormatModule for OtherImages {
    fn kinds(&self) -> &[ObjectKind] {
        &OTHER_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        self.learn_from(&object)?;
        Ok(Box::new(DiskImageHandedOn {
            at: None,
            then: Vec::new().into_iter(),
            is_damaged: false,
        }))
    }
}

impl StatesBytesInUse for OtherImages {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        _: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        self.learn_from(object)?;
        Ok(BytesInUse::Stated)
    }
}

fn image() -> Vec<u8> {
    image_with(|_| {})
}

fn image_with(added: impl FnOnce(&mut ImageBuilder)) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    added(&mut builder);
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(
        MagicTable::Files,
        0,
        DISK_IMAGE_START,
        ObjectKind::AppleDiskImage,
    );
    for (kind, found_at_an_offset) in [
        (ObjectKind::BinaryData, None),
        (
            ObjectKind::Iso9660,
            Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
        ),
        (
            ObjectKind::AppleDiskImage,
            Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
        ),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank {
                    priority: u32::from(kind.code()),
                    always_replaces: found_at_an_offset.is_some(),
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
    for (mark, found) in [
        (MARK, ObjectKind::AppleDiskImage),
        (OTHER_MARK, ObjectKind::Iso9660),
    ] {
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
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn asked_of(module: DiskImages, object: &[u8]) -> Vec<Asked> {
    scan(&image(), &[&module], object, &settings());
    module.asked.into_inner().unwrap()
}

fn disk_images_that_hand_on(hands_on: &[HandsOn]) -> DiskImages {
    DiskImages {
        hands_on: hands_on.to_vec(),
        ..DiskImages::default()
    }
}

fn a_disk_image_and_then_another() -> Vec<u8> {
    [&[0; 40][..], MARK, &[0; 47], OTHER_MARK].concat()
}

fn whether_the_other_learns_of(
    place: PlaceOfAPart,
    disk_images: &DiskImages,
    object: &[u8],
) -> Vec<bool> {
    what_the_other_learns(
        asking(place, FoundBy::TheReference),
        disk_images,
        object,
        &settings(),
    )
}

fn asking(asks_after: PlaceOfAPart, for_a_part_found_by: FoundBy) -> OtherImages {
    OtherImages {
        asks_after,
        for_a_part_found_by,
        was_handed_on: Mutex::default(),
    }
}

fn what_the_other_learns(
    others: OtherImages,
    disk_images: &DiskImages,
    object: &[u8],
    settings: &ScanSettings<'_>,
) -> Vec<bool> {
    scan(&image(), &[disk_images, &others], object, settings);
    others.was_handed_on.into_inner().unwrap()
}

fn settings() -> ScanSettings<'static> {
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.largest_file = Some(u64::try_from(LARGEST_FILE).unwrap());
    settings
}

fn scan(image: &[u8], modules: &[&dyn FormatModule], object: &[u8], settings: &ScanSettings<'_>) {
    let image = Image::open(image).unwrap();
    scan_with_modules(
        &image,
        &object,
        settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
}

#[test]
fn a_module_learns_for_each_mark_where_its_object_was_recognised() {
    let object = [&[0; 40][..], MARK, &[0; 47], MARK, &[0; 9]].concat();
    let run_for = |offset| {
        let recognised_at = Some(offset);
        [
            Asked::ToOpen { recognised_at },
            Asked::ForBytesInUse { recognised_at },
        ]
    };

    assert_eq!(
        asked_of(DiskImages::default(), &object),
        [run_for(40), run_for(100)].concat()
    );
}

#[test]
fn a_run_after_the_objects_own_bytes_is_not_for_a_mark_found_in_them() {
    let disk_images = DiskImages {
        opens_after_the_own_bytes: true,
        ..DiskImages::default()
    };
    let object = [DISK_IMAGE_START, &[0; 40], OTHER_MARK].concat();
    let recognised_at = None;

    assert_eq!(
        asked_of(disk_images, &object),
        [
            Asked::ToOpen { recognised_at },
            Asked::ForBytesInUse { recognised_at }
        ]
    );
}

#[test]
fn an_object_typed_by_its_first_bytes_was_recognised_by_no_mark() {
    let recognised_at = None;

    assert_eq!(
        asked_of(
            DiskImages::default(),
            &[DISK_IMAGE_START, &[0; 40]].concat()
        ),
        [
            Asked::ToOpen { recognised_at },
            Asked::ForBytesInUse { recognised_at }
        ]
    );
}

#[test]
fn a_part_of_an_object_recognised_by_a_mark_was_recognised_by_none() {
    let module = DiskImages {
        hands_on_a_disk_image: true,
        ..DiskImages::default()
    };

    assert_eq!(
        asked_of(module, &[&[0; 40][..], MARK].concat()),
        [
            Asked::ToOpen {
                recognised_at: Some(40)
            },
            Asked::ToOpen {
                recognised_at: None
            },
            Asked::ForBytesInUse {
                recognised_at: None
            },
            Asked::ForBytesInUse {
                recognised_at: Some(40)
            },
        ]
    );
}

#[test]
fn a_module_learns_which_parts_an_earlier_run_on_its_object_handed_on() {
    let object = a_disk_image_and_then_another();
    let disk_images =
        || disk_images_that_hand_on(&[HandsOn::ScatteredPart, HandsOn::Window, HandsOn::Window]);
    let another_window = |offset, length| {
        PlaceOfAPart::Window(ObjectWindow {
            offset: WINDOW.offset + offset,
            length: WINDOW.length + length,
        })
    };

    for place in [PlaceOfAPart::Window(WINDOW), SCATTERED] {
        assert_eq!(
            whether_the_other_learns_of(place, &disk_images(), &object),
            [true, true],
            "{place:?}"
        );
    }
    for place in [
        another_window(1, 0),
        another_window(0, 1),
        PlaceOfAPart::Scattered {
            told_apart_by: [8; 32],
        },
    ] {
        assert_eq!(
            whether_the_other_learns_of(place, &disk_images(), &object),
            [false, false],
            "{place:?}"
        );
    }
}

#[test]
fn a_module_learns_the_same_of_earlier_runs_where_no_account_is_kept() {
    let mut without_accounts = settings();
    without_accounts.not_scanned = NotScannedRecords::Dropped;

    assert_eq!(
        what_the_other_learns(
            asking(SCATTERED, FoundBy::TheReference),
            &disk_images_that_hand_on(&[HandsOn::ScatteredPart]),
            &a_disk_image_and_then_another(),
            &without_accounts,
        ),
        [true]
    );
}

#[test]
fn a_part_the_scan_did_not_take_was_not_handed_on() {
    let object = a_disk_image_and_then_another();

    for left_out in [
        HandsOn::PartTooLarge,
        HandsOn::OnlyAName,
        HandsOn::WindowWithoutItsPlace,
        HandsOn::View,
        HandsOn::WindowOfAChosenKind,
        HandsOn::PartCutShort,
    ] {
        let learned = whether_the_other_learns_of(
            left_out.place(),
            &disk_images_that_hand_on(&[left_out]),
            &object,
        );

        assert_eq!(learned.first(), Some(&false), "{left_out:?}");
        assert!(!learned.contains(&true), "{left_out:?}");
    }
}

#[test]
fn a_run_that_found_nothing_did_not_run_or_comes_later_handed_nothing_on() {
    let place = PlaceOfAPart::Window(WINDOW);
    let hands_a_window_on = || disk_images_that_hand_on(&[HandsOn::Window]);
    let before_it = [&[0; 40][..], OTHER_MARK, &[0; 47], MARK].concat();
    let switched_off = DiskImages {
        is_switched_off: true,
        ..hands_a_window_on()
    };

    for (disk_images, object) in [
        (DiskImages::default(), a_disk_image_and_then_another()),
        (switched_off, a_disk_image_and_then_another()),
        (hands_a_window_on(), before_it),
    ] {
        assert_eq!(
            whether_the_other_learns_of(place, &disk_images, &object),
            [false, false]
        );
    }
}

#[test]
fn a_module_learns_of_every_earlier_run_and_never_of_its_own() {
    let two_marks = [&[0; 40][..], MARK, &[0; 47], MARK, &[0; 47], OTHER_MARK].concat();
    let disk_images = disk_images_that_hand_on(&[HandsOn::Window]);

    assert_eq!(
        whether_the_other_learns_of(PlaceOfAPart::Window(WINDOW), &disk_images, &two_marks),
        [true, true]
    );
    assert_eq!(
        disk_images.learned_from_its_own_run.into_inner().unwrap(),
        [false, true]
    );
}

#[test]
fn a_part_of_an_object_with_earlier_runs_has_none_of_its_own() {
    let mut places = PlacesHandedOn::within(&BoundedMemory::bounded_by(None));
    places.note(SCATTERED, TakenByTheScan::Scanned, &WorkMeter::unlimited());
    let mut object = Object::borrowed(&OTHER_MARK, WorkMeter::unlimited());
    object.note_a_run_that_handed_on(places);

    assert!(
        object
            .was_handed_on(&SCATTERED, FoundBy::TheReference)
            .unwrap()
    );
    assert!(
        object
            .read_again_on(WorkMeter::unlimited())
            .was_handed_on(&SCATTERED, FoundBy::TheReference)
            .unwrap()
    );
    assert!(
        !object
            .window(0, 4)
            .unwrap()
            .was_handed_on(&SCATTERED, FoundBy::TheReference)
            .unwrap()
    );
}

#[test]
fn a_place_without_room_or_work_to_note_it_was_not_handed_on() {
    let noted_within = |most_bytes, units| {
        let mut places = PlacesHandedOn::within(&BoundedMemory::bounded_by(most_bytes));
        places.note(
            SCATTERED,
            TakenByTheScan::Scanned,
            &WorkMeter::allowing(units),
        );
        let mut object = Object::borrowed(&OTHER_MARK, WorkMeter::unlimited());
        object.note_a_run_that_handed_on(places);
        object
            .was_handed_on(&SCATTERED, FoundBy::TheReference)
            .unwrap()
    };

    assert!(noted_within(Some(4096), 1000));
    assert!(!noted_within(Some(1), 1000));
    assert!(!noted_within(Some(4096), 1));
}

#[test]
fn asking_for_a_place_is_charged_for_each_earlier_run() {
    let spent_after = |runs: usize| {
        let work = WorkMeter::unlimited();
        let mut object = Object::borrowed(&OTHER_MARK, work.clone());
        for _ in 0..runs {
            object.note_a_run_that_handed_on(PlacesHandedOn::within(&BoundedMemory::bounded_by(
                None,
            )));
        }
        assert!(
            !object
                .was_handed_on(&SCATTERED, FoundBy::TheReference)
                .unwrap()
        );
        work.spent()
    };

    assert_eq!(spent_after(0), 0);
    assert!(spent_after(1) > 0);
    assert_eq!(spent_after(3), 3 * spent_after(1));
}

#[test]
fn a_part_that_waits_as_extra_content_spares_only_another_reading_found_by_debar_alone() {
    let mut without_a_queue = settings();
    without_a_queue.limits.extra_content.most_files = 0;

    for (found_by, settings, expected) in [
        (FoundBy::DebarAlone, settings(), true),
        (FoundBy::TheReference, settings(), false),
        (FoundBy::DebarAlone, without_a_queue, false),
        (FoundBy::TheReference, without_a_queue, false),
    ] {
        let part = HandsOn::PartFoundByDebarAlone;
        let learned = what_the_other_learns(
            asking(part.place(), found_by),
            &disk_images_that_hand_on(&[part]),
            &a_disk_image_and_then_another(),
            &settings,
        );
        assert_eq!(learned.first(), Some(&expected), "{found_by:?}");
    }
}

#[test]
fn a_place_taken_twice_is_told_by_the_part_that_was_scanned() {
    for hands_on in [
        [HandsOn::PartFoundByDebarAlone, HandsOn::Window],
        [HandsOn::Window, HandsOn::PartFoundByDebarAlone],
    ] {
        assert_eq!(
            whether_the_other_learns_of(
                PlaceOfAPart::Window(WINDOW),
                &disk_images_that_hand_on(&hands_on),
                &a_disk_image_and_then_another()
            ),
            [true, true]
        );
    }
}

#[test]
fn what_a_run_handed_on_before_it_met_damage_was_handed_on() {
    assert_eq!(
        whether_the_other_learns_of(
            PlaceOfAPart::Window(WINDOW),
            &disk_images_that_hand_on(&[HandsOn::DamageAfterAWindow]),
            &a_disk_image_and_then_another()
        )
        .first(),
        Some(&true)
    );
}

#[test]
fn places_are_held_within_the_memory_for_regenerated_reading() {
    let mut without_room = settings();
    without_room.limits.most_regenerated_reading_memory = Some(1);

    assert_eq!(
        what_the_other_learns(
            asking(PlaceOfAPart::Window(WINDOW), FoundBy::TheReference),
            &disk_images_that_hand_on(&[HandsOn::Window]),
            &a_disk_image_and_then_another(),
            &without_room,
        ),
        [false, false]
    );
}

#[test]
fn noting_a_place_among_many_is_charged_more_than_noting_one() {
    let spent_on = |places_noted: usize| {
        let work = WorkMeter::unlimited();
        let mut places = PlacesHandedOn::within(&BoundedMemory::bounded_by(None));
        for _ in 0..places_noted {
            places.note(SCATTERED, TakenByTheScan::Scanned, &work);
        }
        work.spent()
    };

    assert!(spent_on(1) > 0);
    assert!(spent_on(1024) > 2 * 1024 * spent_on(1));
}

#[test]
fn a_part_the_databases_trust_was_handed_on() {
    let trusting_what_it_lists = image_with(|builder| {
        for purpose in [
            HashPurpose::WholeObjectDetection,
            HashPurpose::WholeObjectTrust,
        ] {
            builder
                .add_hash_signature(&HashSignature {
                    purpose,
                    category: Category::Malware,
                    size: HashedSize::Exactly(20),
                    digest: Digest::Md5(MD5_OF_THE_SCATTERED_PART),
                    name: "Twenty.Zeros",
                    indicator: Indicator::Strong,
                })
                .unwrap();
        }
    });
    let others = asking(SCATTERED, FoundBy::TheReference);

    scan(
        &trusting_what_it_lists,
        &[
            &disk_images_that_hand_on(&[HandsOn::ScatteredPart]),
            &others,
        ],
        &a_disk_image_and_then_another(),
        &settings(),
    );

    assert_eq!(others.was_handed_on.into_inner().unwrap(), [true, true]);
}

#[test]
fn a_part_the_queue_of_extra_content_left_out_was_not_handed_on() {
    let object = a_disk_image_and_then_another();
    let judging_whether_the_object_is_trusted = image_with(|builder| {
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(object.len()).unwrap()),
                digest: Digest::Md5([0; 16]),
                name: "Another.Of.Its.Size",
                indicator: Indicator::Strong,
            })
            .unwrap();
    });
    let mut without_files = settings();
    without_files.limits.extra_content.most_files = 0;
    let mut without_room = settings();
    without_room.limits.extra_content.most_bytes_held = 0;
    let mut without_time = settings();
    without_time.limits.extra_content.longest_added_scan = ScanTime::from_milliseconds(0);

    for (left_out_for_want_of, settings, expected) in [
        ("nothing", settings(), true),
        ("files", without_files, false),
        ("room", without_room, false),
        ("time", without_time, false),
    ] {
        let part = HandsOn::ProducedPartFoundByDebarAlone;
        let others = asking(part.place(), FoundBy::DebarAlone);
        scan(
            &judging_whether_the_object_is_trusted,
            &[&disk_images_that_hand_on(&[part]), &others],
            &object,
            &settings,
        );
        assert_eq!(
            others.was_handed_on.into_inner().unwrap().first(),
            Some(&expected),
            "{left_out_for_want_of}"
        );
    }
}
