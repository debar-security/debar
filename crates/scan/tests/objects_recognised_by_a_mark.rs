#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::rc::Rc;
use std::sync::Mutex;

use debar_formats::{
    Accounts, AccountsForItself, AfterTheWindow, BoundedMemory, BytesInUse, DecodingEnd, Fact,
    FeatureSwitch, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, ObjectWindow,
    Part, PartBytes, PartRole, PartSource, PlaceOfAPart, PlacesHandedOn, ReadFrom, Stage,
    StatesBytesInUse, nothing_left_unopened,
};
use debar_image::{
    ByteSet, Category, EngineFeature, FoundAtAnOffset, FoundBy, Hosts, Image, ImageBuilder,
    KindDescription, MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding,
    TypingRules,
};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use debar_scan::{FormatModules, NotScannedRecords, ScanSettings, Unobserved, scan_with_modules};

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

struct OtherImages {
    asks_after: PlaceOfAPart,
    was_handed_on: Mutex<Vec<bool>>,
}

impl HandsOn {
    const fn place(self) -> PlaceOfAPart {
        match self {
            Self::ScatteredPart => SCATTERED,
            Self::Window | Self::PartTooLarge | Self::OnlyAName | Self::WindowWithoutItsPlace => {
                PlaceOfAPart::Window(WINDOW)
            }
        }
    }

    fn output<'o>(self, context: &ModuleContext) -> ModuleOutput<'o> {
        let window = child(PartBytes::Window {
            offset: WINDOW.offset,
            length: WINDOW.length,
        });
        let owed = context.content_owed().lying_at(self.place());
        match self {
            Self::Window => owed.handed_on_as(window),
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
        Ok(self.then.next().map(|part| part.output(context)))
    }
}

impl FormatModule for DiskImages {
    fn kinds(&self) -> &[ObjectKind] {
        &KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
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
            learned.push(object.was_handed_on(&part.place())?);
        }
        Ok(BytesInUse::Stated)
    }
}

impl OtherImages {
    fn learn_from(&self, object: &Object<'_>) -> Result<(), InputError> {
        let was_handed_on = object.was_handed_on(&self.asks_after)?;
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
    scan(&[&module], object, NotScannedRecords::Kept);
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
    let others = OtherImages {
        asks_after: place,
        was_handed_on: Mutex::default(),
    };
    scan(&[disk_images, &others], object, NotScannedRecords::Kept);
    others.was_handed_on.into_inner().unwrap()
}

fn scan(modules: &[&dyn FormatModule], object: &[u8], not_scanned: NotScannedRecords) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        not_scanned,
        ..ScanSettings::default()
    };
    settings.limits.largest_file = Some(u64::try_from(LARGEST_FILE).unwrap());
    scan_with_modules(
        &image,
        &object,
        &settings,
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
    let others = OtherImages {
        asks_after: SCATTERED,
        was_handed_on: Mutex::default(),
    };

    scan(
        &[
            &disk_images_that_hand_on(&[HandsOn::ScatteredPart]),
            &others,
        ],
        &a_disk_image_and_then_another(),
        NotScannedRecords::Dropped,
    );

    assert_eq!(others.was_handed_on.into_inner().unwrap(), [true]);
}

#[test]
fn a_part_the_scan_did_not_take_was_not_handed_on() {
    let object = a_disk_image_and_then_another();

    for left_out in [
        HandsOn::PartTooLarge,
        HandsOn::OnlyAName,
        HandsOn::WindowWithoutItsPlace,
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
    places.note(SCATTERED, &WorkMeter::unlimited());
    let mut object = Object::borrowed(&OTHER_MARK, WorkMeter::unlimited());
    object.note_a_run_that_handed_on(places);

    assert!(object.was_handed_on(&SCATTERED).unwrap());
    assert!(
        object
            .read_again_on(WorkMeter::unlimited())
            .was_handed_on(&SCATTERED)
            .unwrap()
    );
    assert!(
        !object
            .window(0, 4)
            .unwrap()
            .was_handed_on(&SCATTERED)
            .unwrap()
    );
}

#[test]
fn a_place_without_room_or_work_to_note_it_was_not_handed_on() {
    let noted_within = |most_bytes, units| {
        let mut places = PlacesHandedOn::within(&BoundedMemory::bounded_by(most_bytes));
        places.note(SCATTERED, &WorkMeter::allowing(units));
        let mut object = Object::borrowed(&OTHER_MARK, WorkMeter::unlimited());
        object.note_a_run_that_handed_on(places);
        object.was_handed_on(&SCATTERED).unwrap()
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
        assert!(!object.was_handed_on(&SCATTERED).unwrap());
        work.spent()
    };

    assert_eq!(spent_after(0), 0);
    assert!(spent_after(1) > 0);
    assert_eq!(spent_after(3), 3 * spent_after(1));
}
