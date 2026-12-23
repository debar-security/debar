#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::sync::Mutex;

use debar_formats::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, FormatModule, ModuleContext,
    ModuleError, ModuleOutput, Object, ObjectWindow, Part, PartBytes, PartRole, PartSource, Stage,
    StatesBytesInUse,
};
use debar_image::{
    ByteSet, Category, FoundAtAnOffset, FoundBy, Hosts, Image, ImageBuilder, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{FormatModules, NotScannedRecords, ScanSettings, Unobserved, scan_with_modules};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MARK: &[u8] = b"DISKIMAGEMARK";
const DISK_IMAGE_START: &[u8] = b"DISKIMAGESTART";
const KINDS: [ObjectKind; 1] = [ObjectKind::AppleDiskImage];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    ToOpen { recognised_at: Option<u64> },
    ForBytesInUse { recognised_at: Option<u64> },
}

#[derive(Default)]
struct DiskImages {
    asked: Mutex<Vec<Asked>>,
    hands_on_a_disk_image: bool,
}

struct DiskImageHandedOn {
    at: Option<u64>,
}

impl<'o> PartSource<'o> for DiskImageHandedOn {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.at.take().map(|offset| {
            ModuleOutput::Part(Part {
                bytes: PartBytes::Window { offset, length: 8 },
                role: PartRole::Child {
                    kind: Some(ObjectKind::AppleDiskImage),
                    found_by: FoundBy::TheReference,
                },
            })
        }))
    }
}

impl FormatModule for DiskImages {
    fn kinds(&self) -> &[ObjectKind] {
        &KINDS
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
        let recognised_at = object.recognised_at();
        self.asked
            .lock()
            .unwrap()
            .push(Asked::ToOpen { recognised_at });
        Ok(Box::new(DiskImageHandedOn {
            at: recognised_at.filter(|_| self.hands_on_a_disk_image),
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
                found: ObjectKind::AppleDiskImage,
                required: None,
            }),
        })
        .unwrap();
    builder.finish().unwrap()
}

fn asked_of(module: DiskImages, object: &[u8]) -> Vec<Asked> {
    let image = image();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&module];
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    scan_with_modules(
        &image,
        &object,
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    module.asked.into_inner().unwrap()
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
