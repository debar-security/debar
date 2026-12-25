#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_formats::{
    Accounts, AccountsForItself, FormatModule, JudgedWhole, Limit, ModuleContext, ModuleError,
    ModuleOutput, Object, ObjectWindow, Part, PartBytes, PartRole, PartSource, RawSectors, Stage,
};
use debar_image::{
    ByteSet, Category, FoundAtAnOffset, FoundBy, Hosts, Image, ImageBuilder, KindDescription,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    Completion, FormatModules, NotScannedRecords, ScanSettings, Unobserved, scan_with_modules,
};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MARK: &[u8] = b"DISKIMAGEMARK";
const CONTENTS: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 0];
const KINDS: [ObjectKind; 1] = [ObjectKind::AppleDiskImage];
const SECTOR: usize = 2048;
const BLOCK: usize = 8 * SECTOR;
const NAMED: &str = "Content(\"bytes-in-use\") NotAccountedFor";

#[derive(Default, Clone, Copy)]
struct DiskImages {
    judged: Option<JudgedWhole>,
    names_a_limit: bool,
}

struct PartBehindTheMark {
    at: Option<u64>,
    names_a_limit: bool,
}

impl<'o> PartSource<'o> for PartBehindTheMark {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.names_a_limit {
            context.reached_beyond_the_reference(Limit::ExtraContentFailed);
        }
        Ok(self.at.take().map(|offset| {
            ModuleOutput::Part(Part {
                bytes: PartBytes::Window {
                    offset,
                    length: as_u64(CONTENTS.len()),
                },
                role: PartRole::Child {
                    kind: Some(ObjectKind::BinaryData),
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
        AccountsForItself::ByItsPartsAndAllThatLiesBesideThem
    }

    fn opens_an_object_again_at_each_mark(&self) -> bool {
        true
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mark_at = object.recognised_at().unwrap();
        if let (Some(accounts), Some(judged)) = (context.accounts(), self.judged) {
            judge(accounts, judged, mark_at);
        }
        Ok(Box::new(PartBehindTheMark {
            at: Some(mark_at + as_u64(MARK.len())),
            names_a_limit: self.names_a_limit,
        }))
    }
}

fn as_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap()
}

fn judge(accounts: &Accounts, judged: JudgedWhole, mark_at: u64) {
    accounts.read_as_structure(ObjectWindow {
        offset: mark_at,
        length: as_u64(MARK.len()),
    });
    accounts.is_to_be_judged_whole(judged);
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
                    as_kind: Some(ObjectKind::BinaryData),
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

fn left(module: DiskImages, object: &[u8]) -> Vec<String> {
    let image = image();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    let report = scan_with_modules(
        &image,
        &object,
        &settings,
        FormatModules::new(&[&module]),
        &mut Unobserved,
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    report
        .not_scanned
        .iter()
        .map(|left| format!("{:?} {:?}", left.what, left.cause))
        .chain(
            report
                .limits
                .iter()
                .map(|limit| format!("{:?}", limit.limit)),
        )
        .collect()
}

fn two_volumes() -> Vec<u8> {
    let mut object = vec![0; BLOCK];
    for at in [SECTOR, 5 * SECTOR] {
        object[at..at + MARK.len()].copy_from_slice(MARK);
        object[at + MARK.len()..][..CONTENTS.len()].copy_from_slice(CONTENTS);
    }
    object
}

fn judging(from: usize, end: usize) -> DiskImages {
    DiskImages {
        judged: Some(JudgedWhole {
            from: as_u64(from),
            end: as_u64(end),
            sectors: None,
        }),
        ..DiskImages::default()
    }
}

#[test]
fn what_each_run_on_an_object_took_counts_for_the_others() {
    assert_eq!(left(judging(0, BLOCK), &two_volumes()), [""; 0]);
}

#[test]
fn a_byte_no_run_took_is_named_once() {
    for at in [0, 3 * SECTOR + 9, BLOCK - 1] {
        let mut object = two_volumes();
        object[at] = 1;
        assert_eq!(left(judging(0, BLOCK), &object), [NAMED], "{at}");
        assert_eq!(left(DiskImages::default(), &object), [""; 0], "{at}");
        let what_the_module_named = DiskImages {
            names_a_limit: true,
            ..judging(0, BLOCK)
        };
        assert!(!left(what_the_module_named, &object).contains(&NAMED.to_owned()));
    }
}

#[test]
fn a_sector_of_one_byte_repeated_holds_nothing_and_each_may_repeat_another() {
    let mut object = two_volumes();
    object[2 * SECTOR..3 * SECTOR].fill(1);
    object[3 * SECTOR..4 * SECTOR].fill(2);
    assert_eq!(left(judging(0, BLOCK), &object), [""; 0]);
}

#[test]
fn only_what_is_to_be_judged_is() {
    let mut object = two_volumes();
    object[0] = 1;
    object[BLOCK - 1] = 1;
    assert_eq!(left(judging(SECTOR, 7 * SECTOR), &object), [""; 0]);
    assert_eq!(left(judging(0, 7 * SECTOR), &object), [NAMED]);
    assert_eq!(left(judging(SECTOR, 2 * BLOCK), &object), [NAMED]);
}

#[test]
fn what_frames_the_data_of_raw_sectors_is_passed_over() {
    let sectors = RawSectors {
        data_starts_at: 16,
        data_bytes: 1024,
        sector_bytes: 2048,
    };
    let judging = DiskImages {
        judged: Some(JudgedWhole {
            from: 0,
            end: as_u64(BLOCK),
            sectors: Some(sectors),
        }),
        ..DiskImages::default()
    };
    let with = |at: usize| {
        let mut object = vec![0; BLOCK];
        let volume = [MARK, CONTENTS].concat();
        object[SECTOR + 16..][..volume.len()].copy_from_slice(&volume);
        object[at] = 1;
        object
    };
    for (at, named) in [(15, false), (17, true), (1039, true), (1040, false)] {
        assert_eq!(
            !left(judging, &with(3 * SECTOR + at)).is_empty(),
            named,
            "{at}"
        );
    }
}
