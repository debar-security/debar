#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, Ordering};

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, Object, PartSource, Stage,
};
use debar_image::{
    ByteSet, Category, ContentSubsignature, EmbeddedObject, Expression, FoundAtAnOffset,
    HeldStarts, Hosts, Image, ImageBuilder, Indicator, KindCondition, KindDescription,
    LogicalConditions, LogicalOutcome, LogicalSignature, MagicTable, MaskedByte, ObjectKind,
    OffsetsRecorded, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, Subsignature, TypeFinding, TypingRules,
};
use debar_scan::{
    DeepestLevel, FinishedObject, FormatModules, Limit, Matching, ObjectObserver, ScanReport,
    ScanSettings, Unobserved, scan, scan_with_modules,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const MATCHED_AGAIN: SignatureGroup = SignatureGroup(3);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MOST_FOUND_AT_OFFSETS: u32 = 3;
const PARTITIONED_START: &[u8] = b"\x00PARTITIONED";
const HIGH_RANK_MARK: &[u8] = b"HIGHRANKMARK";
const DISK_IMAGE_MARK: &[u8] = b"DISKIMAGEMARK";
const ARCHIVE_MARK: &[u8] = b"ARCHIVEMARK";
const INSTALLER_MARK: &[u8] = b"INSTALLERMARK";
const RETYPING_MARK: &[u8] = b"RETYPINGMARK";
const RESCANNED: &[u8] = b"RESCANNEDBODY";
const FOUND_WHEN_MATCHED_AGAIN: &[u8] = b"MATCHEDAGAINBODY";
const RANK_ABOVE_EVERY_OTHER_KIND_S: u32 = 1 << 20;

fn exactly(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn matched_in(group: SignatureGroup, kind: ObjectKind) -> KindDescription {
    KindDescription {
        format_name: "kind".to_owned(),
        groups: vec![group],
        recognition: RecognitionRank {
            priority: u32::from(kind.code()),
            ..RecognitionRank::default()
        },
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types: true,
        },
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable: false,
    }
}

fn describe_kinds(builder: &mut ImageBuilder) {
    for kind in [
        ObjectKind::Text,
        ObjectKind::Pdf,
        ObjectKind::Rar,
        ObjectKind::GuidPartitionTable,
    ] {
        builder.describe_object_kind(kind, matched_in(GENERIC, kind));
    }
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            matched_again_as: Some(ObjectKind::Untyped),
            ..matched_in(GENERIC, ObjectKind::BinaryData)
        },
    );
    builder.describe_object_kind(
        ObjectKind::Untyped,
        matched_in(MATCHED_AGAIN, ObjectKind::Untyped),
    );
    builder.describe_object_kind(
        ObjectKind::Html,
        KindDescription {
            recognition: RecognitionRank {
                priority: RANK_ABOVE_EVERY_OTHER_KIND_S,
                ..RecognitionRank::default()
            },
            ..matched_in(GENERIC, ObjectKind::Html)
        },
    );
    builder.describe_object_kind(
        ObjectKind::AppleDiskImage,
        KindDescription {
            found_at_an_offset: Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
            ..matched_in(GENERIC, ObjectKind::AppleDiskImage)
        },
    );
    builder.describe_object_kind(
        ObjectKind::Gzip,
        KindDescription {
            found_in_full_scan_retypes: vec![ObjectKind::BinaryData],
            ..matched_in(GENERIC, ObjectKind::Gzip)
        },
    );
    for (kind, scanned_as) in [
        (ObjectKind::RarSelfExtracting, ObjectKind::Rar),
        (ObjectKind::NullsoftInstaller, ObjectKind::Text),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                    object: EmbeddedObject {
                        scanned_as,
                        starts_before_the_match: 0,
                        recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                        held_starts: HeldStarts::CompletingStartFirst,
                    },
                    hosts: Hosts::NotIn(vec![ObjectKind::Rar]),
                }),
                ..matched_in(GENERIC, kind)
            },
        );
    }
}

fn add_logical(
    builder: &mut ImageBuilder,
    (group, name, body): (SignatureGroup, &str, &[u8]),
    conditions: &LogicalConditions,
) {
    builder
        .add_logical_signature(&LogicalSignature {
            group,
            category: Category::Malware,
            name,
            indicator: Indicator::Strong,
            outcome: LogicalOutcome::Detection,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[Subsignature::Content(ContentSubsignature {
                in_either_case: false,
                placement: Placement::Anywhere,
                patterns: vec![exactly(body)],
            })],
            conditions,
        })
        .unwrap();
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
        most_found_at_offsets: MOST_FOUND_AT_OFFSETS,
    });
    builder.add_type_magic(
        MagicTable::Files,
        0,
        PARTITIONED_START,
        ObjectKind::GuidPartitionTable,
    );
    describe_kinds(&mut builder);
    for (mark, found) in [
        (HIGH_RANK_MARK, ObjectKind::Html),
        (DISK_IMAGE_MARK, ObjectKind::AppleDiskImage),
        (ARCHIVE_MARK, ObjectKind::RarSelfExtracting),
        (INSTALLER_MARK, ObjectKind::NullsoftInstaller),
        (RETYPING_MARK, ObjectKind::Gzip),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exactly(mark),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    add_logical(
        &mut builder,
        (GENERIC, "Test.Rescanned", RESCANNED),
        &LogicalConditions {
            handler_type: Some(KindCondition::Kind(ObjectKind::Pdf)),
            ..LogicalConditions::default()
        },
    );
    add_logical(
        &mut builder,
        (MATCHED_AGAIN, "Test.MatchedAgain", FOUND_WHEN_MATCHED_AGAIN),
        &LogicalConditions::default(),
    );
    builder.finish().unwrap()
}

fn holding(start: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut object = start.to_vec();
    object.resize(32, b'.');
    for part in parts {
        object.extend_from_slice(part);
        object.extend_from_slice(b"........");
    }
    object
}

fn binary_holding(parts: &[&[u8]]) -> Vec<u8> {
    holding(b"\x00\x00\x00\x00binary", parts)
}

#[derive(Default)]
struct KindsFinished {
    of_the_file: Option<ObjectKind>,
    inside_it: Vec<Option<ObjectKind>>,
}

impl ObjectObserver for KindsFinished {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.parent.is_none() {
            self.of_the_file = object.kind;
        } else {
            self.inside_it.push(object.kind);
        }
    }
}

fn scanned(object: &[u8], settings: &ScanSettings<'_>) -> (ScanReport, KindsFinished) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut finished = KindsFinished::default();
    let report = scan(&image, &object, settings, &mut finished);
    (report, finished)
}

fn every_match() -> ScanSettings<'static> {
    ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    }
}

#[test]
fn a_mark_of_a_kind_nothing_opens_still_hides_a_lesser_mark_behind_it() {
    let seen_first = holding(PARTITIONED_START, &[DISK_IMAGE_MARK, HIGH_RANK_MARK]);
    let hidden = holding(PARTITIONED_START, &[HIGH_RANK_MARK, DISK_IMAGE_MARK]);

    let (_, seen_first) = scanned(&seen_first, &every_match());
    let (_, hidden) = scanned(&hidden, &every_match());

    assert_eq!(seen_first.of_the_file, Some(ObjectKind::AppleDiskImage));
    assert_eq!(hidden.of_the_file, Some(ObjectKind::GuidPartitionTable));
}

#[test]
fn the_first_find_of_a_kind_past_the_count_needs_no_room_in_any_open_object() {
    let one_of_another_kind_past_the_count =
        [ARCHIVE_MARK, ARCHIVE_MARK, ARCHIVE_MARK, INSTALLER_MARK];
    let object = binary_holding(&[&one_of_another_kind_past_the_count[..], &[RESCANNED]].concat());
    let mut settings = every_match();
    settings.limits.matching.held_type_finds = Some(1);

    let (report, finished) = scanned(&object, &settings);

    assert!(
        finished.inside_it.contains(&Some(ObjectKind::Pdf)),
        "{:?}",
        finished.inside_it
    );
    assert!(
        report
            .limits
            .iter()
            .all(|event| event.limit != Limit::HeldTypeFinds),
        "{:?}",
        report.limits
    );
}

#[test]
fn an_object_whose_rescan_is_refused_keeps_the_kind_its_first_bytes_gave() {
    let object = binary_holding(&[RESCANNED, RETYPING_MARK]);
    let mut no_deeper = every_match();
    no_deeper.limits.deepest_level = DeepestLevel::new(0).unwrap();

    let (_, rescanned) = scanned(&object, &every_match());
    let (refused_report, refused) = scanned(&object, &no_deeper);

    assert_eq!(rescanned.of_the_file, Some(ObjectKind::Gzip));
    assert_eq!(refused.of_the_file, Some(ObjectKind::BinaryData));
    assert!(
        refused_report
            .limits
            .iter()
            .any(|event| event.limit == Limit::DeepestLevel)
    );
}

#[derive(Default)]
struct OpenedAfterTheOwnBytes(AtomicBool);

impl FormatModule for OpenedAfterTheOwnBytes {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::BinaryData]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        _: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        self.0.store(true, Ordering::Relaxed);
        Err(ModuleError::Damaged { at: 0 })
    }
}

fn is_opened_after_its_own_bytes(object: &[u8]) -> bool {
    let image = image();
    let image = Image::open(&image).unwrap();
    let module = OpenedAfterTheOwnBytes::default();
    scan_with_modules(
        &image,
        &object,
        &ScanSettings::default(),
        FormatModules::new(&[&module]),
        &mut Unobserved,
    );
    module.0.into_inner()
}

#[test]
fn a_detection_when_matched_again_ends_the_scan_for_the_first_match_before_the_object_is_opened() {
    assert!(is_opened_after_its_own_bytes(&binary_holding(&[])));
    assert!(!is_opened_after_its_own_bytes(&binary_holding(&[
        FOUND_WHEN_MATCHED_AGAIN
    ])));
}

#[test]
fn a_detection_in_a_rescan_ends_the_scan_for_the_first_match_before_what_was_found_is_opened() {
    let object = binary_holding(&[RESCANNED, ARCHIVE_MARK]);

    let (_, every) = scanned(&object, &every_match());
    let (_, first) = scanned(&object, &ScanSettings::default());

    assert!(every.inside_it.contains(&Some(ObjectKind::Rar)));
    assert!(
        !first.inside_it.contains(&Some(ObjectKind::Rar)),
        "{:?}",
        first.inside_it
    );
}
