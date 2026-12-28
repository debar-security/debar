#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    ByteSet, Category, ContentSubsignature, Digest, EmbeddedObject, EngineAlert, Expression,
    FoundAtAnOffset, FoundBy, HashPurpose, HashSignature, HashedSize, HeldStarts, Hosts, Image,
    ImageBuilder, Indicator, KindCondition, KindDescription, LogicalConditions, LogicalOutcome,
    LogicalSignature, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes, Pattern,
    PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup,
    Subsignature, TypeFinding, TypingRules,
};
use debar_matching::{DigestNeed, MatchingBounds, ObjectDigests};
use debar_platform::input::{FileChange, InputError, PartOfTheFileState};
use debar_scan::{
    AlertClass, Completion, DeepestLevel, ExtraContentLimits, FinishedObject, Limit, Limits,
    Matching, ObjectBytes, ObjectObserver, ScanEnding, ScanReport, ScanSettings, Sight, Verdict,
    matched_content, scan,
};
use std::cell::Cell;

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MOST_FOUND_AT_OFFSETS: u32 = 3;
const BINARY_START: &[u8] = b"\x00\x00\x00\x00binary";
const ARCHIVE_MARK: &[u8] = b"ARCHIVEMARK";
const SHORT_ARCHIVE_MARK: &[u8] = b"Q@Q@";
const ARCHIVE_HEAD: &[u8] = b"ARCHIVEHEAD";
const INSTALLER_MARK: &[u8] = b"INSTALLERMARK";
const DISK_MARK: &[u8] = b"DISKIMAGEMARK";
const RECORDED_MARK: &[u8] = b"RECORDEDMARK";
const BEYOND_THE_REFERENCE_MARK: &[u8] = b"BEYONDMARK";
const EMBEDDED_BODY: &[u8] = b"EMBEDDEDBODY";
const WEAK_BODY: &[u8] = b"WEAKBODY";
const RESCAN_BODY: &[u8] = b"RESCANBODY";
const RESCAN_AS_IT_IS_BODY: &[u8] = b"RESCANASITISBODY";
const INSIDE_BODY: &[u8] = b"INSIDEBINARYBODY";
const INSTALLER_SHIFT: u16 = 4;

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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, found: Option<FoundAtAnOffset>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                always_replaces: found.is_some(),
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

fn recognise(builder: &mut ImageBuilder, mark: &[u8], found: ObjectKind) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(mark),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found,
                required: None,
            }),
        })
        .unwrap();
}

fn add_body(builder: &mut ImageBuilder, name: &str, body: &[u8]) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(body),
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
}

fn add_weak_body(builder: &mut ImageBuilder, name: &str, body: &[u8]) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(body),
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Weak,
            },
        })
        .unwrap();
}

fn add_logical(
    builder: &mut ImageBuilder,
    name: &str,
    body: &[u8],
    conditions: &LogicalConditions,
) {
    builder
        .add_logical_signature(&LogicalSignature {
            group: GENERIC,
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
                patterns: vec![exact(body)],
            })],
            conditions,
        })
        .unwrap();
}

fn sha256_of(object: &[u8]) -> Digest {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Digest::Sha256(ObjectDigests::of(object, need).sha256.unwrap())
}

fn describe_found_beyond_the_reference(builder: &mut ImageBuilder) {
    builder.describe_object_kind(
        ObjectKind::Rar5SelfExtracting,
        KindDescription {
            format_name: "Rar5SelfExtracting".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                left_for_the_full_scan: true,
                found_by: FoundBy::DebarAlone,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::Rar,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ObjectKind::Rar]),
            }),
            executable: false,
        },
    );
}

fn describe_found_at_offsets(builder: &mut ImageBuilder) {
    let any_but_archives = Hosts::NotIn(vec![ObjectKind::Rar]);
    describe(
        builder,
        ObjectKind::RarSelfExtracting,
        Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: ObjectKind::Rar,
                starts_before_the_match: 0,
                recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: any_but_archives,
        }),
    );
    describe(
        builder,
        ObjectKind::NullsoftInstaller,
        Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: ObjectKind::NullsoftInstaller,
                starts_before_the_match: INSTALLER_SHIFT,
                recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: Hosts::OnlyIn(vec![ObjectKind::WindowsExecutable]),
        }),
    );
    describe(
        builder,
        ObjectKind::AppleDiskImage,
        Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
    );
    describe(
        builder,
        ObjectKind::ZipSelfExtracting,
        Some(FoundAtAnOffset::Recorded),
    );
}

fn image(trusted: &[&[u8]]) -> Vec<u8> {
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
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    builder.add_type_magic(MagicTable::Files, 0, ARCHIVE_HEAD, ObjectKind::Rar);
    for kind in [
        ObjectKind::Text,
        ObjectKind::BinaryData,
        ObjectKind::WindowsExecutable,
        ObjectKind::Rar,
        ObjectKind::Pdf,
    ] {
        describe(&mut builder, kind, None);
    }
    describe_found_at_offsets(&mut builder);
    describe_found_beyond_the_reference(&mut builder);
    recognise(
        &mut builder,
        BEYOND_THE_REFERENCE_MARK,
        ObjectKind::Rar5SelfExtracting,
    );
    recognise(&mut builder, ARCHIVE_MARK, ObjectKind::RarSelfExtracting);
    recognise(
        &mut builder,
        SHORT_ARCHIVE_MARK,
        ObjectKind::RarSelfExtracting,
    );
    recognise(&mut builder, INSTALLER_MARK, ObjectKind::NullsoftInstaller);
    recognise(&mut builder, DISK_MARK, ObjectKind::AppleDiskImage);
    recognise(&mut builder, RECORDED_MARK, ObjectKind::ZipSelfExtracting);
    add_body(&mut builder, "Test.Embedded", EMBEDDED_BODY);
    add_weak_body(&mut builder, "Test.Weak", WEAK_BODY);
    add_logical(
        &mut builder,
        "Test.Rescanned",
        RESCAN_BODY,
        &LogicalConditions {
            handler_type: Some(KindCondition::Kind(ObjectKind::Pdf)),
            ..LogicalConditions::default()
        },
    );
    add_logical(
        &mut builder,
        "Test.RescannedAsItIs",
        RESCAN_AS_IT_IS_BODY,
        &LogicalConditions {
            handler_type: Some(KindCondition::AnyKind),
            ..LogicalConditions::default()
        },
    );
    add_logical(
        &mut builder,
        "Test.InsideBinary",
        INSIDE_BODY,
        &LogicalConditions {
            container: Some(KindCondition::Kind(ObjectKind::BinaryData)),
            ..LogicalConditions::default()
        },
    );
    builder
        .name_engine_alert(
            EngineAlert::RecursionLimitExceeded,
            "Test.Limits.Recursion",
            Indicator::PotentiallyUnwanted,
        )
        .unwrap();
    builder
        .name_engine_alert(
            EngineAlert::FileCountLimitExceeded,
            "Test.Limits.Files",
            Indicator::PotentiallyUnwanted,
        )
        .unwrap();
    for object in trusted {
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(object.len()).unwrap()),
                digest: sha256_of(object),
                name: "Test.Trusted",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Object {
    id: u64,
    parent: Option<u64>,
    depth: u32,
    kind: Option<ObjectKind>,
    length: u64,
}

#[derive(Default)]
struct Objects(Vec<Object>);

impl ObjectObserver for Objects {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0.push(Object {
            id: object.layer.0,
            parent: object.parent.map(|parent| parent.0),
            depth: object.depth,
            kind: object.kind,
            length: object.bytes.length(),
        });
    }
}

struct Scanned {
    report: ScanReport,
    objects: Vec<Object>,
}

impl Scanned {
    fn names_on(&self, id: u64) -> Vec<&str> {
        self.report
            .reported
            .iter()
            .filter(|reported| reported.layer.0 == id)
            .map(|reported| reported.name.as_str())
            .collect()
    }

    fn children(&self) -> Vec<&Object> {
        self.objects
            .iter()
            .filter(|object| object.parent.is_some() && object.kind.is_some())
            .collect()
    }
}

fn scanned_with(image: &[u8], object: &[u8], settings: &ScanSettings<'_>) -> Scanned {
    let image = Image::open(image).unwrap();
    let mut objects = Objects::default();
    let report = scan(&image, &Held(object), settings, &mut objects);
    assert!(
        match report.completion {
            Completion::Complete => report.limits.is_empty(),
            Completion::LimitReached => !report.limits.is_empty(),
            Completion::Incomplete(_) => false,
        },
        "{:?} with limits {:?}",
        report.completion,
        report.limits
    );
    objects.0.sort_by_key(|object| object.id);
    Scanned {
        report,
        objects: objects.0,
    }
}

fn every_match() -> ScanSettings<'static> {
    ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    }
}

fn scanned(object: &[u8]) -> Scanned {
    scanned_with(&image(&[]), object, &every_match())
}

fn limits_of(scanned: &Scanned) -> Vec<Limit> {
    scanned
        .report
        .limits
        .iter()
        .map(|event| event.limit)
        .collect()
}

fn binary_with(parts: &[&[u8]]) -> Vec<u8> {
    let mut object = BINARY_START.to_vec();
    for part in parts {
        object.extend_from_slice(b" .... ");
        object.extend_from_slice(part);
    }
    object.extend_from_slice(b" ....\n");
    object
}

fn offset_of(object: &[u8], mark: &[u8]) -> u64 {
    object
        .windows(mark.len())
        .position(|window| window == mark)
        .map(|position| u64::try_from(position).unwrap())
        .unwrap()
}

#[test]
fn an_archive_found_at_an_offset_is_scanned_as_a_child_from_there_to_the_end() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let start = offset_of(&object, ARCHIVE_MARK);

    let scanned = scanned(&object);

    assert_eq!(
        scanned.children(),
        [&Object {
            id: 1,
            parent: Some(0),
            depth: 1,
            kind: Some(ObjectKind::Rar),
            length: u64::try_from(object.len()).unwrap() - start,
        }]
    );
    assert_eq!(scanned.names_on(0), ["Test.Embedded"]);
    assert_eq!(scanned.names_on(1), ["Test.Embedded"]);
}

#[test]
fn a_kind_found_beyond_the_reference_is_scanned_last_outside_the_offset_cap() {
    let object = binary_with(&[
        BEYOND_THE_REFERENCE_MARK,
        ARCHIVE_MARK,
        ARCHIVE_MARK,
        ARCHIVE_MARK,
        ARCHIVE_MARK,
    ]);
    let length = u64::try_from(object.len()).unwrap();
    let beyond = offset_of(&object, BEYOND_THE_REFERENCE_MARK);

    let scanned = scanned(&object);

    let every_child = scanned.children();
    let children: Vec<_> = every_child
        .iter()
        .filter(|child| child.parent == Some(0))
        .collect();
    assert_eq!(
        children.len(),
        1 + usize::try_from(MOST_FOUND_AT_OFFSETS).unwrap()
    );
    let scanned_last = children.last().unwrap();
    assert_eq!(scanned_last.length, length - beyond);
    assert_eq!(scanned_last.kind, Some(ObjectKind::Rar));
}

fn children_found_beyond_the_reference(extra_files: u64) -> Scanned {
    let object = binary_with(&[
        BEYOND_THE_REFERENCE_MARK,
        BEYOND_THE_REFERENCE_MARK,
        BEYOND_THE_REFERENCE_MARK,
    ]);
    let defaults = every_match();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: extra_files,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    scanned_with(&image(&[]), &object, &settings)
}

fn extra_files_reached(scanned: &Scanned) -> bool {
    scanned
        .report
        .limits
        .iter()
        .any(|event| event.limit == Limit::ExtraFiles)
}

#[test]
fn finds_beyond_the_reference_are_acted_on_up_to_the_extra_file_count_and_no_further() {
    let at_the_count = children_found_beyond_the_reference(3);
    let past_the_count = children_found_beyond_the_reference(2);

    assert_eq!(at_the_count.children().len(), 3);
    assert!(!extra_files_reached(&at_the_count));
    assert_eq!(past_the_count.children().len(), 2);
    assert!(extra_files_reached(&past_the_count));
}

#[test]
fn finds_beyond_the_reference_take_no_room_from_the_type_finds_the_required_content_holds() {
    const FINDS_BEYOND_THE_REFERENCE: usize = 6;
    let mut parts = vec![BEYOND_THE_REFERENCE_MARK; FINDS_BEYOND_THE_REFERENCE];
    parts.extend([ARCHIVE_MARK, EMBEDDED_BODY]);
    let object = binary_with(&parts);
    let required_length = u64::try_from(object.len()).unwrap() - offset_of(&object, ARCHIVE_MARK);
    let defaults = every_match();
    let settings = ScanSettings {
        limits: Limits {
            matching: MatchingBounds {
                held_type_finds: Some(1),
                ..defaults.limits.matching
            },
            ..defaults.limits
        },
        ..defaults
    };

    let scanned = scanned_with(&image(&[]), &object, &settings);

    let required = scanned
        .children()
        .into_iter()
        .find(|child| child.parent == Some(0) && child.length == required_length)
        .unwrap();
    assert_eq!(required.kind, Some(ObjectKind::Rar));
    assert_eq!(scanned.names_on(required.id), ["Test.Embedded"]);
    assert!(
        scanned
            .report
            .limits
            .iter()
            .all(|event| event.limit != Limit::HeldTypeFinds),
        "{:?}",
        scanned.report.limits
    );
}

#[test]
fn every_one_of_hundreds_of_finds_beyond_the_reference_in_one_carrier_is_scanned() {
    const FINDS_BEYOND_THE_REFERENCE: usize = 300;
    let object = binary_with(&vec![BEYOND_THE_REFERENCE_MARK; FINDS_BEYOND_THE_REFERENCE]);

    let scanned = scanned_with(&image(&[]), &object, &every_match());

    let found_in_the_carrier = scanned
        .children()
        .into_iter()
        .filter(|child| child.parent == Some(0))
        .count();
    assert_eq!(found_in_the_carrier, FINDS_BEYOND_THE_REFERENCE);
    assert!(
        !extra_files_reached(&scanned),
        "{:?}",
        scanned.report.limits
    );
}

#[test]
fn a_find_beyond_the_reference_that_opens_nothing_leaves_nothing_out_at_no_extra_file_place() {
    let standalone = [BEYOND_THE_REFERENCE_MARK, b" .... nothing more\n"].concat();
    let carried = binary_with(&[BEYOND_THE_REFERENCE_MARK]);
    let defaults = every_match();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: 0,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };

    let standalone = scanned_with(&image(&[]), &standalone, &settings);
    let carried = scanned_with(&image(&[]), &carried, &settings);

    assert!(!extra_files_reached(&standalone), "{:?}", standalone.report);
    assert!(extra_files_reached(&carried), "{:?}", carried.report);
}

#[test]
fn an_embedded_object_finds_no_objects_inside_it_but_later_offsets_in_its_parent_are_still_taken() {
    let object = binary_with(&[ARCHIVE_MARK, ARCHIVE_MARK]);
    let first = offset_of(&object, ARCHIVE_MARK);
    let second =
        offset_of(&object[usize::try_from(first).unwrap() + 1..], ARCHIVE_MARK) + first + 1;
    let length = u64::try_from(object.len()).unwrap();

    let scanned = scanned(&object);

    let children: Vec<(Option<u64>, u64)> = scanned
        .children()
        .iter()
        .map(|child| (child.parent, child.length))
        .collect();
    assert_eq!(
        children,
        [(Some(0), length - first), (Some(0), length - second)]
    );
}

#[test]
fn without_every_match_a_detection_in_the_object_s_own_pass_ends_the_scan_before_its_children() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);

    let scanned = scanned_with(&image(&[]), &object, &ScanSettings::default());

    assert_eq!(scanned.children(), Vec::<&Object>::new());
    assert_eq!(scanned.names_on(0), ["Test.Embedded"]);
}

#[test]
fn an_object_found_at_the_start_is_not_an_embedded_object() {
    let mut object = ARCHIVE_MARK.to_vec();
    object.extend_from_slice(&binary_with(&[]));

    let scanned = scanned(&object);

    assert_eq!(scanned.children(), Vec::<&Object>::new());
}

#[test]
fn an_embedded_object_of_five_bytes_or_less_is_never_pushed() {
    let five = [binary_with(&[]).as_slice(), SHORT_ARCHIVE_MARK, b"."].concat();
    let six = [five.as_slice(), b"."].concat();

    let scanned_at_five = scanned(&five);
    let scanned_at_six = scanned(&six);

    assert_eq!(scanned_at_five.objects.len(), 1);
    assert_eq!(scanned_at_six.children().len(), 1);
}

#[test]
fn an_installer_is_embedded_only_in_an_executable_and_starts_before_its_mark() {
    let in_binary = binary_with(&[INSTALLER_MARK]);
    let mut in_executable = b"MZ".to_vec();
    in_executable.extend_from_slice(&binary_with(&[INSTALLER_MARK]));
    let mark = offset_of(&in_executable, INSTALLER_MARK);

    let from_binary = scanned(&in_binary);
    let from_executable = scanned(&in_executable);

    assert_eq!(from_binary.children(), Vec::<&Object>::new());
    assert_eq!(
        from_executable
            .children()
            .iter()
            .map(|child| (child.kind, child.length))
            .collect::<Vec<_>>(),
        [(
            Some(ObjectKind::NullsoftInstaller),
            u64::try_from(in_executable.len()).unwrap() - mark + u64::from(INSTALLER_SHIFT)
        )]
    );
}

#[test]
fn an_archive_is_not_embedded_in_an_archive_of_its_own_kind() {
    let object = [ARCHIVE_HEAD, binary_with(&[ARCHIVE_MARK]).as_slice()].concat();

    let scanned = scanned(&object);

    assert_eq!(scanned.objects[0].kind, Some(ObjectKind::Rar));
    assert_eq!(scanned.children(), Vec::<&Object>::new());
}

#[test]
fn a_kind_that_retypes_its_host_changes_the_object_s_own_kind() {
    let object = binary_with(&[DISK_MARK]);

    let scanned = scanned(&object);

    assert_eq!(scanned.children(), Vec::<&Object>::new());
    assert_eq!(scanned.objects[0].kind, Some(ObjectKind::AppleDiskImage));
}

#[test]
fn only_the_first_offsets_recorded_up_to_the_image_s_count_are_taken() {
    let object = binary_with(&[RECORDED_MARK, RECORDED_MARK, RECORDED_MARK, ARCHIVE_MARK]);

    let scanned = scanned(&object);

    assert_eq!(scanned.children(), Vec::<&Object>::new());
}

#[test]
fn a_handler_type_rescans_the_object_as_a_retyped_child_which_reports_it_by_name() {
    let object = binary_with(&[RESCAN_BODY]);

    let scanned = scanned(&object);

    assert_eq!(
        scanned.children(),
        [&Object {
            id: 1,
            parent: Some(0),
            depth: 1,
            kind: Some(ObjectKind::Pdf),
            length: u64::try_from(object.len()).unwrap(),
        }]
    );
    assert_eq!(scanned.names_on(0), Vec::<&str>::new());
    assert_eq!(scanned.names_on(1), ["Test.Rescanned"]);
}

#[test]
fn a_handler_type_for_any_kind_rescans_the_object_as_the_kind_its_bytes_show() {
    let object = binary_with(&[ARCHIVE_MARK, RESCAN_AS_IT_IS_BODY]);

    let scanned = scanned(&object);

    let kinds_at = |depth, rescanned| -> Vec<_> {
        scanned
            .children()
            .into_iter()
            .filter(|child| child.depth == depth)
            .filter(|child| {
                scanned.names_on(child.id).contains(&"Test.RescannedAsItIs") == rescanned
            })
            .map(|child| child.kind.unwrap())
            .collect()
    };
    assert_eq!(kinds_at(1, true), [ObjectKind::BinaryData]);
    assert_eq!(kinds_at(1, false), [ObjectKind::Rar]);
    assert_eq!(kinds_at(2, false), [ObjectKind::Rar]);
    assert_eq!(kinds_at(2, true), [ObjectKind::RarSelfExtracting]);
    assert_eq!(kinds_at(3, true), [ObjectKind::RarSelfExtracting]);
}

#[test]
fn an_object_is_rescanned_once_for_any_kind_and_once_for_each_kind_named() {
    let object = binary_with(&[
        RESCAN_BODY,
        RESCAN_AS_IT_IS_BODY,
        RESCAN_BODY,
        RESCAN_AS_IT_IS_BODY,
    ]);

    let scanned = scanned(&object);

    let mut kinds: Vec<_> = scanned.children().iter().map(|child| child.kind).collect();
    kinds.sort();
    let mut expected = [Some(ObjectKind::BinaryData), Some(ObjectKind::Pdf)];
    expected.sort();
    assert_eq!(kinds, expected);
}

#[test]
fn an_object_rescanned_for_any_kind_counts_against_every_limit_of_an_object() {
    let object = binary_with(&[RESCAN_AS_IT_IS_BODY]);
    let length = u64::try_from(object.len()).unwrap();
    let with = |limits: Limits| ScanSettings {
        limits,
        ..every_match()
    };
    let of_one_object = |files| Limits {
        most_files: Some(files),
        ..Limits::default()
    };
    let of_bytes = |scanned_bytes| Limits {
        largest_scan: Some(scanned_bytes),
        ..Limits::default()
    };
    let of_levels = |levels| Limits {
        deepest_level: DeepestLevel::new(levels).unwrap(),
        ..Limits::default()
    };

    for (too_little, just_enough, named) in [
        (of_one_object(1), of_one_object(2), Limit::MostFiles),
        (
            of_bytes(2 * length - 1),
            of_bytes(2 * length),
            Limit::LargestScan,
        ),
        (of_levels(0), of_levels(1), Limit::DeepestLevel),
    ] {
        let refused = scanned_with(&image(&[]), &object, &with(too_little));
        assert_eq!(refused.children(), Vec::<&Object>::new(), "{named:?}");
        assert_eq!(limits_of(&refused), [named]);

        let admitted = scanned_with(&image(&[]), &object, &with(just_enough));
        assert_eq!(admitted.children().len(), 1, "{named:?}");
        assert_eq!(limits_of(&admitted), Vec::<Limit>::new());
    }
}

#[test]
fn an_object_rescanned_for_any_kind_leaves_less_room_for_the_objects_after_it() {
    let object = binary_with(&[RESCAN_AS_IT_IS_BODY, ARCHIVE_MARK]);
    let length = u64::try_from(object.len()).unwrap();

    for (limits, named) in [
        (
            Limits {
                most_files: Some(2),
                ..Limits::default()
            },
            Limit::MostFiles,
        ),
        (
            Limits {
                largest_scan: Some(2 * length),
                ..Limits::default()
            },
            Limit::LargestScan,
        ),
    ] {
        let settings = ScanSettings {
            limits,
            ..every_match()
        };

        let scanned = scanned_with(&image(&[]), &object, &settings);

        let kinds: Vec<_> = scanned.children().iter().map(|child| child.kind).collect();
        assert_eq!(kinds, [Some(ObjectKind::BinaryData)], "{named:?}");
        assert!(limits_of(&scanned).contains(&named), "{named:?}");
    }
}

#[test]
fn a_container_condition_is_tested_against_the_parent_s_kind() {
    let object = binary_with(&[ARCHIVE_MARK, INSIDE_BODY]);

    let scanned = scanned(&object);

    assert_eq!(scanned.names_on(0), Vec::<&str>::new());
    assert_eq!(scanned.names_on(1), ["Test.InsideBinary"]);
}

#[test]
fn a_child_beyond_the_deepest_level_is_not_scanned_and_raises_the_one_limit_alert() {
    let object = binary_with(&[ARCHIVE_MARK, ARCHIVE_MARK, EMBEDDED_BODY]);
    let settings = ScanSettings {
        limits: Limits {
            deepest_level: DeepestLevel::new(0).unwrap(),
            ..Limits::default()
        },
        alert_on_limits: true,
        ..every_match()
    };

    let scanned = scanned_with(&image(&[]), &object, &settings);

    assert_eq!(scanned.children(), Vec::<&Object>::new());
    let limits: Vec<Limit> = scanned
        .report
        .limits
        .iter()
        .map(|event| event.limit)
        .collect();
    assert_eq!(limits, [Limit::DeepestLevel]);
    assert_eq!(
        scanned.names_on(0),
        ["Test.Embedded", "Test.Limits.Recursion"]
    );
    assert_eq!(scanned.report.verdict, Verdict::StrongIndicator);
}

#[test]
fn a_refused_rescan_ends_the_object_s_logical_outcomes_and_loses_its_embedded_objects() {
    let object = binary_with(&[RESCAN_BODY, ARCHIVE_MARK]);
    let settings = ScanSettings {
        limits: Limits {
            deepest_level: DeepestLevel::new(0).unwrap(),
            ..Limits::default()
        },
        ..every_match()
    };

    let scanned = scanned_with(&image(&[]), &object, &settings);

    assert_eq!(scanned.objects.len(), 1);
    let limits: Vec<Limit> = scanned
        .report
        .limits
        .iter()
        .map(|event| event.limit)
        .collect();
    assert_eq!(limits, [Limit::DeepestLevel]);
}

#[test]
fn the_top_level_object_counts_against_the_file_count() {
    let object = binary_with(&[ARCHIVE_MARK]);
    let settings = ScanSettings {
        limits: Limits {
            most_files: Some(1),
            ..Limits::default()
        },
        alert_on_limits: true,
        ..every_match()
    };

    let scanned = scanned_with(&image(&[]), &object, &settings);

    assert_eq!(scanned.children(), Vec::<&Object>::new());
    assert_eq!(scanned.names_on(0), ["Test.Limits.Files"]);
    assert_eq!(scanned.report.verdict, Verdict::PotentiallyUnwanted);
}

#[test]
fn a_false_positive_hash_of_the_parent_suppresses_its_children_s_detections() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);

    let scanned = scanned_with(&image(&[&object]), &object, &every_match());

    assert_eq!(scanned.report.reported.len(), 0);
    assert_eq!(scanned.report.verdict, Verdict::Trusted);
}

#[test]
fn a_false_positive_hash_of_a_child_suppresses_only_its_own_detections() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let start = usize::try_from(offset_of(&object, ARCHIVE_MARK)).unwrap();

    let scanned = scanned_with(&image(&[&object[start..]]), &object, &every_match());

    assert_eq!(scanned.names_on(0), ["Test.Embedded"]);
    assert_eq!(scanned.names_on(1), Vec::<&str>::new());
    assert_eq!(scanned.report.verdict, Verdict::StrongIndicator);
}

fn alerts_sighted(image: &[u8], object: &[u8]) -> Vec<(String, AlertClass, Option<bool>)> {
    let image = Image::open(image).unwrap();
    let matched = matched_content(|observer| scan(&image, &Held(object), &every_match(), observer));
    let mut alerts: Vec<_> = matched
        .seen
        .into_iter()
        .filter_map(|sighting| match sighting.sight {
            Sight::Alert {
                name,
                class,
                trusted,
            } => Some((name, class, trusted)),
            _ => None,
        })
        .collect();
    alerts.sort_by_key(|(name, _, trusted)| (name.clone(), *trusted));
    alerts
}

#[test]
fn an_alert_in_an_object_the_databases_trust_is_sighted_as_trusted() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);

    let alerts = alerts_sighted(&image(&[&object]), &object);

    assert_eq!(
        alerts,
        [
            ("Test.Embedded".to_owned(), AlertClass::Strong, Some(true)),
            ("Test.Embedded".to_owned(), AlertClass::Strong, Some(true)),
        ]
    );
}

#[test]
fn an_alert_beside_a_trusted_child_s_own_is_sighted_as_counting_toward_the_verdict() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let start = usize::try_from(offset_of(&object, ARCHIVE_MARK)).unwrap();

    let alerts = alerts_sighted(&image(&[&object[start..]]), &object);

    assert_eq!(
        alerts,
        [
            ("Test.Embedded".to_owned(), AlertClass::Strong, Some(false)),
            ("Test.Embedded".to_owned(), AlertClass::Strong, Some(true)),
        ]
    );
}

#[test]
fn a_weak_alert_is_sighted_with_no_trust_check_even_in_an_object_the_databases_trust() {
    let object = binary_with(&[WEAK_BODY]);

    let alerts = alerts_sighted(&image(&[&object]), &object);

    assert_eq!(alerts, [("Test.Weak".to_owned(), AlertClass::Weak, None)]);
}

struct FailingAfterSomeReads<'b> {
    bytes: &'b [u8],
    reads_left: Cell<usize>,
}

impl ObjectBytes for FailingAfterSomeReads<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let Some(left) = self.reads_left.get().checked_sub(1) else {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
                length: 0,
            });
        };
        self.reads_left.set(left);
        self.bytes.read_at(offset, into)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        if self.reads_left.get() == 0 {
            return Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                PartOfTheFileState::ModificationTime,
            )));
        }
        Ok(())
    }
}

#[test]
fn an_alert_whose_trust_check_fails_is_still_sighted_with_its_trust_unknown() {
    let object = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let image = image(&[&object]);
    let image = Image::open(&image).unwrap();
    let scanned_failing_after = |reads: usize| {
        let source = FailingAfterSomeReads {
            bytes: &object,
            reads_left: Cell::new(reads),
        };
        matched_content(|observer| scan(&image, &source, &every_match(), observer))
    };
    let reads_of_a_clean_scan = {
        let source = FailingAfterSomeReads {
            bytes: &object,
            reads_left: Cell::new(usize::MAX),
        };
        let _ = matched_content(|observer| scan(&image, &source, &every_match(), observer));
        usize::MAX - source.reads_left.get()
    };

    let kept_through_a_failed_trust_check = (0..=reads_of_a_clean_scan).any(|reads| {
        let scanned = scanned_failing_after(reads);
        matches!(scanned.ending, ScanEnding::Incomplete(_))
            && scanned.seen.iter().any(|sighting| {
                matches!(
                    sighting.sight,
                    Sight::Alert {
                        class: AlertClass::Strong,
                        trusted: None,
                        ..
                    }
                )
            })
    });

    assert!(kept_through_a_failed_trust_check);
}

#[test]
fn the_trust_digests_tested_for_each_layer_are_sighted_under_that_layer_even_when_a_child_s_alert_ends_the_scan()
 {
    let object = binary_with(&[ARCHIVE_MARK, INSIDE_BODY]);
    let start = usize::try_from(offset_of(&object, ARCHIVE_MARK)).unwrap();
    let child = &object[start..];
    let same_length_as_the_parent = vec![b'p'; object.len()];
    let same_length_as_the_child = vec![b'c'; child.len()];
    let image_bytes = image(&[&same_length_as_the_parent, &same_length_as_the_child]);
    let image = Image::open(&image_bytes).unwrap();
    let first_match = ScanSettings::default();

    let seen = matched_content(|observer| scan(&image, &Held(&object), &first_match, observer));
    let unobserved = scan(
        &image,
        &Held(&object),
        &first_match,
        &mut Objects::default(),
    );

    let alert = seen
        .seen
        .iter()
        .find(|sighting| matches!(sighting.sight, Sight::Alert { .. }))
        .unwrap();
    let parent = alert.parent.unwrap();
    let tested: Vec<_> = seen
        .seen
        .iter()
        .filter_map(|sighting| match sighting.sight {
            Sight::TrustTested(digests) => Some((sighting.object, sighting.parent, digests.sha256)),
            _ => None,
        })
        .collect();
    let sha256 = |bytes: &[u8]| {
        ObjectDigests::of(
            bytes,
            DigestNeed {
                sha256: true,
                ..DigestNeed::default()
            },
        )
        .sha256
    };
    assert_eq!(
        tested,
        [
            (alert.object, Some(parent), sha256(child)),
            (parent, None, sha256(&object)),
        ]
    );
    assert_eq!(seen.verdict, Verdict::StrongIndicator);
    assert_eq!(
        seen.reported,
        unobserved
            .reported
            .iter()
            .map(|found| found.name.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(seen.verdict, unobserved.verdict);
}
