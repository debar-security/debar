#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use debar_image::{
    ByteSet, Category, ContentSubsignature, Digest, EmbeddedObject, Expression, FoundAtAnOffset,
    HashPurpose, HashSignature, HashedSize, HeldStarts, Hosts, Image, ImageBuilder, Indicator,
    KindCondition, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature,
    MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, Subsignature, TypeFinding,
    TypingRules,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_scan::{
    DEFAULT_MOST_HELD_FOR_RESULTS, FinishedObject, Limit, Matching, ObjectObserver, OmittedContent,
    ScanReport, ScanSettings, Unobserved, Verdict, scan,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const MATCHED_AGAIN: SignatureGroup = SignatureGroup(1);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const ARCHIVE_MARK: &[u8] = b"ARCHIVEMARK";
const RESCANNED: &[u8] = b"RESCANNEDBODY";
const BEHIND_THE_LAST_MARK: &[u8] = b"ONLYBEHINDTHELASTMARK";
const IN_THE_LAST_ARCHIVE: &str = "Test.In-The-Last-Archive";
const SIGNATURES_OF_EACH_INDICATOR: usize = 40;
const RESCANNING_SIGNATURES: usize = 200;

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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, found: Option<FoundAtAnOffset>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            found_at_an_offset: found,
            ..matched_in(GENERIC)
        },
    );
}

fn matched_in(group: SignatureGroup) -> KindDescription {
    KindDescription {
        format_name: "kind".to_owned(),
        groups: vec![group],
        recognition: RecognitionRank::default(),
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

fn strong_body(number: usize) -> String {
    format!("STRONGBODY{number:04}")
}

fn unwanted_body(number: usize) -> String {
    format!("UNWANTEDBODY{number:04}")
}

fn add_detections(builder: &mut ImageBuilder) {
    for number in 0..SIGNATURES_OF_EACH_INDICATOR {
        for (body, name, indicator) in [
            (
                strong_body(number),
                format!("Test.Strong-{number:04}"),
                Indicator::Strong,
            ),
            (
                unwanted_body(number),
                format!("Test.Unwanted-{number:04}"),
                Indicator::PotentiallyUnwanted,
            ),
        ] {
            builder
                .add_pattern_signature(&PatternSignature {
                    group: GENERIC,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern: &exactly(body.as_bytes()),
                    outcome: PatternOutcome::Detection {
                        name: &name,
                        indicator,
                    },
                })
                .unwrap();
        }
    }
}

fn add_rescans(builder: &mut ImageBuilder) {
    for number in 0..RESCANNING_SIGNATURES {
        builder
            .add_logical_signature(&LogicalSignature {
                group: GENERIC,
                category: Category::Malware,
                name: &format!("Test.Rescanned-{number:04}"),
                indicator: Indicator::Strong,
                outcome: LogicalOutcome::Detection,
                expression: &Expression::Subsignature {
                    index: 0,
                    count: None,
                },
                subsignatures: &[Subsignature::Content(ContentSubsignature {
                    in_either_case: false,
                    placement: Placement::Anywhere,
                    patterns: vec![exactly(RESCANNED)],
                })],
                conditions: &LogicalConditions {
                    handler_type: Some(KindCondition::Kind(ObjectKind::Pdf)),
                    ..LogicalConditions::default()
                },
            })
            .unwrap();
    }
}

fn add_a_detection_where_the_last_archive_starts(builder: &mut ImageBuilder) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: u32::try_from(ARCHIVE_MARK.len()).unwrap(),
                shift: 0,
            },
            report_rank: 0,
            pattern: &exactly(BEHIND_THE_LAST_MARK),
            outcome: PatternOutcome::Detection {
                name: IN_THE_LAST_ARCHIVE,
                indicator: Indicator::PotentiallyUnwanted,
            },
        })
        .unwrap();
}

fn image_builder() -> ImageBuilder {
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
    for kind in [ObjectKind::Text, ObjectKind::Rar, ObjectKind::Pdf] {
        describe(&mut builder, kind, None);
    }
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            matched_again_as: Some(ObjectKind::Untyped),
            ..matched_in(GENERIC)
        },
    );
    builder.describe_object_kind(ObjectKind::Untyped, matched_in(MATCHED_AGAIN));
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
            hosts: Hosts::NotIn(vec![ObjectKind::Rar]),
        }),
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exactly(ARCHIVE_MARK),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::RarSelfExtracting,
                required: None,
            }),
        })
        .unwrap();
    add_detections(&mut builder);
    add_rescans(&mut builder);
    add_a_detection_where_the_last_archive_starts(&mut builder);
    builder
}

fn image(trusted: &[&[u8]]) -> Vec<u8> {
    let mut builder = image_builder();
    for object in trusted {
        let need = DigestNeed {
            sha256: true,
            ..DigestNeed::default()
        };
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(object.len()).unwrap()),
                digest: Digest::Sha256(ObjectDigests::of(object, need).sha256.unwrap()),
                name: "Test.Trusted",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn holding(parts: &[String]) -> Vec<u8> {
    let mut object = b"\x00\x00\x00\x00binary data and what it holds: ".to_vec();
    for part in parts {
        object.extend_from_slice(part.as_bytes());
        object.extend_from_slice(b"........");
    }
    object
}

fn mark() -> String {
    String::from_utf8(ARCHIVE_MARK.to_vec()).unwrap()
}

fn scanned(object: &[u8], matching: Matching, room: Option<u64>) -> ScanReport {
    scanned_against(&image(&[]), object, matching, room)
}

fn scanned_against(
    image: &[u8],
    object: &[u8],
    matching: Matching,
    room: Option<u64>,
) -> ScanReport {
    let image = Image::open(image).unwrap();
    let mut settings = ScanSettings {
        matching,
        ..ScanSettings::default()
    };
    settings.limits.most_held_for_results = room;
    scan(&image, &object, &settings, &mut Unobserved)
}

fn names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

fn names_its_results_as_not_all_listed(report: &ScanReport) -> bool {
    report.limits.iter().any(|event| {
        event.limit == Limit::ResultsMemory && event.omitted == OmittedContent::Listing
    })
}

fn detected_throughout(archives: usize) -> Vec<u8> {
    let mut parts = vec![mark(); archives];
    parts.extend((0..SIGNATURES_OF_EACH_INDICATOR).map(strong_body));
    parts.extend((0..SIGNATURES_OF_EACH_INDICATOR).map(unwanted_body));
    holding(&parts)
}

#[test]
fn what_fits_is_listed_the_same_and_in_the_same_order_as_without_a_bound() {
    let object = detected_throughout(6);

    let bounded = scanned(
        &object,
        Matching::EveryMatch,
        Some(DEFAULT_MOST_HELD_FOR_RESULTS),
    );
    let unbounded = scanned(&object, Matching::EveryMatch, None);

    assert_eq!(bounded.reported.len(), 2 * SIGNATURES_OF_EACH_INDICATOR * 7);
    assert_eq!(bounded.reported, unbounded.reported);
    assert_eq!(bounded.limits, unbounded.limits);
    assert_eq!(bounded.verdict, Verdict::StrongIndicator);
    assert!(!names_its_results_as_not_all_listed(&bounded));
}

#[test]
fn a_verdict_is_the_same_whatever_the_room_and_what_is_not_listed_is_named() {
    let strong = detected_throughout(2);
    let mut unwanted_parts = vec![mark(); 2];
    unwanted_parts.extend((0..SIGNATURES_OF_EACH_INDICATOR).map(unwanted_body));
    let unwanted = holding(&unwanted_parts);
    let nothing = holding(&[]);

    for matching in [Matching::FirstMatch, Matching::EveryMatch] {
        for (object, verdict) in [
            (&strong, Verdict::StrongIndicator),
            (&unwanted, Verdict::PotentiallyUnwanted),
            (&nothing, Verdict::NothingFound),
        ] {
            let whole = scanned(object, matching, None);
            assert_eq!(whole.verdict, verdict);
            for room in [0, 1, 100, 1_000, 5_000, 20_000, 50_000] {
                let report = scanned(object, matching, Some(room));

                assert_eq!(report.verdict, verdict, "{matching:?} within {room}");
                assert_eq!(
                    names_its_results_as_not_all_listed(&report),
                    names(&report) != names(&whole),
                    "{matching:?} within {room}: {:?}",
                    names(&report)
                );
                assert_eq!(
                    report.not_scanned, whole.not_scanned,
                    "{matching:?} within {room}"
                );
            }
        }
    }
}

#[test]
fn detections_of_names_already_listed_leave_room_for_other_names() {
    const ROOM: u64 = 40_000;
    let repeated = holding(
        &[
            vec![mark(); 10],
            (0..30).map(unwanted_body).collect::<Vec<_>>(),
        ]
        .concat(),
    );

    let report = scanned(&repeated, Matching::EveryMatch, Some(ROOM));

    let distinct: BTreeSet<&str> = names(&report).into_iter().collect();
    assert_eq!(distinct.len(), 30, "{distinct:?}");
    assert!(names_its_results_as_not_all_listed(&report));
}

#[test]
fn without_every_match_only_the_latest_potentially_unwanted_detection_is_told_in_little_room() {
    const ROOM_FOR_TWO_NAMES: u64 = 2_000;
    let object = holding(&[
        mark(),
        unwanted_body(1),
        mark(),
        unwanted_body(2),
        mark(),
        unwanted_body(3),
    ]);

    let bounded = scanned(&object, Matching::FirstMatch, Some(ROOM_FOR_TWO_NAMES));
    let unbounded = scanned(&object, Matching::FirstMatch, None);

    assert_eq!(bounded.reported.len(), 1);
    assert_eq!(bounded.reported, unbounded.reported);
}

#[test]
fn what_a_trusted_object_was_detected_for_is_not_told() {
    let object = holding(&[mark(), unwanted_body(1), unwanted_body(2)]);
    let from_the_mark = object
        .windows(ARCHIVE_MARK.len())
        .position(|window| window == ARCHIVE_MARK)
        .unwrap();
    let inside = object.get(from_the_mark..).unwrap();
    let in_the_file_alone = ["Test.Unwanted-0001", "Test.Unwanted-0002"];

    let every = scanned_against(&image(&[inside]), &object, Matching::EveryMatch, None);
    let the_file_is_trusted =
        scanned_against(&image(&[&object]), &object, Matching::EveryMatch, None);

    assert_eq!(names(&every), in_the_file_alone);
    assert_eq!(every.verdict, Verdict::PotentiallyUnwanted);
    assert_eq!(names(&the_file_is_trusted), Vec::<&str>::new());
    assert_eq!(the_file_is_trusted.verdict, Verdict::Trusted);
}

#[derive(Default)]
struct Rescanned(usize);

impl ObjectObserver for Rescanned {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.kind == Some(ObjectKind::Pdf) {
            self.0 += 1;
        }
    }
}

#[test]
fn an_object_whose_signatures_ask_for_more_rescans_than_fit_is_rescanned_once_as_each_kind() {
    let object = holding(&[String::from_utf8(RESCANNED.to_vec()).unwrap()]);
    let image = image(&[]);
    let image = Image::open(&image).unwrap();
    let rescans_within = |room| {
        let mut settings = ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        };
        settings.limits.most_held_for_results = room;
        let mut rescanned = Rescanned::default();
        let report = scan(&image, &object.as_slice(), &settings, &mut rescanned);
        assert_eq!(report.verdict, Verdict::StrongIndicator);
        (rescanned.0, names_its_results_as_not_all_listed(&report))
    };

    assert_eq!(rescans_within(None), (RESCANNING_SIGNATURES, false));
    assert_eq!(
        rescans_within(Some(DEFAULT_MOST_HELD_FOR_RESULTS)),
        (RESCANNING_SIGNATURES, false)
    );
    assert_eq!(rescans_within(Some(0)), (1, true));
}

#[test]
fn repeats_leave_room_for_a_name_found_after_them() {
    const ROOM: u64 = 26_000;
    let mut parts = vec![mark(); 9];
    parts.push(mark() + std::str::from_utf8(BEHIND_THE_LAST_MARK).unwrap());
    parts.extend((0..30).map(unwanted_body));

    let report = scanned(&holding(&parts), Matching::EveryMatch, Some(ROOM));

    assert!(names_its_results_as_not_all_listed(&report));
    assert!(
        names(&report).contains(&IN_THE_LAST_ARCHIVE),
        "{:?}",
        names(&report)
    );
}

#[test]
fn the_names_listed_take_no_more_than_their_room() {
    const ROOM: u64 = 20_000;
    let long_names: Vec<String> = (0..40)
        .map(|number| format!("Test.{number:04}-{}", "Long".repeat(250)))
        .collect();
    let mut builder = image_builder();
    for (number, name) in long_names.iter().enumerate() {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exactly(format!("LONGNAMED{number:04}").as_bytes()),
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    let object = holding(
        &(0..40)
            .map(|number| format!("LONGNAMED{number:04}"))
            .collect::<Vec<_>>(),
    );

    let report = scanned_against(
        &builder.finish().unwrap(),
        &object,
        Matching::EveryMatch,
        Some(ROOM),
    );

    let listed: usize = names(&report).iter().map(|name| name.len()).sum();
    assert!(listed > 0 && u64::try_from(listed).unwrap() <= ROOM / 2);
    assert!(names_its_results_as_not_all_listed(&report));
}

fn told_after_others(number: usize) -> String {
    format!("TOLDAFTEROTHERS{number:04}")
}

#[test]
fn a_first_match_that_is_not_the_one_told_without_a_bound_names_the_results() {
    let mut builder = image_builder();
    for number in 0..SIGNATURES_OF_EACH_INDICATOR {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 1,
                pattern: &exactly(told_after_others(number).as_bytes()),
                outcome: PatternOutcome::Detection {
                    name: &format!("Test.Told-After-Others-{number}"),
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    let mut parts: Vec<String> = (0..SIGNATURES_OF_EACH_INDICATOR)
        .map(told_after_others)
        .collect();
    parts.push(strong_body(0));
    let object = holding(&parts);
    let image = builder.finish().unwrap();
    let scanned = |room| scanned_against(&image, &object, Matching::FirstMatch, room);
    let whole = scanned(None);
    let mut another_was_told = 0;

    for room in (0..4_000).step_by(20) {
        let report = scanned(Some(room));

        assert_eq!(report.verdict, Verdict::StrongIndicator, "within {room}");
        if names(&report) != names(&whole) {
            assert!(
                names_its_results_as_not_all_listed(&report),
                "within {room}: {:?}",
                names(&report)
            );
            another_was_told += usize::from(!report.reported.is_empty());
        }
    }

    assert!(!names_its_results_as_not_all_listed(&whole));
    assert!(another_was_told > 0);
}

#[test]
fn rescans_left_out_beside_a_detection_that_is_listed_name_the_results() {
    const ROOM_FOR_A_DETECTION_AND_SOME_RESCANS: u64 = 8_000;
    let object = holding(&[String::from_utf8(RESCANNED.to_vec()).unwrap()]);

    let whole = scanned(&object, Matching::FirstMatch, None);
    let within = scanned(
        &object,
        Matching::FirstMatch,
        Some(ROOM_FOR_A_DETECTION_AND_SOME_RESCANS),
    );

    assert_eq!(whole.reported.len(), 1);
    assert_eq!(within.reported, whole.reported);
    assert!(names_its_results_as_not_all_listed(&within));
}

fn least_room_that_lists(names_told: usize, image: &[u8], parts: &[String]) -> u64 {
    let object = holding(parts);
    (0..60_000)
        .step_by(200)
        .find(|room| {
            let report = scanned_against(image, &object, Matching::EveryMatch, Some(*room));
            let distinct: BTreeSet<&str> = names(&report)
                .into_iter()
                .filter(|name| name.starts_with("Test.Unwanted"))
                .collect();
            distinct.len() == names_told
        })
        .unwrap()
}

#[test]
fn what_signatures_ask_for_takes_of_the_room_for_the_names_listed_meanwhile() {
    let image = image(&[]);
    let mut parts: Vec<String> = (0..SIGNATURES_OF_EACH_INDICATOR)
        .map(unwanted_body)
        .collect();
    let without_rescans = least_room_that_lists(SIGNATURES_OF_EACH_INDICATOR, &image, &parts);
    parts.push(String::from_utf8(RESCANNED.to_vec()).unwrap());

    let beside_rescans = least_room_that_lists(SIGNATURES_OF_EACH_INDICATOR, &image, &parts);

    assert!(
        beside_rescans > without_rescans + 1_000,
        "{beside_rescans} and {without_rescans}"
    );
}

#[test]
fn what_one_pass_keeps_for_another_takes_of_the_room_for_the_names_listed_meanwhile() {
    const KEPT: usize = 60;
    let mut builder = image_builder();
    let kept_body = |number| format!("KEPTBODY{number:04}");
    let second_body = |number| format!("SECONDPASS{number:04}");
    let signatures = (0..KEPT)
        .map(|number| (GENERIC, kept_body(number), Indicator::Weak))
        .chain((0..SIGNATURES_OF_EACH_INDICATOR).map(|number| {
            (
                MATCHED_AGAIN,
                second_body(number),
                Indicator::PotentiallyUnwanted,
            )
        }));
    for (group, body, indicator) in signatures {
        builder
            .add_pattern_signature(&PatternSignature {
                group,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exactly(body.as_bytes()),
                outcome: PatternOutcome::Detection {
                    name: &format!("Test.Unwanted-{body}"),
                    indicator,
                },
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let mut parts: Vec<String> = (0..SIGNATURES_OF_EACH_INDICATOR).map(second_body).collect();
    let nothing_kept = least_room_that_lists(SIGNATURES_OF_EACH_INDICATOR, &image, &parts);
    parts.extend((0..KEPT).map(kept_body));

    let beside_what_is_kept = least_room_that_lists(SIGNATURES_OF_EACH_INDICATOR, &image, &parts);

    assert!(
        beside_what_is_kept > nothing_kept + 1_000,
        "{beside_what_is_kept} and {nothing_kept}"
    );
}
