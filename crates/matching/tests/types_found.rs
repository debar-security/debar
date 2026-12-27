#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::unreachable
)]

use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, KindDescription, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes, Pattern,
    PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup,
    TypeFinding, TypingRules,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternScan, PatternSettings,
    Recording, ScanEnd, UnwantedCategories,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MOST_FOUND_AT_OFFSETS: u32 = 10;
const MOST_FILES: u64 = 3;
const REPEATS: usize = 20_000;
const MARK_LENGTH: u64 = 4;
const CAPPED_BY_THE_TYPING_RULES: ObjectKind = ObjectKind::RarSelfExtracting;
const CAPPED_BY_THE_FILE_COUNT: ObjectKind = ObjectKind::ZipSelfExtracting;
const NOT_ACTED_ON_AT_AN_OFFSET: ObjectKind = ObjectKind::Html;
const MARKS: [(&[u8; 4], ObjectKind); 3] = [
    (b"RSFX", CAPPED_BY_THE_TYPING_RULES),
    (b"ZSFX", CAPPED_BY_THE_FILE_COUNT),
    (b"HTML", NOT_ACTED_ON_AT_AN_OFFSET),
];

#[test]
fn finds_of_kinds_at_every_offset_keep_those_within_one_count_of_every_kind_and_their_last_and_stay_bounded()
 {
    let marks: Vec<(Vec<PatternElement>, ObjectKind)> = MARKS
        .iter()
        .map(|(mark, kind)| (exactly(*mark), *kind))
        .collect();
    let image_bytes = image_finding(&marks, MOST_FOUND_AT_OFFSETS);
    let image = Image::open(&image_bytes).unwrap();
    let object: Vec<u8> = MARKS
        .iter()
        .flat_map(|(mark, _)| mark.iter().copied())
        .cycle()
        .take(REPEATS * MARKS.len() * 4)
        .collect();

    let found = types_found(&image, &object);

    let offset_of = |repeat: u64, kind: ObjectKind| {
        let place = MARKS
            .iter()
            .position(|(_, marked)| *marked == kind)
            .unwrap() as u64;
        (repeat * MARKS.len() as u64 + place) * MARK_LENGTH
    };
    let last = REPEATS as u64 - 1;
    let of_kind = |kind: ObjectKind| -> Vec<u64> {
        found
            .iter()
            .filter(|(found, _, _)| *found == kind)
            .map(|(_, offset, _)| *offset)
            .collect()
    };
    let within_the_count = |kind: ObjectKind| -> Vec<u64> {
        found
            .iter()
            .filter(|(found, _, recording)| {
                *found == kind && *recording == Recording::WithinTheCount
            })
            .map(|(_, offset, _)| *offset)
            .collect()
    };
    assert!(found.len() < 1_000, "{} finds kept", found.len());
    assert!(found.windows(2).all(|pair| pair[0].1 <= pair[1].1));
    let taken_before_ten_are_recorded_and_the_third_zip_mark_is_refused_at_three = [
        (CAPPED_BY_THE_TYPING_RULES, 9),
        (CAPPED_BY_THE_FILE_COUNT, 1),
    ];
    for (kind, earliest) in taken_before_ten_are_recorded_and_the_third_zip_mark_is_refused_at_three
    {
        let offsets = of_kind(kind);
        let expected_earliest: Vec<u64> = (0..earliest)
            .map(|repeat| offset_of(repeat, kind))
            .collect();
        assert_eq!(
            offsets[..expected_earliest.len()],
            expected_earliest[..],
            "{kind:?}"
        );
        assert_eq!(within_the_count(kind), expected_earliest, "{kind:?}");
        assert_eq!(offsets.last(), Some(&offset_of(last, kind)), "{kind:?}");
        assert!(
            offsets.iter().all(|offset| (offset - offset_of(0, kind))
                % (MARKS.len() as u64 * MARK_LENGTH)
                == 0),
            "{kind:?} kept an offset where it was not found"
        );
    }
    assert_eq!(
        of_kind(NOT_ACTED_ON_AT_AN_OFFSET),
        [
            offset_of(0, NOT_ACTED_ON_AT_AN_OFFSET),
            offset_of(last, NOT_ACTED_ON_AT_AN_OFFSET)
        ]
    );
}

#[test]
fn a_mark_looked_for_over_a_range_of_starts_is_found_where_it_starts() {
    let placed = |distance, shift| Placement::FromStart { distance, shift };
    let mut either_length = exactly(b"RS");
    either_length.push(PatternElement::Choice(vec![
        b"FX".map(MaskedByte::exactly).to_vec(),
        b"FXFX".map(MaskedByte::exactly).to_vec(),
    ]));
    for mark in [exactly(b"RSFX"), either_length] {
        let marks = [(mark, CAPPED_BY_THE_TYPING_RULES)];
        for (placement, starts) in [
            (placed(0, 32_768), &[1, 1_100, 20_000, 32_768][..]),
            (placed(900, 400), &[900, 1_100, 1_300]),
            (placed(32_768, 0), &[32_768]),
            (
                Placement::BeforeEnd {
                    distance: 40_000,
                    shift: 20_000,
                },
                &[10_000, 25_000, 30_000],
            ),
        ] {
            let image_bytes = image_finding_at(placement, &marks, MOST_FOUND_AT_OFFSETS);
            let image = Image::open(&image_bytes).unwrap();
            for start in starts {
                let mut object = vec![0u8; 50_000];
                object[*start..start + 4].copy_from_slice(b"RSFX");
                assert_eq!(
                    types_found(&image, &object),
                    [(
                        CAPPED_BY_THE_TYPING_RULES,
                        *start as u64,
                        Recording::WithinTheCount
                    )],
                    "{placement:?} at {start}"
                );
            }
        }
    }
}

#[test]
fn a_mark_looked_for_over_a_range_is_found_in_its_place_among_the_others_and_each_time() {
    let placed = Placement::FromStart {
        distance: 0,
        shift: 32_768,
    };
    let of_two_lengths = {
        let mut mark = exactly(b"RS");
        mark.push(PatternElement::Choice(vec![
            b"FX".map(MaskedByte::exactly).to_vec(),
            b"FXFX".map(MaskedByte::exactly).to_vec(),
        ]));
        mark
    };
    for ranged in [exactly(b"RSFX"), of_two_lengths] {
        let image_bytes = image_finding_each_at(
            &[
                (placed, ranged, CAPPED_BY_THE_TYPING_RULES),
                (
                    Placement::Anywhere,
                    exactly(b"ZSFX"),
                    CAPPED_BY_THE_FILE_COUNT,
                ),
            ],
            MOST_FOUND_AT_OFFSETS,
        );
        let image = Image::open(&image_bytes).unwrap();
        for marks in [
            vec![(100, b"ZSFX"), (32_768, b"RSFX")],
            vec![(100, b"ZSFX"), (104, b"RSFX"), (108, b"ZSFX")],
            vec![(32_764, b"ZSFX"), (32_768, b"RSFX"), (32_772, b"ZSFX")],
            vec![(20_000, b"RSFX"), (32_768, b"RSFX"), (40_000, b"ZSFX")],
            vec![(0, b"RSFX"), (4_095, b"ZSFX"), (4_099, b"RSFX")],
            vec![(1, b"RSFX"), (5, b"RSFX"), (9, b"ZSFX"), (30_000, b"RSFX")],
        ] {
            let mut object = vec![0u8; 50_000];
            for (at, mark) in &marks {
                object[*at..*at + 4].copy_from_slice(*mark);
            }
            let expected: Vec<(ObjectKind, u64, Recording)> = marks
                .iter()
                .map(|(at, mark)| {
                    let kind = if *mark == b"ZSFX" {
                        CAPPED_BY_THE_FILE_COUNT
                    } else {
                        CAPPED_BY_THE_TYPING_RULES
                    };
                    (kind, *at as u64, Recording::WithinTheCount)
                })
                .collect();
            assert_eq!(types_found(&image, &object), expected, "{marks:?}");
            for fed_at_once in [1, 7, 4_096] {
                assert_eq!(
                    types_found_in_pieces(&image, &object, fed_at_once),
                    expected,
                    "{marks:?}, {fed_at_once} bytes at a time"
                );
            }
        }
    }
}

#[test]
fn a_longer_mark_that_starts_before_a_shorter_one_it_holds_is_found_before_it() {
    let mut mark = exactly(b"R");
    mark.push(PatternElement::Choice(vec![
        b"SFX".map(MaskedByte::exactly).to_vec(),
        b"SRSFXFX".map(MaskedByte::exactly).to_vec(),
    ]));
    let placed = Placement::FromStart {
        distance: 0,
        shift: 1_000,
    };
    let image_bytes = image_finding_at(
        placed,
        &[(mark, CAPPED_BY_THE_TYPING_RULES)],
        MOST_FOUND_AT_OFFSETS,
    );
    let image = Image::open(&image_bytes).unwrap();
    let mut object = vec![0u8; 2_000];
    object[10..18].copy_from_slice(b"RSRSFXFX");

    assert_eq!(
        types_found(&image, &object),
        [10, 12].map(|at| (CAPPED_BY_THE_TYPING_RULES, at, Recording::WithinTheCount))
    );
}

#[test]
fn marks_are_recorded_by_where_they_start_and_the_first_loaded_of_those_at_one_start() {
    let over_a_range = Placement::FromStart {
        distance: 0,
        shift: 32_768,
    };
    let archive = (
        Placement::Anywhere,
        exactly(b"RSFX\x1a\x07\0"),
        CAPPED_BY_THE_FILE_COUNT,
    );
    let recorded = |marks: &[(Placement, Vec<PatternElement>, ObjectKind)]| {
        let image_bytes = image_finding_each_at(marks, MOST_FOUND_AT_OFFSETS);
        let image = Image::open(&image_bytes).unwrap();
        let mut object = vec![0u8; 50_000];
        object[5_000..5_007].copy_from_slice(b"RSFX\x1a\x07\0");
        let recorded = |fed_at_once| -> Vec<(ObjectKind, u64)> {
            types_found_in_pieces(&image, &object, fed_at_once)
                .into_iter()
                .filter(|(_, _, recording)| *recording == Recording::WithinTheCount)
                .map(|(kind, at, _)| (kind, at))
                .collect()
        };
        let whole = recorded(object.len());
        for fed_at_once in [1, 7, 4_096] {
            assert_eq!(recorded(fed_at_once), whole, "{fed_at_once} at a time");
        }
        whole
    };
    let mut any_byte_before = vec![PatternElement::Byte(MaskedByte::ANY)];
    any_byte_before.extend(exactly(b"RSFX\x1a\x07\0"));
    for placement in [over_a_range, Placement::Anywhere] {
        for (mark, starts_at) in [
            (exactly(b"RSFX"), 5_000),
            (exactly(b"RSFX\x1a"), 5_000),
            (exactly(b"SFX\x1a\x07"), 5_001),
            (exactly(b"FX\x1a\x07"), 5_002),
            (any_byte_before.clone(), 4_999),
        ] {
            let beside = (placement, mark, CAPPED_BY_THE_TYPING_RULES);
            let archive_find = (CAPPED_BY_THE_FILE_COUNT, 5_000);
            let beside_find = (CAPPED_BY_THE_TYPING_RULES, starts_at);
            let both = |loaded_first| match starts_at {
                5_000 => vec![loaded_first],
                4_999 => vec![beside_find, archive_find],
                _ => vec![archive_find, beside_find],
            };
            assert_eq!(
                recorded(&[archive.clone(), beside.clone()]),
                both(archive_find),
                "{beside:?} loaded after"
            );
            assert_eq!(
                recorded(&[beside.clone(), archive.clone()]),
                both(beside_find),
                "{beside:?} loaded before"
            );
        }
    }
}

#[test]
fn a_mark_at_the_last_start_of_each_block_of_a_range_is_found() {
    let placed = Placement::FromStart {
        distance: 0,
        shift: 9_000,
    };
    let marks = [(exactly(b"RSFX"), CAPPED_BY_THE_TYPING_RULES)];
    let image_bytes = image_finding_at(placed, &marks, MOST_FOUND_AT_OFFSETS);
    let image = Image::open(&image_bytes).unwrap();
    for start in [4_094, 4_095, 4_096, 8_190, 8_191, 8_192, 8_999, 9_000] {
        let mut object = vec![0u8; 50_000];
        object[start..start + 4].copy_from_slice(b"RSFX");
        for fed_at_once in [1, 4_096, 50_000] {
            assert_eq!(
                types_found_in_pieces(&image, &object, fed_at_once),
                [(
                    CAPPED_BY_THE_TYPING_RULES,
                    start as u64,
                    Recording::WithinTheCount
                )],
                "at {start}, {fed_at_once} bytes at a time"
            );
        }
    }
}

fn exactly(mark: &[u8]) -> Vec<PatternElement> {
    mark.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn types_found(image: &Image<'_>, object: &[u8]) -> Vec<(ObjectKind, u64, Recording)> {
    types_found_in_pieces(image, object, object.len())
}

fn types_found_in_pieces(
    image: &Image<'_>,
    object: &[u8],
    fed_at_once: usize,
) -> Vec<(ObjectKind, u64, Recording)> {
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: false,
            largest_object_for_regular_expressions: None,
            most_files: Some(MOST_FILES),
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(image, request, object, || Ok(None)).unwrap();
    for piece in object.chunks(fed_at_once) {
        scan.feed(piece).unwrap();
    }
    let ScanEnd::Complete(outcomes) = scan.finish().unwrap() else {
        unreachable!("one pass and no bound");
    };
    outcomes
        .types_found
        .iter()
        .map(|found| (found.kind, found.offset, found.recording))
        .collect()
}

fn image_finding(
    marks: &[(Vec<PatternElement>, ObjectKind)],
    most_found_at_offsets: u32,
) -> Vec<u8> {
    image_finding_at(Placement::Anywhere, marks, most_found_at_offsets)
}

fn image_finding_at(
    placement: Placement,
    marks: &[(Vec<PatternElement>, ObjectKind)],
    most_found_at_offsets: u32,
) -> Vec<u8> {
    let marks: Vec<_> = marks
        .iter()
        .map(|(elements, found)| (placement, elements.clone(), *found))
        .collect();
    image_finding_each_at(&marks, most_found_at_offsets)
}

fn image_finding_each_at(
    marks: &[(Placement, Vec<PatternElement>, ObjectKind)],
    most_found_at_offsets: u32,
) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for (placement, elements, found) in marks {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: *placement,
                report_rank: 0,
                pattern: &Pattern {
                    before: None,
                    elements: elements.clone(),
                    after: None,
                },
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: *found,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        described(
            RecognitionRank::default(),
            OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            None,
        ),
    );
    for (kind, priority, recorded) in [
        (
            CAPPED_BY_THE_TYPING_RULES,
            565,
            OffsetsRecorded::UpToTheTypingRulesCount,
        ),
        (
            CAPPED_BY_THE_FILE_COUNT,
            564,
            OffsetsRecorded::UpToTheFileCount,
        ),
    ] {
        builder.describe_object_kind(
            kind,
            described(
                rank(priority, true),
                OwnBytes::NotMatched,
                Some(FoundAtAnOffset::Embedded {
                    object: EmbeddedObject {
                        scanned_as: ObjectKind::Rar,
                        starts_before_the_match: 0,
                        recorded,
                        held_starts: HeldStarts::CompletingStartFirst,
                    },
                    hosts: Hosts::Any,
                }),
            ),
        );
    }
    builder.describe_object_kind(
        NOT_ACTED_ON_AT_AN_OFFSET,
        described(rank(561, false), OwnBytes::NotMatched, None),
    );
    builder.finish().unwrap()
}

fn rank(priority: u32, always_replaces: bool) -> RecognitionRank {
    RecognitionRank {
        priority,
        always_replaces,
        left_for_the_full_scan: false,
        ends_recognition: false,
        found_by: FoundBy::TheReference,
    }
}

fn described(
    recognition: RecognitionRank,
    own_bytes: OwnBytes,
    found_at_an_offset: Option<FoundAtAnOffset>,
) -> KindDescription {
    KindDescription {
        format_name: "described".to_owned(),
        groups: vec![GENERIC],
        recognition,
        own_bytes,
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset,
        executable: false,
    }
}
