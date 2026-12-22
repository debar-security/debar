#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, KindDescription, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes, Pattern,
    PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup,
    TypeFinding, TypingRules,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternSettings, Recording,
    UnwantedCategories, scan_object,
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

fn exactly(mark: &[u8]) -> Vec<PatternElement> {
    mark.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn types_found(image: &Image<'_>, object: &[u8]) -> Vec<(ObjectKind, u64, Recording)> {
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
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    scan_object(image, request, || Ok(None), object)
        .unwrap()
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
    let mut builder = ImageBuilder::new();
    for (elements, found) in marks {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement,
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
