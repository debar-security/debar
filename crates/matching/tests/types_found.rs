#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, Hosts, Image, ImageBuilder,
    KindDescription, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternSettings,
    UnwantedCategories, scan_object,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MOST_FOUND_AT_OFFSETS: u32 = 10;
const MOST_FILES: u64 = 3;
const REPEATS: usize = 20_000;
const CAPPED_BY_THE_TYPING_RULES: (&[u8; 4], ObjectKind) = (b"RSFX", ObjectKind::RarSelfExtracting);
const CAPPED_BY_THE_FILE_COUNT: (&[u8; 4], ObjectKind) = (b"ZSFX", ObjectKind::ZipSelfExtracting);
const NOT_ACTED_ON_AT_AN_OFFSET: (&[u8; 4], ObjectKind) = (b"HTML", ObjectKind::Html);
const MARKS: [(&[u8; 4], ObjectKind); 3] = [
    CAPPED_BY_THE_TYPING_RULES,
    CAPPED_BY_THE_FILE_COUNT,
    NOT_ACTED_ON_AT_AN_OFFSET,
];

#[test]
fn a_kind_found_at_every_offset_keeps_only_the_offsets_a_scan_can_act_on_and_its_last() {
    let image_bytes = image_finding_each_mark();
    let image = Image::open(&image_bytes).unwrap();
    let object: Vec<u8> = MARKS
        .iter()
        .flat_map(|(mark, _)| mark.iter().copied())
        .cycle()
        .take(REPEATS * MARKS.len() * 4)
        .collect();
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: false,
            largest_object_for_regular_expressions: None,
            most_files: Some(MOST_FILES),
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };

    let outcomes = scan_object(&image, request, || Ok(None), &object).unwrap();

    let found: Vec<(ObjectKind, u64)> = outcomes
        .types_found
        .iter()
        .map(|found| (found.kind, found.offset))
        .collect();
    let mut expected: Vec<(ObjectKind, u64)> = Vec::new();
    for (place, kind, kept) in [
        (
            0,
            CAPPED_BY_THE_TYPING_RULES.1,
            u64::from(MOST_FOUND_AT_OFFSETS) + 1,
        ),
        (1, CAPPED_BY_THE_FILE_COUNT.1, MOST_FILES + 1),
        (2, NOT_ACTED_ON_AT_AN_OFFSET.1, 1),
    ] {
        let offset_of = |repeat: u64| repeat * (MARKS.len() as u64) * 4 + place * 4;
        expected.extend((0..kept).map(|repeat| (kind, offset_of(repeat))));
        expected.push((kind, offset_of(REPEATS as u64 - 1)));
    }
    expected.sort_by_key(|(_, offset)| *offset);
    assert_eq!(found, expected);
}

fn image_finding_each_mark() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for (mark, found) in MARKS {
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
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: MOST_FOUND_AT_OFFSETS,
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
    for (kind, recorded_up_to_the_file_count) in [
        (CAPPED_BY_THE_TYPING_RULES.1, false),
        (CAPPED_BY_THE_FILE_COUNT.1, true),
    ] {
        builder.describe_object_kind(
            kind,
            described(
                rank(565, true),
                OwnBytes::NotMatched,
                Some(FoundAtAnOffset::Embedded {
                    object: EmbeddedObject {
                        scanned_as: ObjectKind::Rar,
                        starts_before_the_match: 0,
                        recorded_up_to_the_file_count,
                    },
                    hosts: Hosts::Any,
                }),
            ),
        );
    }
    builder.describe_object_kind(
        NOT_ACTED_ON_AT_AN_OFFSET.1,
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
