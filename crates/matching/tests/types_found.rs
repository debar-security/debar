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
fn finds_past_the_count_are_kept_once_for_each_kind_between_finds_that_may_be_taken() {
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
    let may_be_taken = u64::from(MOST_FOUND_AT_OFFSETS);
    let mut expected: Vec<(ObjectKind, u64)> = Vec::new();
    for (kind, alone) in [
        (CAPPED_BY_THE_TYPING_RULES, may_be_taken),
        (CAPPED_BY_THE_FILE_COUNT, may_be_taken - 1),
    ] {
        expected.extend((0..alone).map(|repeat| (kind, offset_of(repeat, kind))));
        expected.push((kind, offset_of(last, kind)));
    }
    expected.push((
        NOT_ACTED_ON_AT_AN_OFFSET,
        offset_of(0, NOT_ACTED_ON_AT_AN_OFFSET),
    ));
    expected.push((
        NOT_ACTED_ON_AT_AN_OFFSET,
        offset_of(last, NOT_ACTED_ON_AT_AN_OFFSET),
    ));
    expected.sort_by_key(|(_, offset)| *offset);
    assert_eq!(found, expected);
}

fn exactly(mark: &[u8]) -> Vec<PatternElement> {
    mark.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn types_found(image: &Image<'_>, object: &[u8]) -> Vec<(ObjectKind, u64)> {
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
    scan_object(image, request, || Ok(None), object)
        .unwrap()
        .types_found
        .iter()
        .map(|found| (found.kind, found.offset))
        .collect()
}

fn image_finding(
    marks: &[(Vec<PatternElement>, ObjectKind)],
    most_found_at_offsets: u32,
) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for (elements, found) in marks {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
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
    for (kind, priority, recorded_up_to_the_file_count) in [
        (CAPPED_BY_THE_TYPING_RULES, 565, false),
        (CAPPED_BY_THE_FILE_COUNT, 564, true),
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
                        recorded_up_to_the_file_count,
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
