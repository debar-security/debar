#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use debar_image::{
    Category, Image, ImageBuilder, Indicator, KindDescription, MaskedByte, ObjectKind, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup,
};
use debar_matching::{
    GroupSelection, ObjectContext, PatternRequest, PatternSettings, UnwantedCategories, WorkMeter,
    scan_object_within,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const STARTS_ALLOWED: u32 = 60_000;
const OBJECT_LENGTH: usize = 64 * 1024;
const RUN_LENGTH: usize = 64;
const HIGH_NIBBLE: u8 = 0xf0;
const ACCEPTED_BYTE: u8 = b'A';
const REFUSED_BYTE: u8 = b'1';

fn high_nibble_run() -> Pattern {
    Pattern {
        before: None,
        elements: vec![
            PatternElement::Byte(MaskedByte {
                value: ACCEPTED_BYTE & HIGH_NIBBLE,
                mask: HIGH_NIBBLE,
            });
            RUN_LENGTH
        ],
        after: None,
    }
}

fn image_of_one_anchorless_signature_over_a_range() -> Vec<u8> {
    let pattern = high_nibble_run();
    let mut builder = ImageBuilder::new();
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: 0,
                shift: STARTS_ALLOWED,
            },
            report_rank: 0,
            pattern: &pattern,
            outcome: PatternOutcome::Detection {
                name: "Test.Anchorless",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "BinaryData".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    builder.finish().unwrap()
}

fn scanned(image: &Image<'_>, object: &[u8]) -> (usize, u64) {
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut work = WorkMeter::unlimited();
    let detections = scan_object_within(image, request, || Ok(None), object, &mut work)
        .unwrap()
        .detections
        .len();
    (detections, work.spent())
}

#[test]
fn a_range_search_ended_by_a_match_at_its_first_start_charges_less_than_one_searched_to_its_end() {
    let image = image_of_one_anchorless_signature_over_a_range();
    let image = Image::open(&image).unwrap();

    let (found_at_first, work_found_at_first) =
        scanned(&image, &vec![ACCEPTED_BYTE; OBJECT_LENGTH]);
    let (found_nowhere, work_exhausted) = scanned(&image, &vec![REFUSED_BYTE; OBJECT_LENGTH]);

    assert_eq!((found_at_first, found_nowhere), (1, 0));
    assert!(
        work_found_at_first < work_exhausted,
        "{work_found_at_first} units for a match at the first start, {work_exhausted} for a range searched to its end"
    );
}
