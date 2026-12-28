#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::alloc::System;

use cap::Cap;
use debar_image::{
    Category, ContentSubsignature, CountComparison, CountTest, Expression, Image, ImageBuilder,
    Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MacroGroup,
    MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, Subsignature,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternScan, PatternSettings,
    ScanEnd, UnwantedCategories, largest_matching_state_bytes,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const GENERIC: SignatureGroup = SignatureGroup(0);
const SIGNATURES_SHARING_A_BODY: usize = 400;
const BESIDE_THE_MATCHING_STATE_BYTES: u64 = 128 * 1024;

fn pattern(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .copied()
            .map(MaskedByte::exactly)
            .map(PatternElement::Byte)
            .collect(),
        after: None,
    }
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let group = MacroGroup::numbered(1).unwrap();
    for number in 0..SIGNATURES_SHARING_A_BODY {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: GENERIC,
                category: Category::Malware,
                name: &format!("Test.Shares-{number}"),
                indicator: Indicator::Strong,
                expression: &Expression::Subsignature {
                    index: 1,
                    count: Some(CountTest {
                        comparison: CountComparison::MoreThan(0),
                        distinct_at_least: 0,
                    }),
                },
                subsignatures: &[
                    Subsignature::Content(ContentSubsignature {
                        in_either_case: false,
                        placement: Placement::Anywhere,
                        patterns: vec![pattern(b"m=")],
                    }),
                    Subsignature::Macro(MacroSubsignature {
                        group,
                        minimum: 0,
                        maximum: 9,
                    }),
                ],
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
    }
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern(b"xyz"),
            outcome: PatternOutcome::SeenByMacros(group),
        })
        .unwrap();
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "binary data".to_owned(),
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

#[test]
fn bodies_met_at_many_places_by_many_signatures_are_counted_without_listing_each() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let object = b"m=".repeat(64 * 1024);
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: u64::try_from(object.len()).unwrap(),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let held_before = ALLOCATOR.allocated();
    let mut scan = PatternScan::new(&image, request, &object[..], || Ok(None)).unwrap();
    for piece in object.chunks(4096) {
        scan.feed(piece).unwrap();
    }
    assert!(matches!(scan.finish().unwrap(), ScanEnd::Complete(_)));
    let held = u64::try_from(ALLOCATOR.max_allocated() - held_before).unwrap();
    let state = largest_matching_state_bytes(&image).unwrap();
    assert!(
        held <= state + BESIDE_THE_MATCHING_STATE_BYTES,
        "{held} bytes held beside a state of {state}"
    );
}
