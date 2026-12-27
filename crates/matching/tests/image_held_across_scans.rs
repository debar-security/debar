#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::alloc::System;

use cap::Cap;
use debar_image::{
    Category, ContentSubsignature, Expression, ExpressionAnchoring, ExpressionForm,
    ExpressionMatches, Image, ImageBuilder, Indicator, KindDescription, LogicalConditions,
    LogicalOutcome, LogicalSignature, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement,
    Placement, RecognitionRank, RegularExpressionSubsignature, SignatureGroup, Subsignature,
    WithItsOptionsSwitchedOff,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternSettings,
    UnwantedCategories, scan_object,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const GENERIC: SignatureGroup = SignatureGroup(0);
const TRIGGERED: &[u8] = b"MARK....x123y";

fn image_with_a_regular_expression() -> Vec<u8> {
    let expression = Expression::Subsignature {
        index: 1,
        count: None,
    };
    let subsignatures = [
        Subsignature::Content(ContentSubsignature {
            in_either_case: false,
            placement: Placement::Anywhere,
            patterns: vec![Pattern {
                before: None,
                elements: b"MARK"
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            }],
        }),
        Subsignature::RegularExpression(RegularExpressionSubsignature {
            trigger: Some(Expression::Subsignature {
                index: 0,
                count: None,
            }),
            placement: Placement::Anywhere,
            expression: ExpressionForm::Linear(
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse("x[0-9]+y")
                    .unwrap(),
            ),
            anchoring: ExpressionAnchoring::AtAnUnshiftedPlacement,
            matches: ExpressionMatches::First,
            bounded_by_shift: false,
            with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
        }),
    ];
    let mut builder = ImageBuilder::new();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: GENERIC,
            category: Category::Malware,
            name: "Test.Regular",
            indicator: Indicator::Strong,
            expression: &expression,
            subsignatures: &subsignatures,
            conditions: &LogicalConditions::default(),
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

fn detected(image: &Image<'_>, object: &[u8]) -> bool {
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
    scan_object(image, request, || Ok(None), object)
        .unwrap()
        .logical
        .detections()
        .next()
        .is_some()
}

#[test]
fn scans_leave_nothing_allocated_for_the_image_they_scanned_on() {
    let bytes = image_with_a_regular_expression();
    let warmed_up = Image::open(&bytes).unwrap();
    assert!(detected(&warmed_up, TRIGGERED));
    let image = Image::open(&bytes).unwrap();

    for scan in ["first", "second"] {
        let before = ALLOCATOR.allocated();
        let found = detected(&image, TRIGGERED);
        let after = ALLOCATOR.allocated();

        assert!(found, "the {scan} scan");
        assert_eq!(
            after,
            before,
            "the {scan} scan, which searched a regular expression, left {} bytes allocated with the image",
            after.saturating_sub(before)
        );
    }
}
