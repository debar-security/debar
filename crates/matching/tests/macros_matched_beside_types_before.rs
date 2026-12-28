#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use debar_image::{
    Category, ContentSubsignature, CountComparison, CountTest, Expression, Image, ImageBuilder,
    Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MacroGroup,
    MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, Subsignature,
};
use debar_matching::{
    GroupSelection, MatchedGroups, MatchingBounds, ObjectContext, PatternOutcomes, PatternRequest,
    PatternScan, PatternSettings, ScanEnd, UnwantedCategories,
};

const WITH_THE_MACRO: SignatureGroup = SignatureGroup(0);
const BESIDE_IT: SignatureGroup = SignatureGroup(1);
const OBJECT: &[u8] = b"m=ok......cab.............ab..m=";

fn in_parts(parts: &[&[u8]]) -> Pattern {
    let mut elements = Vec::new();
    for part in parts {
        if !elements.is_empty() {
            elements.push(PatternElement::PartBreak {
                minimum: 0,
                maximum: None,
            });
        }
        elements.extend(
            part.iter()
                .copied()
                .map(MaskedByte::exactly)
                .map(PatternElement::Byte),
        );
    }
    Pattern {
        before: None,
        elements,
        after: None,
    }
}

fn described(builder: &mut ImageBuilder, kind: ObjectKind, groups: Vec<SignatureGroup>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: "described".to_owned(),
            groups,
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
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let answers = MacroGroup::numbered(1).unwrap();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: WITH_THE_MACRO,
            category: Category::Malware,
            name: "Test.Answered",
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
                    patterns: vec![in_parts(&[b"m="])],
                }),
                Subsignature::Macro(MacroSubsignature {
                    group: answers,
                    minimum: 0,
                    maximum: 9,
                }),
            ],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    for (group, parts, outcome) in [
        (
            WITH_THE_MACRO,
            [&b"never"[..], b"ab"],
            PatternOutcome::SeenByMacros(answers),
        ),
        (
            BESIDE_IT,
            [&b"cab"[..], b"neither"],
            PatternOutcome::Detection {
                name: "Test.Beside",
                indicator: Indicator::Strong,
            },
        ),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &in_parts(&parts),
                outcome,
            })
            .unwrap();
    }
    builder
        .add_pattern_signature(&PatternSignature {
            group: WITH_THE_MACRO,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &in_parts(&[b"ok"]),
            outcome: PatternOutcome::SeenByMacros(answers),
        })
        .unwrap();
    builder.see_parts_beside(WITH_THE_MACRO, BESIDE_IT);
    described(
        &mut builder,
        ObjectKind::Other,
        vec![WITH_THE_MACRO, BESIDE_IT],
    );
    described(&mut builder, ObjectKind::BinaryData, vec![WITH_THE_MACRO]);
    builder.finish().unwrap()
}

fn matched_as(
    image: &Image<'_>,
    kind: ObjectKind,
    matched_before: &MatchedGroups,
) -> PatternOutcomes {
    let request = PatternRequest {
        selection: GroupSelection::ForKind(kind),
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
        object_length: u64::try_from(OBJECT.len()).unwrap(),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan =
        PatternScan::reusing(image, request, OBJECT, || Ok(None), matched_before).unwrap();
    loop {
        scan.feed(OBJECT).unwrap();
        match scan.finish().unwrap() {
            ScanEnd::Complete(outcomes) => return outcomes,
            ScanEnd::SecondPassNeeded(second) => scan = *second,
            ScanEnd::OutOfWork(_) | ScanEnd::WholeObjectNeeded(_) => panic!("the whole scan fits"),
        }
    }
}

fn names(image: &Image<'_>, outcomes: &PatternOutcomes) -> Vec<String> {
    outcomes
        .logical
        .detections()
        .map(|detection| image.signature_name(detection.name).unwrap().text)
        .collect()
}

#[test]
fn a_macro_is_answered_alike_whether_the_group_beside_it_was_matched_before_or_not() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let none = MatchedGroups::default();
    let alone = matched_as(&image, ObjectKind::BinaryData, &none);
    assert_eq!(names(&image, &alone), ["Test.Answered"]);

    let before = matched_as(&image, ObjectKind::Other, &none);
    let again = matched_as(&image, ObjectKind::BinaryData, &before.matched_groups);
    assert_eq!(names(&image, &again), ["Test.Answered"]);
    assert_eq!(again.logical, alone.logical);
}
