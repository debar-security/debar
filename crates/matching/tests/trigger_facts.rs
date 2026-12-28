#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use debar_image::{
    ByteComparison, ByteEncoding, ByteOrder, Category, ContentSubsignature, CountComparison,
    CountTest, Expression, ExpressionAnchoring, ExpressionForm, ExpressionMatches, Image,
    ImageBuilder, Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature,
    MacroGroup, MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, PartMemory, Pattern,
    PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    RegularExpressionSubsignature, SignatureGroup, SignatureProgramId, Subsignature,
    ValueComparison, WithItsOptionsSwitchedOff,
};
use debar_matching::{
    GroupSelection, MatchedGroups, ObjectContext, PatternOutcomes, PatternRequest, PatternScan,
    PatternSettings, ScanEnd, SubsignatureFacts, UnwantedCategories, WorkMeter,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const PROGRAM: SignatureProgramId = SignatureProgramId(0);

fn bytes(text: &[u8]) -> Vec<PatternElement> {
    text.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn pattern(elements: Vec<PatternElement>) -> Pattern {
    Pattern {
        before: None,
        elements,
        after: None,
    }
}

fn content(text: &[u8]) -> Subsignature {
    alternatives(&[text])
}

fn alternatives(texts: &[&[u8]]) -> Subsignature {
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: texts.iter().map(|text| pattern(bytes(text))).collect(),
    })
}

fn in_parts(first: &[u8], minimum: u32, maximum: u32, second: &[u8]) -> Subsignature {
    let mut elements = bytes(first);
    elements.push(PatternElement::PartBreak {
        minimum,
        maximum: Some(maximum),
    });
    elements.extend(bytes(second));
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![pattern(elements)],
    })
}

fn leaf(index: u16) -> Expression {
    Expression::Subsignature { index, count: None }
}

fn more_than(index: u16, count: u32) -> Expression {
    Expression::Subsignature {
        index,
        count: Some(CountTest {
            comparison: CountComparison::MoreThan(count),
            distinct_at_least: 0,
        }),
    }
}

fn binary_data() -> KindDescription {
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
    }
}

fn image_of(
    outcome: LogicalOutcome,
    expression: &Expression,
    subsignatures: &[Subsignature],
) -> Vec<u8> {
    image_with_macro_groups(outcome, expression, subsignatures, &[])
}

fn image_with_macro_groups(
    outcome: LogicalOutcome,
    expression: &Expression,
    subsignatures: &[Subsignature],
    macro_groups: &[(MacroGroup, &[u8])],
) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome,
            group: GENERIC,
            category: Category::Malware,
            name: "Test.Trigger",
            indicator: Indicator::Strong,
            expression,
            subsignatures,
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    for (number, text) in macro_groups {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &pattern(bytes(text)),
                outcome: PatternOutcome::SeenByMacros(*number),
            })
            .unwrap();
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.describe_object_kind(ObjectKind::BinaryData, binary_data());
    builder.finish().unwrap()
}

fn trigger_image(expression: &Expression, subsignatures: &[Subsignature]) -> Vec<u8> {
    image_of(
        LogicalOutcome::RunProgram(PROGRAM),
        expression,
        subsignatures,
    )
}

fn request(object: &[u8]) -> PatternRequest<'static> {
    PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    }
}

fn matched(mut scan: PatternScan<'_, '_, '_>, object: &[u8]) -> PatternOutcomes {
    loop {
        if scan.needs_the_bytes() {
            for chunk in object.chunks(7) {
                scan.feed(chunk).unwrap();
            }
        } else {
            scan.skip(object.len()).unwrap();
        }
        match scan.finish().unwrap() {
            ScanEnd::Complete(outcomes) | ScanEnd::OutOfWork(outcomes) => return outcomes,
            ScanEnd::SecondPassNeeded(second) => scan = *second,
            ScanEnd::WholeObjectNeeded(waiting) => {
                return waiting
                    .match_whole_object(&object)
                    .unwrap()
                    .into_outcomes()
                    .unwrap();
            }
        }
    }
}

fn outcomes_of(image: &[u8], object: &[u8]) -> PatternOutcomes {
    let image = Image::open(image).unwrap();
    matched(
        PatternScan::new(&image, request(object), object, || Ok(None)).unwrap(),
        object,
    )
}

fn facts_from(outcomes: &PatternOutcomes) -> Vec<SubsignatureFacts> {
    let triggers: Vec<_> = outcomes.logical.program_triggers().collect();
    assert_eq!(triggers.len(), 1, "one program trigger");
    assert_eq!(triggers[0].outcome, LogicalOutcome::RunProgram(PROGRAM));
    triggers[0].subsignatures.clone()
}

fn facts(image: &[u8], object: &[u8]) -> Vec<SubsignatureFacts> {
    facts_from(&outcomes_of(image, object))
}

fn seen(count: u32, first_start: u64) -> SubsignatureFacts {
    SubsignatureFacts {
        count,
        first_start: Some(first_start),
    }
}

const NEVER_SEEN: SubsignatureFacts = SubsignatureFacts {
    count: 0,
    first_start: None,
};

fn repeated(piece: &[u8], times: usize) -> Vec<u8> {
    let mut object = b"..".to_vec();
    for _ in 0..times {
        object.extend_from_slice(piece);
    }
    object
}

#[test]
fn a_trigger_counts_every_match_past_the_ceiling_its_expression_needs() {
    let image = trigger_image(&leaf(0), &[content(b"MARK")]);
    assert_eq!(facts(&image, &repeated(b"MARK.", 5)), [seen(5, 2)]);
    let counted = trigger_image(&more_than(0, 2), &[content(b"MARK")]);
    assert_eq!(facts(&counted, &repeated(b"MARK.", 40)), [seen(40, 2)]);
}

#[test]
fn a_trigger_is_told_of_a_body_before_a_macro_the_count_the_macro_leaves_and_its_first_start() {
    let group = MacroGroup::numbered(3).unwrap();
    let image = image_with_macro_groups(
        LogicalOutcome::RunProgram(PROGRAM),
        &leaf(0),
        &[
            content(b"MARK"),
            Subsignature::Macro(MacroSubsignature {
                group,
                minimum: 5,
                maximum: 7,
            }),
        ],
        &[(group, b"near")],
    );
    let object = b"..MARK....MARK.near..MARK...";
    assert_eq!(facts(&image, object)[0], seen(2, 2));
}

#[test]
fn a_trigger_counts_overlapping_matches_at_each_later_start() {
    let image = trigger_image(&leaf(0), &[content(b"AAAA")]);
    assert_eq!(facts(&image, b"AAAAAA"), [seen(3, 0)]);
}

#[test]
fn a_match_at_a_start_already_counted_is_seen_but_not_counted_again() {
    let image = trigger_image(&leaf(0), &[alternatives(&[b"MARK", b"MARKER"])]);
    assert_eq!(facts(&image, b"..MARKER..MARK"), [seen(2, 2)]);
}

#[test]
fn a_subsignature_that_never_matched_has_no_count_and_no_first_start() {
    let expression = Expression::Any(Box::new(leaf(0)), Box::new(leaf(1)));
    let image = trigger_image(&expression, &[content(b"MARK"), content(b"SIGN")]);
    assert_eq!(facts(&image, b"....MARK"), [seen(1, 4), NEVER_SEEN]);
}

#[test]
fn a_subsignature_in_parts_starts_where_its_first_part_starts() {
    let image = trigger_image(&leaf(0), &[in_parts(b"ABCD", 2, 6, b"xy")]);
    assert_eq!(facts(&image, b"...ABCD...xy"), [seen(1, 3)]);
}

#[test]
fn a_first_part_of_varying_length_starts_at_its_first_byte() {
    let mut elements = bytes(b"AB");
    elements.push(PatternElement::Gap {
        minimum: 0,
        maximum: Some(3),
    });
    elements.extend(bytes(b"CD"));
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(4),
    });
    elements.extend(bytes(b"xy"));
    let subsignature = Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![pattern(elements)],
    });
    let image = trigger_image(&leaf(0), &[subsignature]);
    assert_eq!(facts(&image, b"...AB..CD..xy"), [seen(1, 3)]);
}

#[test]
fn a_subsignature_in_parts_counts_each_completion_from_the_same_first_part() {
    let image = trigger_image(&leaf(0), &[in_parts(b"ABCD", 2, 6, b"xy")]);
    assert_eq!(facts(&image, b"ABCD..xy.xy"), [seen(2, 0)]);
}

#[test]
fn a_subsignature_in_parts_starts_at_the_first_part_its_second_part_chained_to() {
    let image = trigger_image(&leaf(0), &[in_parts(b"ABCD", 2, 6, b"xy")]);
    let mut object = b"ABCD".to_vec();
    object.extend_from_slice(&[b'.'; 20]);
    object.extend_from_slice(b"ABCD...xy");
    assert_eq!(facts(&image, &object), [seen(1, 24)]);
}

#[test]
fn a_subsignature_in_parts_starts_at_the_first_part_in_reach_however_many_follow_it_too_close() {
    let image = trigger_image(&leaf(0), &[in_parts(b"ABCD", 60, 70, b"xy")]);
    for too_close in [0, 1, 8, 9, 10] {
        let mut object = b"ABCD".to_vec();
        object.extend_from_slice(&[b'.'; 200]);
        object.extend_from_slice(b"ABCD");
        for _ in 0..too_close {
            object.extend_from_slice(b"ABCD.");
        }
        object.resize(270, b'.');
        object.extend_from_slice(b"xy");
        assert_eq!(facts(&image, &object), [seen(1, 204)], "{too_close}");
    }
}

#[test]
fn a_subsignature_in_three_parts_starts_at_the_first_part_a_second_part_last_brought_forward() {
    let mut elements = bytes(b"AA");
    elements.push(PatternElement::PartBreak {
        minimum: 3,
        maximum: Some(3),
    });
    elements.extend(bytes(b"BB"));
    elements.push(PatternElement::PartBreak {
        minimum: 9,
        maximum: Some(14),
    });
    elements.extend(bytes(b"CC"));
    let subsignature = Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![pattern(elements)],
    });
    let image = trigger_image(&leaf(0), &[subsignature]);
    assert_eq!(facts(&image, b"AA...BB...AA...BB...CC"), [seen(1, 10)]);
}

#[test]
fn a_subsignature_matched_in_a_second_pass_counts_from_the_start_of_the_object() {
    let expression = Expression::All(Box::new(leaf(0)), Box::new(leaf(1)));
    let image = trigger_image(&expression, &[content(b"RARE-SIGNED-TEXT"), content(b"MA")]);
    let object = b"MA..MA..RARE-SIGNED-TEXT..MA";
    let outcomes = outcomes_of(&image, object);
    assert!(outcomes.second_pass.is_some(), "the common part is gated");
    assert_eq!(facts_from(&outcomes), [seen(1, 8), seen(3, 0)]);
}

#[test]
fn a_regular_expression_in_a_trigger_counts_each_match_from_its_start() {
    let expression = leaf(1);
    let regular = RegularExpressionSubsignature {
        trigger: Some(leaf(0)),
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
        matches: ExpressionMatches::EveryOneNotOverlapping,
        bounded_by_shift: false,
        with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
    };
    let image = trigger_image(
        &expression,
        &[content(b"MARK"), Subsignature::RegularExpression(regular)],
    );
    assert_eq!(
        facts(&image, b"MARK.x1y.x22y.x3y"),
        [seen(1, 0), seen(3, 5)]
    );
}

#[test]
fn a_byte_comparison_in_a_trigger_is_counted_with_no_first_start() {
    let comparison = Subsignature::ByteComparison(ByteComparison {
        subsignature: 0,
        displacement: 4,
        encoding: ByteEncoding::Binary(ByteOrder::Big),
        length: 2,
        exact: false,
        comparisons: vec![ValueComparison::Greater(512)],
    });
    let image = trigger_image(&leaf(1), &[content(b"MARK"), comparison]);
    assert_eq!(
        facts(&image, b"..MARK\x02\x01"),
        [
            seen(1, 2),
            SubsignatureFacts {
                count: 1,
                first_start: None
            }
        ]
    );
}

#[test]
fn trigger_facts_belong_to_one_pass_and_survive_a_pass_matched_again() {
    let bytes = trigger_image(&leaf(0), &[content(b"MARK")]);
    let image = Image::open(&bytes).unwrap();
    let object = repeated(b"MARK.", 3);
    let first = matched(
        PatternScan::new(&image, request(&object), &object[..], || Ok(None)).unwrap(),
        &object,
    );
    let second = matched(
        PatternScan::new(&image, request(&object), &object[..], || Ok(None)).unwrap(),
        &object,
    );
    assert_eq!(facts_from(&first), [seen(3, 2)]);
    assert_eq!(facts_from(&second), [seen(3, 2)]);
    let again = matched(
        PatternScan::reusing(
            &image,
            request(&object),
            &object[..],
            || Ok(None),
            &first.matched_groups,
        )
        .unwrap(),
        &object,
    );
    assert_eq!(facts_from(&again), [seen(3, 2)]);
    let fresh = matched(
        PatternScan::reusing(
            &image,
            request(&object),
            &object[..],
            || Ok(None),
            &MatchedGroups::default(),
        )
        .unwrap(),
        &object,
    );
    assert_eq!(facts_from(&fresh), [seen(3, 2)]);
}

#[test]
fn a_hook_trigger_carries_no_subsignature_facts() {
    let image = image_of(
        LogicalOutcome::HookTriggered(PROGRAM),
        &leaf(0),
        &[content(b"MARK")],
    );
    let outcomes = outcomes_of(&image, b"..MARK..");
    let triggers: Vec<_> = outcomes.logical.program_triggers().collect();
    assert_eq!(triggers.len(), 1);
    assert_eq!(triggers[0].outcome, LogicalOutcome::HookTriggered(PROGRAM));
    assert_eq!(triggers[0].subsignatures, []);
}

const PROGRAM_COUNT_BYTES_AT_MOST: usize = 64;

fn logical_state_after(image: &Image<'_>, times: usize) -> (usize, PatternOutcomes) {
    let object = repeated(b"MARK.", times);
    let mut scan = PatternScan::new(image, request(&object), &object[..], || Ok(None)).unwrap();
    for chunk in object.chunks(4096) {
        scan.feed(chunk).unwrap();
    }
    let state = scan.logical_state_bytes();
    (state, matched(scan, &[]))
}

#[test]
fn a_trigger_holds_the_same_logical_state_however_many_times_it_matches() {
    let trigger = trigger_image(&more_than(0, 2), &[content(b"MARK")]);
    let trigger = Image::open(&trigger).unwrap();
    let (few, few_matched) = logical_state_after(&trigger, 4);
    let (many, many_matched) = logical_state_after(&trigger, 20_000);
    assert_eq!(facts_from(&few_matched), [seen(4, 2)]);
    assert_eq!(facts_from(&many_matched), [seen(20_000, 2)]);
    assert_eq!(few, many);
    let ordinary = image_of(
        LogicalOutcome::Detection,
        &more_than(0, 2),
        &[content(b"MARK")],
    );
    let ordinary = Image::open(&ordinary).unwrap();
    let (ordinary_few, ordinary_matched) = logical_state_after(&ordinary, 4);
    let (ordinary_many, _) = logical_state_after(&ordinary, 20_000);
    assert_eq!(ordinary_matched.logical.detections().count(), 1);
    assert_eq!(ordinary_few, ordinary_many);
    let trigger_subsignatures = trigger
        .logical_group(GENERIC)
        .unwrap()
        .unwrap()
        .program_trigger_subsignature_count() as usize;
    assert_eq!(trigger_subsignatures, 1);
    assert!(many <= ordinary_many + trigger_subsignatures * PROGRAM_COUNT_BYTES_AT_MOST);
}

fn ending_in_two_lengths() -> Subsignature {
    let mut body = pattern(bytes(b"ABCD"));
    body.elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(9),
    });
    body.elements.extend(bytes(b"xy"));
    body.elements.push(PatternElement::Choice(vec![
        b"E".map(MaskedByte::exactly).to_vec(),
        b"FF".map(MaskedByte::exactly).to_vec(),
    ]));
    body.elements.extend(bytes(b"]]]]]]"));
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![body],
    })
}

#[test]
fn a_last_part_of_several_lengths_reached_from_many_places_completes_its_body_once() {
    let image = trigger_image(&leaf(0), &[ending_in_two_lengths()]);
    for (object, completions) in [
        (&b"..ABCD..xyE]]]]]]]]]]]]"[..], 1),
        (b"..ABCD..xyFF]]]]]]]]]]]]", 1),
        (b"..ABCD..xyE]]]]]]]]..ABCD..xyFF]]]]]]]]]]", 2),
    ] {
        let found = facts(&image, object);
        assert_eq!(found[0].count, completions, "{}", object.escape_ascii());
    }
}

#[test]
fn a_body_ending_in_several_lengths_holds_no_more_places_than_its_expression_counts() {
    const COUNTED: usize = 7;
    let image = image_of(
        LogicalOutcome::Detection,
        &more_than(0, 6),
        &[ending_in_two_lengths()],
    );
    let image = Image::open(&image).unwrap();
    let state_after = |times: usize| {
        let object = repeated(b"ABCD..xyE]]]]]]]].", times);
        let mut scan =
            PatternScan::new(&image, request(&object), &object[..], || Ok(None)).unwrap();
        scan.feed(&object).unwrap();
        let state = scan.logical_state_bytes();
        (state, matched(scan, &[]).logical.detections().count())
    };
    let (none, _) = state_after(0);
    let (short_of_it, undetected) = state_after(COUNTED - 1);
    let (all, detected) = state_after(COUNTED);
    assert!(short_of_it >= none + (COUNTED - 1) * std::mem::size_of::<u64>());
    assert_eq!((undetected, detected), (0, 1));
    assert_eq!(state_after(500), (all, 1));
}

fn in_forms_placed_alike(lasts: &[&[u8]]) -> Subsignature {
    let form = |last: &[u8]| {
        let mut body = pattern(bytes(b"AB"));
        body.elements.push(PatternElement::PartBreak {
            minimum: 0,
            maximum: None,
        });
        body.elements.extend(bytes(b"xyz"));
        body.elements.push(PatternElement::Choice(vec![
            b"E".map(MaskedByte::exactly).to_vec(),
            b"EE".map(MaskedByte::exactly).to_vec(),
        ]));
        body.elements.extend(bytes(last));
        body
    };
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: lasts.iter().map(|last| form(last)).collect(),
    })
}

#[test]
fn two_forms_of_a_body_placed_at_one_point_count_twice() {
    let object = b"..AB..xyzEEF..";
    let triggered = trigger_image(&leaf(0), &[in_forms_placed_alike(&[b"E", b"EF"])]);
    assert_eq!(facts(&triggered, object)[0].count, 2);
    for (more, detections) in [(1, 1), (2, 0)] {
        let counted = image_of(
            LogicalOutcome::Detection,
            &more_than(0, more),
            &[in_forms_placed_alike(&[b"E", b"EF"])],
        );
        let found = outcomes_of(&counted, object).logical.detections().count();
        assert_eq!(found, detections, "more than {more}");
    }
}

#[test]
fn a_body_of_more_than_two_forms_is_refused() {
    let expression = more_than(0, 1);
    let subsignatures = [in_forms_placed_alike(&[b"E", b"EF", b"EG"])];
    let refused = ImageBuilder::new()
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: GENERIC,
            category: Category::Malware,
            name: "Test.Trigger",
            indicator: Indicator::Strong,
            expression: &expression,
            subsignatures: &subsignatures,
            conditions: &LogicalConditions::default(),
        })
        .unwrap_err();
    assert!(refused.to_string().contains("too many forms"), "{refused}");
}

#[test]
fn work_running_out_while_places_are_counted_is_never_taken_for_no_match() {
    const TRIED: u64 = 400;
    let image = image_of(
        LogicalOutcome::Detection,
        &more_than(0, 6),
        &[ending_in_two_lengths()],
    );
    let image = Image::open(&image).unwrap();
    let object = repeated(b"ABCD..xyE]]]]]]]].", 9);
    let scanned_within = |work: &WorkMeter| {
        let mut scan = PatternScan::reusing_with_layout_for(
            &image,
            request(&object),
            &object[..],
            |_| Ok(None),
            &MatchedGroups::default(),
            work,
        )
        .unwrap();
        let outcomes = match scan.feed(&object) {
            Ok(_) => scan.finish().and_then(ScanEnd::into_outcomes),
            Err(_) => scan.cut_short(),
        };
        outcomes.map_or(0, |outcomes| outcomes.logical.detections().count())
    };
    let unbounded = WorkMeter::allowing(u64::MAX);
    assert_eq!(scanned_within(&unbounded), 1);
    let whole = unbounded.spent();
    let mut ran_out = 0;
    for tried in 1..=TRIED {
        let work = WorkMeter::allowing(whole * tried / TRIED);
        let found = scanned_within(&work);
        assert!(found == 1 || work.ran_out(), "allowance {tried}/{TRIED}");
        ran_out += usize::from(work.ran_out());
    }
    assert!(ran_out > 0);
}

fn form_with_alternatives_before_the_bytes_that_place_the_last(
    begins: u8,
    lengths: &[usize],
    placed_by: &[u8],
) -> Pattern {
    let mut elements = bytes(b"XY");
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: None,
    });
    elements.extend(bytes(&[begins; 4]));
    elements.push(PatternElement::Choice(
        lengths
            .iter()
            .map(|length| vec![MaskedByte::ANY; *length])
            .collect(),
    ));
    elements.extend(bytes(placed_by));
    pattern(elements)
}

fn in_parts_with_alternatives_before_the_bytes_that_place_the_last(
    lengths: &[usize],
) -> Subsignature {
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![form_with_alternatives_before_the_bytes_that_place_the_last(
            0, lengths, b"ABC",
        )],
    })
}

#[test]
fn a_trigger_is_told_of_a_place_found_far_below_one_counted_before() {
    let longest = 300;
    let image = trigger_image(
        &leaf(0),
        &[in_parts_with_alternatives_before_the_bytes_that_place_the_last(&[longest, 1])],
    );
    let mut object = b"XY\0\0\0\0\0\0ABC".to_vec();
    object.resize(b"XY\0\0\0\0".len() + longest, b'.');
    object.extend(b"ABC");
    assert_eq!(facts(&image, &object), [seen(2, 0)]);
}

#[test]
fn a_trigger_of_two_forms_is_told_of_the_places_of_both() {
    let lengths = [10_000, 1];
    let image = trigger_image(
        &leaf(0),
        &[Subsignature::Content(ContentSubsignature {
            in_either_case: false,
            placement: Placement::Anywhere,
            patterns: vec![
                form_with_alternatives_before_the_bytes_that_place_the_last(0, &lengths, b"ABC"),
                form_with_alternatives_before_the_bytes_that_place_the_last(1, &lengths, b"DEF"),
            ],
        })],
    );
    let object = b"XY\0\0\0\0.ABC\x01\x01\x01\x01.DEF";
    assert_eq!(facts(&image, object), [seen(2, 0)]);
}

#[test]
fn a_trigger_is_told_of_each_place_once_whatever_the_order_they_are_found_in() {
    let image = trigger_image(
        &leaf(0),
        &[in_parts_with_alternatives_before_the_bytes_that_place_the_last(&[10, 1])],
    );
    for (object, count) in [
        (&b"XY\0\0\0\0\0\0ABC.....ABC"[..], 2),
        (b"XY\0\0\0\0\0\0\0ABC....ABCABC", 3),
        (b"XY\0\0\0\0.ABC", 1),
    ] {
        assert_eq!(facts(&image, object), [seen(count, 0)], "{object:?}");
    }
}

#[test]
fn the_places_a_trigger_is_told_of_are_held_within_what_the_image_states() {
    let stated = |image: &Image<'_>| {
        image
            .logical_group(GENERIC)
            .unwrap()
            .unwrap()
            .program_trigger_place_bytes()
    };
    let held_after = |image: &Image<'_>, object: &[u8]| {
        let mut scan = PatternScan::new(image, request(object), object, || Ok(None)).unwrap();
        for chunk in object.chunks(4096) {
            scan.feed(chunk).unwrap();
        }
        (scan.logical_state_bytes(), matched(scan, &[]))
    };
    let object = [&b"XY"[..], &b"\0\0\0\0.ABC".repeat(3_000)].concat();
    let of_one_length = trigger_image(&leaf(0), &[in_parts(b"XY", 0, 9, b"\0\0\0\0.ABC")]);
    let of_one_length = Image::open(&of_one_length).unwrap();
    assert_eq!(stated(&of_one_length), 0);
    let (without_places, _) = held_after(&of_one_length, &object);
    for longest in [200, 10_000] {
        let body = in_parts_with_alternatives_before_the_bytes_that_place_the_last(&[longest, 1]);
        let decided = image_of(
            LogicalOutcome::Detection,
            &leaf(0),
            std::slice::from_ref(&body),
        );
        assert_eq!(stated(&Image::open(&decided).unwrap()), 0);
        let trigger = trigger_image(&leaf(0), &[body]);
        let trigger = Image::open(&trigger).unwrap();
        let (held, outcomes) = held_after(&trigger, &object);
        assert_eq!(facts_from(&outcomes), [seen(3_000, 0)]);
        let places = held.saturating_sub(without_places);
        assert!(places as u64 <= stated(&trigger), "{places} bytes held");
        assert!(longest != 200 || places > 0);
    }
}

#[test]
fn an_image_understating_the_places_a_trigger_is_told_of_is_refused_once_they_are_held() {
    let object = b"XY\0\0\0\0.ABC";
    let mut image = trigger_image(
        &leaf(0),
        &[in_parts_with_alternatives_before_the_bytes_that_place_the_last(&[200, 1])],
    );
    let stated = Image::open(&image)
        .unwrap()
        .logical_group(GENERIC)
        .unwrap()
        .unwrap()
        .program_trigger_place_bytes();
    let trigger_and_places = [1u64.to_le_bytes(), stated.to_le_bytes()].concat();
    let at: Vec<usize> = (0..image.len() - trigger_and_places.len())
        .filter(|at| image[*at..].starts_with(&trigger_and_places))
        .collect();
    assert_eq!(at.len(), 1, "one header states them");
    image[at[0] + 8..at[0] + 16].copy_from_slice(&1u64.to_le_bytes());
    let image = Image::open(&image).unwrap();
    let mut scan = PatternScan::new(&image, request(object), &object[..], || Ok(None)).unwrap();
    let refused = scan
        .feed(object)
        .and_then(|_| scan.finish().map(|_| ()))
        .unwrap_err();
    assert!(
        format!("{refused:?}").contains("StatePastItsHeader"),
        "{refused:?}"
    );
}
