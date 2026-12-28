#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::num::NonZeroU32;

use debar_image::{
    ByteComparison, ByteEncoding, ByteOrder, ByteSet, CaseFolding, Category, ContainerSignature,
    ContentSubsignature, CountComparison, CountTest, EntryNameAutomaton, ExecutableAnchor,
    Expression, ExpressionAnchoring, ExpressionForm, ExpressionMatches, ExpressionTree, Greed,
    Image, ImageBuilder, InclusiveRange, Indicator, KindCondition, KindDescription,
    LogicalConditions, LogicalOutcome, LogicalSignature, LookDirection, MacroGroup,
    MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, RegularExpressionSubsignature, ReportWindows,
    SignatureGroup, SignatureProgramId, SizeCondition, Subsignature, TreeRepetition,
    ValueComparison, WithItsOptionsSwitchedOff, compile_text,
};
use debar_matching::{
    BacktrackingBound, BacktrackingBounds, ByteWork, ChargedObjectBytes, ContainerEntry,
    ContainerEntryError, ContainerSignatureTests, ExecutableLayout, GroupSelection, MatchedGroups,
    MatchingBounds, ObjectBytes, ObjectContext, PatternOutcomes, PatternRequest, PatternScan,
    PatternScanError, PatternSettings, ScanEnd, UnwantedCategories, WholeObjectEnd, WorkMeter,
    largest_matching_state_bytes, scan_object, scan_object_within,
};
use debar_platform::input::InputError;
use regex_syntax::hir::Hir;
use std::cell::Cell;
use zerocopy::IntoBytes as _;

const GENERIC: SignatureGroup = SignatureGroup(0);

fn hir(pattern: &str) -> Hir {
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(pattern)
        .unwrap()
}

fn content(bytes: &[u8]) -> Subsignature {
    Subsignature::Content(ContentSubsignature {
        in_either_case: false,
        placement: Placement::Anywhere,
        patterns: vec![Pattern {
            before: None,
            elements: bytes
                .iter()
                .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                .collect(),
            after: None,
        }],
    })
}

fn leaf(index: u16) -> Expression {
    Expression::Subsignature { index, count: None }
}

fn counted(index: u16, comparison: CountComparison) -> Expression {
    Expression::Subsignature {
        index,
        count: Some(CountTest {
            comparison,
            distinct_at_least: 0,
        }),
    }
}

fn regular(pattern: &str) -> RegularExpressionSubsignature {
    RegularExpressionSubsignature {
        trigger: Some(leaf(0)),
        placement: Placement::Anywhere,
        expression: ExpressionForm::Linear(hir(pattern)),
        anchoring: ExpressionAnchoring::AtAnUnshiftedPlacement,
        matches: ExpressionMatches::First,
        bounded_by_shift: false,
        with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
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

struct Signature {
    name: &'static str,
    expression: Expression,
    subsignatures: Vec<Subsignature>,
}

fn image_of(signatures: &[Signature], windows: Option<ReportWindows>) -> Vec<u8> {
    builder_of(signatures, windows).finish().unwrap()
}

fn builder_of(signatures: &[Signature], windows: Option<ReportWindows>) -> ImageBuilder {
    let mut builder = ImageBuilder::new();
    for signature in signatures {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: GENERIC,
                category: Category::Malware,
                name: signature.name,
                indicator: Indicator::Strong,
                expression: &signature.expression,
                subsignatures: &signature.subsignatures,
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
    }
    if let Some(windows) = windows {
        builder.set_report_windows(GENERIC, windows);
    }
    builder.describe_object_kind(ObjectKind::BinaryData, binary_data());
    builder
}

fn with_a_macro_after(
    mut signature: Signature,
    (minimum, maximum): (u16, u16),
    windows: Option<ReportWindows>,
) -> Vec<u8> {
    let group = MacroGroup::numbered(5).unwrap();
    signature
        .subsignatures
        .push(Subsignature::Macro(MacroSubsignature {
            group,
            minimum,
            maximum,
        }));
    let mut builder = builder_of(&[signature], windows);
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: b"BODY"
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::SeenByMacros(group),
        })
        .unwrap();
    builder.finish().unwrap()
}

fn detected_with(
    image: &[u8],
    object: &[u8],
    image_fuzzy_hash: Option<u64>,
    largest: Option<u64>,
) -> Vec<String> {
    let image = Image::open(image).unwrap();
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: largest,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash,
    };
    scan_object(&image, request, || Ok(None), object)
        .unwrap()
        .logical
        .detections()
        .map(|detection| image.signature_name(detection.name).unwrap().text)
        .collect()
}

fn detected(signature: Signature, object: &[u8]) -> bool {
    !detected_with(&image_of(&[signature], None), object, None, None).is_empty()
}

fn with_expression(expression: Expression, regular: RegularExpressionSubsignature) -> Signature {
    Signature {
        name: "Test.Regular",
        expression,
        subsignatures: vec![content(b"MARK"), Subsignature::RegularExpression(regular)],
    }
}

#[test]
fn an_expression_before_a_macro_is_tested_against_the_last_body_of_the_whole_object() {
    let signature = |expression| {
        with_expression(
            expression,
            RegularExpressionSubsignature {
                matches: ExpressionMatches::EveryOneNotOverlapping,
                ..regular("x[0-9]")
            },
        )
    };
    let found = |expression, object: &[u8]| {
        let image = with_a_macro_after(signature(expression), (2, 4), None);
        !detected_with(&image, object, None, None).is_empty()
    };
    let both_twice = Expression::All(
        Box::new(counted(1, CountComparison::Exactly(2))),
        Box::new(counted(2, CountComparison::Exactly(2))),
    );
    assert!(found(both_twice, b"MARK.x1BODY.....x2BODY..x3"));
    assert!(!found(leaf(2), b"MARK.x1BODY..x2.....BODY"));
    assert!(!found(leaf(2), b"MARK.x1BODY"));
    assert!(found(leaf(1), b"MARK.x1BODY"));
}

#[test]
fn a_byte_comparison_before_a_macro_still_counts() {
    let compared = comparison(
        4,
        ByteEncoding::Binary(ByteOrder::Big),
        vec![ValueComparison::Greater(512)],
    );
    let image = with_a_macro_after(compared, (0, 9), None);
    assert_eq!(
        detected_with(&image, b"..MARK\x02\x01BODY", None, None),
        ["Test.Compared"]
    );
}

#[test]
fn an_image_fuzzy_hash_before_a_macro_counts_in_every_window_even_when_one_would_do() {
    let hashed = |expression| Signature {
        name: "Test.Image",
        expression,
        subsignatures: vec![Subsignature::ImageFuzzyHash(0x803f_7967_6c59_5235)],
    };
    let windows = Some(ReportWindows {
        length: 64,
        overlap: 8,
    });
    let image = with_a_macro_after(
        hashed(Expression::All(Box::new(leaf(0)), Box::new(leaf(1)))),
        (1, 9),
        windows,
    );
    let mut object = vec![b'.'; 100];
    object[4..8].copy_from_slice(b"BODY");
    assert_eq!(
        detected_with(&image, &object, Some(0x803f_7967_6c59_5235), None),
        ["Test.Image"]
    );
    assert_eq!(
        detected_with(&image, &object[..60], Some(0x803f_7967_6c59_5235), None),
        Vec::<String>::new()
    );
}

struct Drawn(u64);

impl Drawn {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

#[test]
fn no_match_is_ruled_out_whatever_text_or_runs_the_object_holds() {
    const EXPRESSIONS: [&str; 16] = [
        "needle[0-9]*x",
        "(?i-u:NeeDle)",
        "(first|second)[a-z]?",
        "(abcd|[0-9]{3})",
        r"\bword\b",
        "[ab]{40}",
        "x[ab]{33,60}",
        "(?-u:[ab]){34}[0-9]{1,30}",
        "[ab]*a[ab]{15}Z",
        "first.{0,60}\\.(exe|scr)",
        "z?[ab]{40}x?",
        "^MARK.*needle",
        "second$",
        "(needle){2}",
        "[a-z]{32}",
        "d[0-9]{3,}?e",
    ];
    const PIECES: [&str; 18] = [
        "needle", "NEEDLE", "first", "second", "abcd", "word", ".exe", ".scr", "Z", "x", "z", " ",
        "123", "d1234e", "ab", "nee", "\n", "firs",
    ];
    let mut drawn = Drawn(0x5eed);
    let names: Vec<&'static str> = (0..EXPRESSIONS.len())
        .map(|number| &*format!("Test.Number{number}").leak())
        .collect();
    let signatures: Vec<Signature> = EXPRESSIONS
        .iter()
        .zip(&names)
        .map(|(expression, name)| Signature {
            name,
            ..with_expression(leaf(1), regular(expression))
        })
        .collect();
    let image = image_of(&signatures, None);
    let engines: Vec<_> = EXPRESSIONS
        .iter()
        .map(|expression| compile_text(&hir(expression).to_string()).unwrap())
        .collect();
    let mut matched = [0u32; EXPRESSIONS.len()];
    for _ in 0..1500 {
        let mut object = "MARK".to_owned();
        for _ in 0..drawn.below(14) {
            if drawn.below(4) == 0 {
                for _ in 0..drawn.below(70) {
                    object.push(if drawn.below(2) == 0 { 'a' } else { 'b' });
                }
            } else {
                object.push_str(PIECES[drawn.below(PIECES.len())]);
            }
        }
        let mut expected: Vec<String> = engines
            .iter()
            .zip(&names)
            .zip(&mut matched)
            .filter(|((engine, _), _)| engine.is_match(object.as_bytes()))
            .map(|((_, name), matched)| {
                *matched += 1;
                (*name).to_owned()
            })
            .collect();
        let mut found = detected_with(&image, object.as_bytes(), None, None);
        found.sort();
        expected.sort();
        assert_eq!(found, expected, "{object:?}");
    }
    assert!(
        matched.iter().all(|matched| *matched > 0),
        "some expression never matched, so nothing was shown of it: {matched:?}"
    );
}

#[test]
fn the_text_an_object_holds_counts_in_the_matching_state_of_an_image_with_expressions() {
    let needed = |image: &[u8]| largest_matching_state_bytes(&Image::open(image).unwrap()).unwrap();
    let without = Signature {
        name: "Test.Plain",
        expression: leaf(0),
        subsignatures: vec![content(b"MARK")],
    };

    let with = needed(&image_of(
        &[with_expression(leaf(1), regular("needle"))],
        None,
    ));

    assert!(with >= needed(&image_of(&[without], None)) + 512 * 1024);
}

#[test]
fn a_regular_expression_matches_only_when_its_trigger_holds() {
    let signature = || with_expression(leaf(1), regular("x[0-9]+y"));
    assert!(detected(signature(), b"MARK....x123y"));
    assert!(!detected(signature(), b"....x123y"));
    assert!(!detected(signature(), b"MARK....xy"));
}

#[test]
fn a_regular_expression_from_a_start_offset_is_anchored_there() {
    let placed = |searching| RegularExpressionSubsignature {
        placement: Placement::FromStart {
            distance: 6,
            shift: 0,
        },
        anchoring: if searching {
            ExpressionAnchoring::NeverAtThePlacement
        } else {
            ExpressionAnchoring::AtAnUnshiftedPlacement
        },
        ..regular("abc")
    };
    assert!(detected(
        with_expression(leaf(1), placed(false)),
        b"MARK..abc"
    ));
    assert!(!detected(
        with_expression(leaf(1), placed(false)),
        b"MARK...abc"
    ));
    assert!(detected(
        with_expression(leaf(1), placed(true)),
        b"MARK...abc"
    ));
}

#[test]
fn a_shift_limits_where_a_match_may_start_unless_the_subject_is_bounded() {
    let shifted = |shift, bounded| RegularExpressionSubsignature {
        placement: Placement::FromStart { distance: 4, shift },
        bounded_by_shift: bounded,
        ..regular("abc")
    };
    assert!(detected(
        with_expression(leaf(1), shifted(2, false)),
        b"MARK..abc"
    ));
    assert!(!detected(
        with_expression(leaf(1), shifted(2, false)),
        b"MARK...abc"
    ));
    assert!(detected(
        with_expression(leaf(1), shifted(3, true)),
        b"MARKabc"
    ));
    assert!(!detected(
        with_expression(leaf(1), shifted(2, true)),
        b"MARKabc"
    ));
}

fn runs_of_letters(drawn: &mut Drawn) -> Vec<u8> {
    let mut object = b"MARK".to_vec();
    for _ in 0..drawn.below(5) {
        let run = drawn.below(60);
        match drawn.below(4) {
            0 => object.extend(std::iter::repeat_n(b'0', run)),
            1 => object.extend(std::iter::repeat_n(b'x', run / 20)),
            _ => object.extend((0..run).map(|_| b"ab"[drawn.below(2)])),
        }
    }
    object
}

fn matches_where_it_is_placed(
    engine: &regex_automata::meta::Regex,
    placed: &RegularExpressionSubsignature,
    (distance, shift): (usize, usize),
    object: &[u8],
) -> bool {
    if distance >= object.len() {
        return false;
    }
    let end = if placed.bounded_by_shift && shift > 0 {
        (distance + shift).min(object.len())
    } else {
        object.len()
    };
    let is_anchored = match placed.anchoring {
        ExpressionAnchoring::AtTheSubjectStart => true,
        ExpressionAnchoring::NeverAtThePlacement => false,
        ExpressionAnchoring::AtAnUnshiftedPlacement => shift == 0,
    };
    let subject = regex_automata::Input::new(&object[distance..end]).anchored(if is_anchored {
        regex_automata::Anchored::Yes
    } else {
        regex_automata::Anchored::No
    });
    engine
        .search(&subject)
        .is_some_and(|found| placed.bounded_by_shift || shift == 0 || found.start() <= shift)
}

#[test]
fn wherever_an_expression_with_a_required_run_is_placed_it_matches_there_and_no_scan_fails() {
    const EXPRESSIONS: [&str; 5] = [
        "[ab]{40}",
        "x?[ab]{33,50}",
        "[ab]{35}0{1,3}",
        "0[ab]{32,34}$",
        "[ab]*a[ab]{35}(x|0)",
    ];
    let mut drawn = Drawn(0x9_1ace);
    let engines: Vec<_> = EXPRESSIONS
        .iter()
        .map(|expression| compile_text(&hir(expression).to_string()).unwrap())
        .collect();
    let (mut matched, mut unmatched) = (0, 0);
    for _ in 0..250 {
        let which = drawn.below(EXPRESSIONS.len());
        let placement = (drawn.below(90), drawn.below(3) * drawn.below(70));
        let placed = RegularExpressionSubsignature {
            placement: Placement::FromStart {
                distance: placement.0 as u32,
                shift: placement.1 as u32,
            },
            anchoring: [
                ExpressionAnchoring::AtTheSubjectStart,
                ExpressionAnchoring::NeverAtThePlacement,
                ExpressionAnchoring::AtAnUnshiftedPlacement,
            ][drawn.below(3)],
            bounded_by_shift: drawn.below(2) == 0,
            ..regular(EXPRESSIONS[which])
        };
        let image = image_of(&[with_expression(leaf(1), placed.clone())], None);
        for _ in 0..30 {
            let object = runs_of_letters(&mut drawn);
            let expected = matches_where_it_is_placed(&engines[which], &placed, placement, &object);
            assert_eq!(
                !detected_with(&image, &object, None, None).is_empty(),
                expected,
                "{placed:?} in {object:?}"
            );
            if expected {
                matched += 1;
            } else {
                unmatched += 1;
            }
        }
    }
    assert!(matched > 300 && unmatched > 300, "{matched} {unmatched}");
}

#[test]
fn an_offset_before_the_end_wrapping_to_one_before_the_start_searches_the_whole_object() {
    let before_end = |distance| RegularExpressionSubsignature {
        placement: Placement::BeforeEnd { distance, shift: 0 },
        ..regular("abc")
    };
    let object = b"MARK..abc.";
    let length = object.len() as u32;
    assert!(detected(with_expression(leaf(1), before_end(4)), object));
    assert!(!detected(with_expression(leaf(1), before_end(5)), object));
    assert!(detected(
        with_expression(leaf(1), before_end(length + 1)),
        object
    ));
    assert!(!detected(
        with_expression(leaf(1), before_end(length + 2)),
        object
    ));
}

#[test]
fn every_match_counts_matches_that_do_not_overlap() {
    let global = |pattern: &str| RegularExpressionSubsignature {
        matches: ExpressionMatches::EveryOneNotOverlapping,
        ..regular(pattern)
    };
    let three = || counted(1, CountComparison::Exactly(3));
    assert!(detected(
        with_expression(three(), global("abc")),
        b"MARKabcabcabc"
    ));
    assert!(!detected(
        with_expression(three(), regular("abc")),
        b"MARKabcabcabc"
    ));
    assert!(detected(
        with_expression(counted(1, CountComparison::Exactly(2)), global("aa")),
        b"MARKaaaa"
    ));
    assert!(detected(
        with_expression(counted(1, CountComparison::Exactly(4)), global("a+?")),
        b"MARKaaaa"
    ));
    assert!(detected(
        with_expression(counted(1, CountComparison::Exactly(1)), global("x*")),
        b"MARKabc"
    ));
}

#[test]
fn a_match_ends_where_the_first_of_choices_that_start_alike_ends() {
    let expression = RegularExpressionSubsignature {
        matches: ExpressionMatches::EveryOneNotOverlapping,
        ..regular("ab*b|ab*cab")
    };

    assert!(detected(
        with_expression(counted(1, CountComparison::MoreThan(1)), expression),
        b"MARKabbcab"
    ));
}

#[test]
fn a_later_regular_expression_sees_an_earlier_ones_matches_in_its_trigger() {
    let signature = Signature {
        name: "Test.Chained",
        expression: leaf(2),
        subsignatures: vec![
            content(b"MARK"),
            Subsignature::RegularExpression(regular("one")),
            Subsignature::RegularExpression(RegularExpressionSubsignature {
                trigger: Some(leaf(1)),
                ..regular("two")
            }),
        ],
    };
    assert!(detected(signature, b"MARK one two"));
}

#[test]
fn regular_expressions_are_not_matched_in_an_object_larger_than_the_limit() {
    let image = image_of(&[with_expression(leaf(1), regular("abc"))], None);
    let object = b"MARK.....abc";
    assert_eq!(
        detected_with(&image, object, None, Some(object.len() as u64)),
        ["Test.Regular"]
    );
    assert_eq!(
        detected_with(&image, object, None, Some(object.len() as u64 - 1)),
        Vec::<String>::new()
    );
}

fn regular_expressions_skipped(image: &[u8], object: &[u8], largest: u64) -> bool {
    let image = Image::open(image).unwrap();
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: Some(largest),
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    scan_object(&image, request, || Ok(None), object)
        .unwrap()
        .regular_expressions_skipped
}

#[test]
fn an_object_over_the_limit_skips_regular_expressions_only_where_one_would_be_searched() {
    let image = image_of(
        &[Signature {
            name: "Test.Regular",
            expression: leaf(2),
            subsignatures: vec![
                content(b"MARK"),
                content(b"OTHER"),
                Subsignature::RegularExpression(RegularExpressionSubsignature {
                    trigger: Some(leaf(1)),
                    ..regular("abc")
                }),
            ],
        }],
        None,
    );
    assert!(!regular_expressions_skipped(&image, b"MARK.....abc", 1));
    assert!(regular_expressions_skipped(&image, b"MARK.OTHER....abc", 1));

    let placed_at = |distance| {
        image_of(
            &[with_expression(
                leaf(1),
                RegularExpressionSubsignature {
                    placement: Placement::FromStart { distance, shift: 0 },
                    ..regular("abc")
                },
            )],
            None,
        )
    };
    assert!(regular_expressions_skipped(
        &placed_at(6),
        b"MARK....abc!",
        1
    ));
    assert!(!regular_expressions_skipped(
        &placed_at(32),
        b"MARK....abc!",
        1
    ));
}

#[test]
fn an_expression_that_exhausts_a_backtracking_engines_step_limit_still_matches() {
    let mut nested = b"MARK".to_vec();
    nested.extend(std::iter::repeat_n(b'a', 25));
    nested.extend_from_slice(b"cab");
    assert!(detected(
        with_expression(leaf(1), regular("(a+)+b")),
        &nested
    ));
    let mut deep = b"MARK".to_vec();
    deep.extend(std::iter::repeat_n(b'a', 5_000));
    deep.push(b'c');
    assert!(detected(
        with_expression(leaf(1), regular("(a|ab)*c")),
        &deep
    ));
}

fn comparison(
    displacement: i64,
    encoding: ByteEncoding,
    values: Vec<ValueComparison>,
) -> Signature {
    Signature {
        name: "Test.Compared",
        expression: leaf(1),
        subsignatures: vec![
            content(b"MARK"),
            Subsignature::ByteComparison(ByteComparison {
                subsignature: 0,
                displacement,
                encoding,
                length: 2,
                exact: false,
                comparisons: values,
            }),
        ],
    }
}

#[test]
fn a_byte_comparison_reads_after_the_last_match_of_its_subsignature() {
    let greater = || vec![ValueComparison::Greater(512)];
    let big = ByteEncoding::Binary(ByteOrder::Big);
    assert!(detected(comparison(4, big, greater()), b"..MARK\x02\x01"));
    assert!(!detected(comparison(4, big, greater()), b"..MARK\x02\x00"));
    assert!(!detected(
        comparison(4, ByteEncoding::Binary(ByteOrder::Little), greater()),
        b"..MARK\x02\x01"
    ));
    assert!(!detected(
        comparison(4, big, greater()),
        b"..MARK\x02\x01MARK\x00"
    ));
    assert!(detected(
        comparison(
            4,
            ByteEncoding::HexadecimalText(ByteOrder::Big),
            vec![ValueComparison::Equal(0x1f)]
        ),
        b"..MARK1F"
    ));
    assert!(!detected(comparison(0, big, greater()), b"MARK\x02\x01"));
    assert!(!detected(comparison(4, big, greater()), b"..MARK\x02"));
}

#[test]
fn a_byte_comparison_leaves_a_match_at_a_windows_end_to_the_next_window() {
    let windows = Some(ReportWindows {
        length: 64,
        overlap: 8,
    });
    let image = image_of(
        &[comparison(
            4,
            ByteEncoding::Binary(ByteOrder::Big),
            vec![ValueComparison::Greater(512)],
        )],
        windows,
    );
    let mut content = vec![b'.'; 128];
    content[10..16].copy_from_slice(b"MARK\x02\x01");
    content[64..68].copy_from_slice(b"MARK");
    assert_ne!(
        detected_with(&image, &content, None, None),
        Vec::<String>::new()
    );
}

#[test]
fn a_byte_comparison_reads_only_within_the_first_window() {
    let windows = Some(ReportWindows {
        length: 64,
        overlap: 8,
    });
    let signature = || {
        comparison(
            4,
            ByteEncoding::Binary(ByteOrder::Big),
            vec![ValueComparison::Greater(512)],
        )
    };
    let mut early = b"..MARK\x02\x01".to_vec();
    early.resize(200, b'.');
    assert_ne!(
        detected_with(&image_of(&[signature()], windows), &early, None, None),
        Vec::<String>::new()
    );
    let mut late = vec![b'.'; 100];
    late.extend_from_slice(b"MARK\x02\x01");
    late.resize(200, b'.');
    assert_eq!(
        detected_with(&image_of(&[signature()], windows), &late, None, None),
        Vec::<String>::new()
    );
}

struct EveryReadCountedAndCharged {
    bytes: Vec<u8>,
    work: WorkMeter,
    bytes_read: Cell<u64>,
}

impl ObjectBytes for EveryReadCountedAndCharged {
    fn length(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.work
            .charge_bytes_within_the_budget(ByteWork::Read, into.len() as u64)?;
        self.bytes.as_slice().read_at(offset, into)?;
        self.bytes_read
            .set(self.bytes_read.get() + into.len() as u64);
        Ok(())
    }
}

impl ChargedObjectBytes for EveryReadCountedAndCharged {
    fn meter_each_read_charges(&self) -> &WorkMeter {
        &self.work
    }
}

#[test]
fn a_paged_byte_comparison_is_charged_for_every_byte_it_reads_beyond_one_read_of_each_page() {
    let one_byte_steps = Some(ReportWindows {
        length: 64,
        overlap: 63,
    });
    let image = image_of(
        &[comparison(
            4,
            ByteEncoding::Binary(ByteOrder::Big),
            vec![ValueComparison::Greater(512)],
        )],
        one_byte_steps,
    );
    let image = Image::open(&image).unwrap();
    let mut bytes = b"..MARK".to_vec();
    bytes.resize(3 * 128 * 1024, 0);
    let object = EveryReadCountedAndCharged {
        bytes,
        work: WorkMeter::unlimited(),
        bytes_read: Cell::new(0),
    };
    let paged = MatchingBounds {
        whole_object_bytes: Some(0),
        ..MatchingBounds::DEFAULT
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &paged,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.length(),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut work = object.work.clone();
    let mut scan = PatternScan::reusing_with_layout_for(
        &image,
        request,
        &object.bytes[..],
        |_| Ok(None),
        &MatchedGroups::default(),
        &work,
    )
    .unwrap();
    for chunk in object.bytes.chunks(64 * 1024) {
        scan.feed(chunk).unwrap();
    }
    let ScanEnd::WholeObjectNeeded(waiting) = scan.finish().unwrap() else {
        panic!("a byte comparison is matched over the whole object")
    };
    let fed = object.bytes_read.get();
    waiting
        .match_whole_object_within(&object, &mut work)
        .unwrap();

    let read_again = object.bytes_read.get() - fed;
    let charged = work.spent() * 1024;
    assert!(
        charged + 1024 > read_again,
        "matching read {read_again} bytes of the object again and was charged for {charged}"
    );
}

#[test]
fn an_image_fuzzy_hash_counts_once_for_each_window() {
    let signature = |expression| Signature {
        name: "Test.Image",
        expression,
        subsignatures: vec![Subsignature::ImageFuzzyHash(0x803f_7967_6c59_5235)],
    };
    let windows = Some(ReportWindows {
        length: 64,
        overlap: 8,
    });
    let object = vec![b'.'; 100];
    let image = image_of(&[signature(leaf(0))], windows);
    assert_eq!(
        detected_with(&image, &object, Some(0x803f_7967_6c59_5235), None),
        ["Test.Image"]
    );
    assert_eq!(
        detected_with(&image, &object, Some(1), None),
        Vec::<String>::new()
    );
    assert_eq!(
        detected_with(&image, &object, None, None),
        Vec::<String>::new()
    );
    let twice = image_of(
        &[signature(counted(0, CountComparison::Exactly(2)))],
        windows,
    );
    assert_eq!(
        detected_with(&twice, &object, Some(0x803f_7967_6c59_5235), None),
        ["Test.Image"]
    );
}

fn container_image(signatures: &[ContainerSignature<'_>]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for signature in signatures {
        builder.add_container_signature(signature).unwrap();
    }
    builder.finish().unwrap()
}

fn rule(name: &str) -> ContainerSignature<'_> {
    ContainerSignature {
        name,
        indicator: Indicator::Strong,
        container: KindCondition::Kind(ObjectKind::Zip),
        container_size: SizeCondition::Any,
        entry_name: None,
        compressed_size: SizeCondition::Any,
        real_size: SizeCondition::Any,
        encrypted: None,
        position: SizeCondition::Any,
        stated_check: None,
    }
}

fn entry(name: &[u8]) -> ContainerEntry<'_> {
    ContainerEntry {
        container: ObjectKind::Zip,
        container_size: 237,
        name: Some(name),
        compressed_size: 17,
        real_size: 17,
        encrypted: false,
        position: 2,
        stated_check: None,
    }
}

fn container_detections(
    image: &[u8],
    entry: &ContainerEntry<'_>,
    every_match: bool,
) -> Vec<String> {
    let opened = Image::open(image).unwrap();
    let tested =
        ContainerSignatureTests::of(&opened).of_entry(entry, every_match, &WorkMeter::unlimited());
    tested.ended.unwrap();
    tested
        .detections
        .into_iter()
        .map(|detection| opened.signature_name(detection.name).unwrap().text)
        .collect()
}

#[test]
fn a_container_signature_with_a_check_matches_only_an_entry_stating_it() {
    let image = container_image(&[ContainerSignature {
        stated_check: NonZeroU32::new(0x0102_0304),
        ..rule("Test.Check")
    }]);
    for (stated_check, expected) in [
        (Some(0x0102_0304), vec!["Test.Check"]),
        (Some(0x0403_0201), vec![]),
        (Some(0), vec![]),
        (None, vec![]),
    ] {
        let stating = ContainerEntry {
            stated_check,
            ..entry(b"evil.exe")
        };
        assert_eq!(
            container_detections(&image, &stating, true),
            expected,
            "{stated_check:?}"
        );
    }
}

#[test]
fn a_container_signature_searches_the_whole_entry_name() {
    let image = container_image(&[ContainerSignature {
        entry_name: Some(hir("vil\\.(exe|scr)$")),
        ..rule("Test.Name")
    }]);
    assert_eq!(
        container_detections(&image, &entry(b"dir/evil.exe"), true),
        ["Test.Name"]
    );
    assert_eq!(
        container_detections(&image, &entry(b"dir/evil.exe.txt"), true),
        Vec::<String>::new()
    );
    let nameless = ContainerEntry {
        name: None,
        ..entry(b"")
    };
    assert_eq!(
        container_detections(&image, &nameless, true),
        Vec::<String>::new()
    );
}

#[test]
fn an_entry_name_expression_too_large_for_the_image_matches_the_names_it_describes_and_no_others() {
    let expression = "(?i-u:parcel).{0,50}\\.(exe|scr)$";
    let image = container_image(&[ContainerSignature {
        entry_name: Some(hir(expression)),
        ..rule("Test.Counted")
    }]);
    let compiled = compile_text(expression).unwrap();
    let opened = Image::open(&image).unwrap();
    let signature = opened
        .container_signatures()
        .unwrap()
        .unwrap()
        .in_test_order()
        .next()
        .unwrap()
        .unwrap();
    assert!(matches!(
        signature.entry_name.unwrap().automaton,
        EntryNameAutomaton::MatchesMore(_)
    ));
    let mut tests = ContainerSignatureTests::of(&opened);
    for name in [
        "parcel.exe".to_owned(),
        "PARCEL.scr".to_owned(),
        "a parcel, then parcel.exe".to_owned(),
        format!("parcel{}.exe", "x".repeat(50)),
        format!("parcel{}.exe", "x".repeat(51)),
        format!("parcel{}parcel{}.exe", "x".repeat(51), "y".repeat(9)),
        "parcel.exe.txt".to_owned(),
        "letter.exe".to_owned(),
        String::new(),
    ] {
        let tested = tests.of_entry(&entry(name.as_bytes()), true, &WorkMeter::unlimited());
        tested.ended.unwrap();
        assert_eq!(
            !tested.detections.is_empty(),
            compiled.is_match(name.as_bytes()),
            "{name}"
        );
    }
}

#[test]
fn an_entrys_test_stopped_by_the_limit_keeps_what_it_had_found() {
    let image = container_image(&[
        ContainerSignature {
            entry_name: Some(hir("never")),
            ..rule("Test.Name")
        },
        rule("Test.Found"),
    ]);
    let opened = Image::open(&image).unwrap();
    let long_name = vec![b'a'; 1 << 20];

    let tested = ContainerSignatureTests::of(&opened).of_entry(
        &entry(&long_name),
        true,
        &WorkMeter::allowing(100),
    );

    assert_eq!(tested.detections.len(), 1);
    assert!(matches!(
        tested.ended,
        Err(ContainerEntryError::Input(InputError::WorkSpent))
    ));
}

fn named(expression: &str) -> Vec<u8> {
    container_image(&[ContainerSignature {
        entry_name: Some(hir(expression)),
        ..rule("Test.Named")
    }])
}

fn tested_by_name(image: &Image<'_>, name: &[u8], work: &WorkMeter) -> (bool, bool) {
    let tested = ContainerSignatureTests::of(image).of_entry(&entry(name), true, work);
    let ran_out = matches!(
        tested.ended,
        Err(ContainerEntryError::Input(InputError::WorkSpent))
    );
    assert!(ran_out || tested.ended.is_ok(), "{:?}", tested.ended);
    (!tested.detections.is_empty(), ran_out)
}

fn charged_for_the_name(expression: &str, name: &[u8]) -> u64 {
    let work = WorkMeter::unlimited();
    tested_by_name(&Image::open(&named(expression)).unwrap(), name, &work);
    work.spent()
}

#[test]
fn an_entry_name_expression_no_automaton_in_the_image_can_stand_for_still_matches() {
    let expression = format!("(a|b)*a{}Z", "(a|b)".repeat(15));
    let image = named(&expression);
    let opened = Image::open(&image).unwrap();
    let signature = opened
        .container_signatures()
        .unwrap()
        .unwrap()
        .in_test_order()
        .next()
        .unwrap()
        .unwrap();
    assert!(matches!(
        signature.entry_name.unwrap().automaton,
        EntryNameAutomaton::TooLarge
    ));

    for (name, matches) in [
        ("babbabbabbabbabbabbaZ", true),
        ("aaaaaaaaaaaaaaaaZ", true),
        ("bbbbbbbbbbbbbbbbbbbbZ", false),
        ("babbabbabbabbabbabba", false),
    ] {
        assert_eq!(
            tested_by_name(&opened, name.as_bytes(), &WorkMeter::unlimited()).0,
            matches,
            "{name}"
        );
    }
}

#[test]
fn an_optional_counted_group_in_a_large_entry_name_expression_stays_optional() {
    let image = named("report([0-9]{2})?.{0,60}\\.exe$");
    let opened = Image::open(&image).unwrap();

    for name in ["report.exe", "report12.exe"] {
        assert!(
            tested_by_name(&opened, name.as_bytes(), &WorkMeter::unlimited()).0,
            "{name}"
        );
    }
}

#[test]
fn a_long_name_that_keeps_little_of_an_expression_in_play_is_charged_by_its_length() {
    let expression = "invoice.{0,200}[0-9]{4}.{0,200}\\.(exe|scr)$";
    let charged = |filling: usize| {
        let name = format!("invoice1234{}.exe", "x".repeat(filling));
        charged_for_the_name(expression, name.as_bytes())
    };

    let for_each_byte = (charged(30_000) - charged(20_000)) / 10_000;

    assert!((0..=2).contains(&for_each_byte), "{for_each_byte}");
}

#[test]
fn a_name_that_keeps_most_of_an_expression_in_play_is_charged_for_each_state_and_stopped() {
    let expression = "(a.{255}){4}b";
    let name = format!("{}b", "a".repeat(1_000));

    let charged = charged_for_the_name(expression, name.as_bytes());

    assert!(charged > 200_000, "{charged}");
    let image = named(expression);
    let work = WorkMeter::allowing(charged / 2);
    let (found, ran_out) = tested_by_name(&Image::open(&image).unwrap(), name.as_bytes(), &work);
    assert!(!found && ran_out);
}

#[test]
fn each_container_signature_read_and_each_tested_is_charged() {
    let charged = |signatures: usize| {
        let rules: Vec<_> = (0..signatures)
            .map(|_| ContainerSignature {
                container: KindCondition::Kind(ObjectKind::Rar),
                ..rule("Test.InTars")
            })
            .collect();
        let image = container_image(&rules);
        let opened = Image::open(&image).unwrap();
        let mut tests = ContainerSignatureTests::of(&opened);
        let mut of_an_entry = || {
            let work = WorkMeter::unlimited();
            tests.of_entry(&entry(b"a"), true, &work).ended.unwrap();
            work.spent()
        };
        let (first, second) = (of_an_entry(), of_an_entry());
        (first - second, second)
    };

    let (read, tested) = charged(7_000);
    let (read_of_half, tested_of_half) = charged(3_500);

    assert!((90_000..=110_000).contains(&read), "{read}");
    assert!((3_900..=4_100).contains(&tested), "{tested}");
    assert!((49_000..=51_000).contains(&read_of_half), "{read_of_half}");
    assert!(
        (1_900..=2_100).contains(&tested_of_half),
        "{tested_of_half}"
    );
}

#[test]
fn an_automaton_copied_out_of_an_unaligned_image_is_charged_by_its_size_at_every_entry() {
    let image = named("(parcel|letter|package)[0-9]{1,9}\\.exe$");
    let mut shifted = vec![0u64; image.len().div_ceil(8) + 1];
    let bytes = shifted.as_mut_bytes();
    bytes[1..=image.len()].copy_from_slice(&image);
    let unaligned = Image::open(&bytes[1..=image.len()]).unwrap();
    let mut held = vec![0u64; image.len().div_ceil(8)];
    held.as_mut_bytes()[..image.len()].copy_from_slice(&image);
    let aligned = Image::open(&held.as_bytes()[..image.len()]).unwrap();
    let automaton_bytes = |image: &Image<'_>| {
        let signature = image
            .container_signatures()
            .unwrap()
            .unwrap()
            .in_test_order()
            .next()
            .unwrap()
            .unwrap();
        match signature.entry_name.unwrap().automaton {
            EntryNameAutomaton::MatchesTheSame(automaton) => automaton.len() as u64,
            other => panic!("{other:?}"),
        }
    };
    let second_entry = |image: &Image<'_>| {
        let mut tests = ContainerSignatureTests::of(image);
        let mut charged = 0;
        for _ in 0..2 {
            let work = WorkMeter::unlimited();
            let tested = tests.of_entry(&entry(b"parcel1.exe"), true, &work);
            tested.ended.unwrap();
            assert_eq!(tested.detections.len(), 1);
            charged = work.spent();
        }
        charged
    };

    let copied = second_entry(&unaligned) - second_entry(&aligned);

    assert!(copied >= automaton_bytes(&aligned) / 35, "{copied}");
}

#[test]
fn a_scan_reads_the_container_signatures_and_opens_their_automata_once() {
    let image = container_image(&[ContainerSignature {
        entry_name: Some(hir("never")),
        ..rule("Test.Name")
    }]);
    let opened = Image::open(&image).unwrap();
    let mut tests = ContainerSignatureTests::of(&opened);
    let mut charged_for_the_next = || {
        let work = WorkMeter::unlimited();
        tests.of_entry(&entry(b"a"), true, &work).ended.unwrap();
        work.spent()
    };

    let first = charged_for_the_next();
    let second = charged_for_the_next();

    assert!(second * 10 < first, "{second} after {first}");
    assert_eq!(second, charged_for_the_next());
}

#[test]
fn the_container_signatures_a_scan_keeps_open_count_in_its_matching_state() {
    let held = |signatures: usize| {
        let rules: Vec<_> = (0..signatures).map(|_| rule("Test.Name")).collect();
        largest_matching_state_bytes(&Image::open(&container_image(&rules)).unwrap()).unwrap()
    };

    let of_one = held(1);

    assert!(of_one >= 512, "{of_one}");
    assert_eq!(held(100), 100 * of_one);
}

#[test]
fn a_container_signature_for_any_kind_is_tested_in_every_kind_of_container() {
    let image = container_image(&[ContainerSignature {
        container: KindCondition::AnyKind,
        ..rule("Test.Anywhere")
    }]);
    for container in [ObjectKind::Zip, ObjectKind::Rar, ObjectKind::PosixTar] {
        let within = ContainerEntry {
            container,
            ..entry(b"a")
        };
        assert_eq!(
            container_detections(&image, &within, true),
            ["Test.Anywhere"],
            "{container:?}"
        );
    }
}

#[test]
fn a_container_signature_tests_every_fact_it_names() {
    let image = container_image(&[ContainerSignature {
        container_size: SizeCondition::Exactly(237),
        compressed_size: SizeCondition::Between {
            lowest: Some(10),
            highest: None,
        },
        real_size: SizeCondition::Between {
            lowest: None,
            highest: Some(17),
        },
        encrypted: Some(false),
        position: SizeCondition::Exactly(2),
        stated_check: None,
        ..rule("Test.Facts")
    }]);
    assert_eq!(
        container_detections(&image, &entry(b"a"), true),
        ["Test.Facts"]
    );
    for changed in [
        ContainerEntry {
            container: ObjectKind::Rar,
            ..entry(b"a")
        },
        ContainerEntry {
            container_size: 238,
            ..entry(b"a")
        },
        ContainerEntry {
            compressed_size: 9,
            ..entry(b"a")
        },
        ContainerEntry {
            real_size: 18,
            ..entry(b"a")
        },
        ContainerEntry {
            encrypted: true,
            ..entry(b"a")
        },
        ContainerEntry {
            position: 1,
            stated_check: None,
            ..entry(b"a")
        },
    ] {
        assert_eq!(
            container_detections(&image, &changed, true),
            Vec::<String>::new()
        );
    }
}

#[test]
fn container_signatures_are_tested_last_loaded_first() {
    let image = container_image(&[rule("Test.First"), rule("Test.Second")]);
    assert_eq!(
        container_detections(&image, &entry(b"a"), false),
        ["Test.Second"]
    );
    assert_eq!(
        container_detections(&image, &entry(b"a"), true),
        ["Test.Second", "Test.First"]
    );
}

fn backtracking(tree: ExpressionTree) -> RegularExpressionSubsignature {
    RegularExpressionSubsignature {
        trigger: Some(leaf(0)),
        placement: Placement::Anywhere,
        expression: ExpressionForm::Backtracking(tree),
        anchoring: ExpressionAnchoring::AtAnUnshiftedPlacement,
        matches: ExpressionMatches::First,
        bounded_by_shift: false,
        with_its_options_switched_off: WithItsOptionsSwitchedOff::TheSame,
    }
}

fn word_run() -> ExpressionTree {
    ExpressionTree::Repetition(Box::new(TreeRepetition {
        min: 1,
        max: None,
        greed: Greed::Greedy,
        item: ExpressionTree::Byte(ByteSet::of((0..=u8::MAX).filter(u8::is_ascii_alphanumeric))),
    }))
}

fn outcomes_reusing(
    image: &Image<'_>,
    object: &[u8],
    steps_per_start: Option<u64>,
    matched_before: &MatchedGroups,
) -> PatternOutcomes {
    let bounds = MatchingBounds {
        backtracking: BacktrackingBounds {
            steps_per_start,
            ..BacktrackingBounds::DEFAULT
        },
        ..MatchingBounds::DEFAULT
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &bounds,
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
    };
    let mut scan =
        PatternScan::reusing(image, request, object, || Ok(None), matched_before).unwrap();
    loop {
        scan.feed(object).unwrap();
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

fn found_and_bounds_named(
    image: &Image<'_>,
    outcomes: &PatternOutcomes,
) -> (Vec<String>, Vec<BacktrackingBound>) {
    (
        outcomes
            .logical
            .detections()
            .map(|detection| image.signature_name(detection.name).unwrap().text)
            .collect(),
        outcomes.backtracking_bounds_reached.clone(),
    )
}

#[test]
fn a_group_cut_short_by_a_backtracking_bound_is_matched_again_as_a_fresh_scan_matches_it() {
    let repeated_word = ExpressionTree::Concat(vec![
        ExpressionTree::Capture {
            group: 1,
            item: Box::new(word_run()),
        },
        ExpressionTree::literal(b"a="),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    let image = image_of(
        &[with_expression(leaf(1), backtracking(repeated_word))],
        None,
    );
    let image = Image::open(&image).unwrap();
    let object = b"MARK aaaaa=aa;";
    let cut_short = outcomes_reusing(&image, object, Some(1), &MatchedGroups::default());
    assert_eq!(
        found_and_bounds_named(&image, &cut_short),
        (Vec::new(), vec![BacktrackingBound::Steps])
    );

    for steps_per_start in [Some(1), BacktrackingBounds::DEFAULT.steps_per_start] {
        let fresh = outcomes_reusing(&image, object, steps_per_start, &MatchedGroups::default());
        let reusing = outcomes_reusing(&image, object, steps_per_start, &cut_short.matched_groups);

        assert_eq!(
            found_and_bounds_named(&image, &reusing),
            found_and_bounds_named(&image, &fresh),
            "{steps_per_start:?} steps"
        );
    }
    assert_eq!(
        found_and_bounds_named(
            &image,
            &outcomes_reusing(
                &image,
                object,
                BacktrackingBounds::DEFAULT.steps_per_start,
                &cut_short.matched_groups
            )
        ),
        (vec!["Test.Regular".to_owned()], Vec::new())
    );
}

#[test]
fn a_regular_expression_with_a_backreference_matches_through_the_image() {
    let tree = ExpressionTree::Concat(vec![
        ExpressionTree::literal(b"var "),
        ExpressionTree::Capture {
            group: 1,
            item: Box::new(word_run()),
        },
        ExpressionTree::literal(b"="),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    let signature = || with_expression(leaf(1), backtracking(tree.clone()));
    assert!(detected(signature(), b"MARK var abc=abc;"));
    assert!(!detected(signature(), b"MARK var abc=abd;"));
}

#[test]
fn a_regular_expression_with_lookaround_matches_through_the_image() {
    let tree = ExpressionTree::Concat(vec![
        ExpressionTree::Lookaround {
            direction: LookDirection::Behind,
            negated: true,
            item: Box::new(ExpressionTree::Byte(ByteSet::of(
                (0..=u8::MAX).filter(u8::is_ascii_alphanumeric),
            ))),
        },
        ExpressionTree::literal(b"inject"),
        ExpressionTree::Lookaround {
            direction: LookDirection::Ahead,
            negated: false,
            item: Box::new(ExpressionTree::literal(b".java")),
        },
    ]);
    let signature = || with_expression(leaf(1), backtracking(tree.clone()));
    assert!(detected(signature(), b"MARK inject.java"));
    assert!(!detected(signature(), b"MARK reinject.java"));
    assert!(!detected(signature(), b"MARK inject.class"));
}

#[test]
fn a_logical_signature_that_triggers_a_program_reports_the_trigger_and_no_detection() {
    let subsignatures = [content(b"MARK")];
    let expression = leaf(0);
    let mut builder = ImageBuilder::new();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::RunProgram(SignatureProgramId(0)),
            group: GENERIC,
            category: Category::Malware,
            name: "Test.Program",
            indicator: Indicator::Strong,
            expression: &expression,
            subsignatures: &subsignatures,
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    builder.describe_object_kind(ObjectKind::BinaryData, binary_data());
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object = b"....MARK....";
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
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let findings = scan_object(&image, request, || Ok(None), object)
        .unwrap()
        .logical;
    assert_eq!(findings.detections().count(), 0);
    assert_eq!(
        findings
            .program_triggers()
            .map(|trigger| trigger.outcome)
            .collect::<Vec<_>>(),
        [LogicalOutcome::RunProgram(SignatureProgramId(0))]
    );
}

const LARGE_OBJECT_LENGTH: usize = 5 * 1024 * 1024;
const READ_BOUNDARY: usize = 12 * 128 * 1024;

fn large_object(pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let mut object = vec![b'.'; LARGE_OBJECT_LENGTH];
    object[..4].copy_from_slice(b"MARK");
    for (offset, piece) in pieces {
        object[*offset..*offset + piece.len()].copy_from_slice(piece);
    }
    object
}

fn large_object_signatures() -> Vec<Signature> {
    let named = |name, regular| Signature {
        name,
        ..with_expression(leaf(1), regular)
    };
    let not_after_a_word_byte = ExpressionTree::Concat(vec![
        ExpressionTree::Lookaround {
            direction: LookDirection::Behind,
            negated: true,
            item: Box::new(ExpressionTree::Byte(ByteSet::of(
                (0..=u8::MAX).filter(u8::is_ascii_alphanumeric),
            ))),
        },
        ExpressionTree::literal(b"inject"),
    ]);
    let repeated_word = ExpressionTree::Concat(vec![
        ExpressionTree::literal(b"var "),
        ExpressionTree::Capture {
            group: 1,
            item: Box::new(word_run()),
        },
        ExpressionTree::literal(b"="),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]);
    vec![
        named("Test.Straddling", regular("TAIL[0-9]{4}END")),
        named("Test.Unbuildable", regular("TEXT[ab]*a[ab]{15}Z")),
        named(
            "Test.AtTheEnd",
            RegularExpressionSubsignature {
                placement: Placement::BeforeEnd {
                    distance: 12,
                    shift: 0,
                },
                ..regular("LAST[0-9]{4}BYTE")
            },
        ),
        named("Test.Lookbehind", backtracking(not_after_a_word_byte)),
        named("Test.Backreference", backtracking(repeated_word)),
        comparison(
            4,
            ByteEncoding::Binary(ByteOrder::Big),
            vec![ValueComparison::Greater(512)],
        ),
    ]
}

#[test]
fn an_object_too_large_to_hold_whole_is_matched_to_its_end() {
    let image = image_of(&large_object_signatures(), None);
    let end = LARGE_OBJECT_LENGTH;
    let matching = large_object(&[
        (READ_BOUNDARY - 5, b"TAIL1234END"),
        (end - 4096, b"TEXTabbbbbbbbbbbbbbbZ"),
        (READ_BOUNDARY * 2, b"inject"),
        (READ_BOUNDARY + 1000, b"var abc=abc;"),
        (end - 100, b"MARK\x02\x01"),
        (end - 12, b"LAST1234BYTE"),
    ]);
    let mut found = detected_with(&image, &matching, None, None);
    found.sort();
    assert_eq!(
        found,
        [
            "Test.AtTheEnd",
            "Test.Backreference",
            "Test.Compared",
            "Test.Lookbehind",
            "Test.Straddling",
            "Test.Unbuildable",
        ]
    );

    let missing = large_object(&[
        (READ_BOUNDARY - 5, b"TAIL12x4END"),
        (end - 4096, b"TEXTabbbbbbbbbbbbbbbbZ"),
        (READ_BOUNDARY * 2 - 1, b"xinject"),
        (READ_BOUNDARY + 1000, b"var abc=abd;"),
        (end - 100, b"MARK\x02\x00"),
        (end - 13, b"LAST1234BYTE."),
    ]);
    assert_eq!(
        detected_with(&image, &missing, None, None),
        Vec::<String>::new()
    );
}

fn detected_inside(
    conditions: &LogicalConditions,
    ancestors: &[ObjectKind],
    object: &[u8],
) -> bool {
    let signature = with_expression(leaf(1), regular("x[0-9]+y"));
    let mut builder = ImageBuilder::new();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: GENERIC,
            category: Category::Malware,
            name: signature.name,
            indicator: Indicator::Strong,
            expression: &signature.expression,
            subsignatures: &signature.subsignatures,
            conditions,
        })
        .unwrap();
    builder.describe_object_kind(ObjectKind::BinaryData, binary_data());
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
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
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext {
            ancestors,
            depth: ancestors.len().try_into().unwrap(),
            retyped: false,
        },
        image_fuzzy_hash: None,
    };
    scan_object(&image, request, || Ok(None), object)
        .unwrap()
        .logical
        .detections()
        .next()
        .is_some()
}

#[test]
fn a_regular_expression_is_matched_only_where_its_signatures_conditions_can_hold() {
    let in_zip = LogicalConditions {
        container: Some(KindCondition::Kind(ObjectKind::Zip)),
        ..LogicalConditions::default()
    };
    let object = b"MARK....x123y";
    assert!(detected_inside(&in_zip, &[ObjectKind::Zip], object));
    assert!(!detected_inside(&in_zip, &[], object));
    assert!(!detected_inside(&in_zip, &[ObjectKind::Rar], object));

    let sized = |lowest, highest| LogicalConditions {
        file_size: Some(InclusiveRange { lowest, highest }),
        ..LogicalConditions::default()
    };
    assert!(detected_inside(&sized(13, 13), &[], object));
    assert!(!detected_inside(&sized(14, 20), &[], object));
}

#[test]
fn a_regular_expression_placed_in_the_version_information_searches_the_whole_executable() {
    let placed = RegularExpressionSubsignature {
        placement: Placement::InExecutable {
            anchor: ExecutableAnchor::VersionInformation,
            shift: 0,
        },
        ..regular("abc")
    };
    let mut builder = ImageBuilder::new();
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: GENERIC,
            category: Category::Malware,
            name: "Test.VersionExpression",
            indicator: Indicator::Strong,
            expression: &leaf(1),
            subsignatures: &[content(b"MARK"), Subsignature::RegularExpression(placed)],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            executable: true,
            ..binary_data()
        },
    );
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let object = b"MARK........abc";
    let detected = |layout: Option<ExecutableLayout>| {
        let request = PatternRequest {
            selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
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
        };
        scan_object(&image, request, || Ok(layout), object)
            .unwrap()
            .logical
            .detections()
            .count()
            != 0
    };
    let with_a_key_elsewhere = ExecutableLayout {
        version_information: [4].into_iter().collect(),
        ..ExecutableLayout::default()
    };

    assert!(detected(Some(with_a_key_elsewhere)));
    assert!(detected(Some(ExecutableLayout::default())));
    assert!(!detected(None));
}

fn matched_in_memory(
    image: &[u8],
    object: &[u8],
    whole_object_bytes: Option<u64>,
) -> (Vec<String>, u64) {
    matched_in_memory_wanting(image, object, whole_object_bytes, true)
}

fn matched_in_memory_wanting(
    image: &[u8],
    object: &[u8],
    whole_object_bytes: Option<u64>,
    every_match: bool,
) -> (Vec<String>, u64) {
    let image = Image::open(image).unwrap();
    let bounds = debar_matching::MatchingBounds {
        whole_object_bytes,
        ..debar_matching::MatchingBounds::DEFAULT
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &bounds,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut work = debar_matching::WorkMeter::unlimited();
    let outcomes = scan_object_within(&image, request, || Ok(None), object, &mut work).unwrap();
    let mut found: Vec<String> = outcomes
        .logical
        .detections()
        .map(|detection| image.signature_name(detection.name).unwrap().text)
        .chain(
            outcomes
                .detections
                .iter()
                .map(|detection| image.signature_name(detection.name).unwrap().text),
        )
        .collect();
    found.sort();
    (found, work.spent())
}

#[test]
fn bytes_in_memory_are_matched_whole_and_charged_alike_whatever_is_held() {
    let image = image_of(&large_object_signatures(), None);
    let end = LARGE_OBJECT_LENGTH;
    let object = large_object(&[
        (READ_BOUNDARY - 5, b"TAIL1234END"),
        (end - 4096, b"TEXTabbbbbbbbbbbbbbbZ"),
        (READ_BOUNDARY * 2, b"inject"),
        (READ_BOUNDARY + 1000, b"var abc=abc;"),
        (end - 100, b"MARK\x02\x01"),
        (end - 12, b"LAST1234BYTE"),
    ]);
    let held_without_bound = matched_in_memory(&image, &object, None);
    assert_eq!(held_without_bound.0.len(), 6);
    for whole_object_bytes in [Some(0), Some(1024), Some(4 * 1024 * 1024)] {
        assert_eq!(
            matched_in_memory(&image, &object, whole_object_bytes),
            held_without_bound,
            "{whole_object_bytes:?}"
        );
    }
    let stopping_early = image_with_an_early_body(&large_object_signatures());
    let marked_again_past_the_first_window = large_object(&[(READ_BOUNDARY, b"MARK")]);
    let stopped_early = matched_in_memory_wanting(
        &stopping_early,
        &marked_again_past_the_first_window,
        None,
        false,
    );
    assert_eq!(stopped_early.0, ["Test.Early"]);
    let matched_through = matched_in_memory_wanting(
        &stopping_early,
        &marked_again_past_the_first_window,
        None,
        true,
    );
    let half_the_whole_object_charge = matched_through.1 / 2;
    assert!(
        matched_through.0.len() > stopped_early.0.len(),
        "matched through, the whole object is matched: {:?}",
        matched_through.0
    );
    assert!(
        stopped_early.1 < half_the_whole_object_charge,
        "a first pass that stops early matches nothing whole, so no byte it left unread is matched: {} work units, against {} to match the whole object",
        stopped_early.1,
        matched_through.1
    );
    for whole_object_bytes in [Some(0), Some(1024), Some(4 * 1024 * 1024)] {
        assert_eq!(
            matched_in_memory_wanting(
                &stopping_early,
                &marked_again_past_the_first_window,
                whole_object_bytes,
                false
            ),
            stopped_early,
            "stopped early at {whole_object_bytes:?}"
        );
    }
}

fn image_with_an_early_body(signatures: &[Signature]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for signature in signatures {
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: GENERIC,
                category: Category::Malware,
                name: signature.name,
                indicator: Indicator::Strong,
                expression: &signature.expression,
                subsignatures: &signature.subsignatures,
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
            pattern: &Pattern {
                before: None,
                elements: b"MARK"
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::Detection {
                name: "Test.Early",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.set_report_windows(
        GENERIC,
        ReportWindows {
            length: 64 * 1024,
            overlap: 0,
        },
    );
    builder.describe_object_kind(ObjectKind::BinaryData, binary_data());
    builder.finish().unwrap()
}

fn matched_whole_and_charged(
    image: &[u8],
    bytes: Vec<u8>,
    whole_object_bytes: Option<u64>,
) -> (Vec<String>, u64) {
    let object = EveryReadCountedAndCharged {
        bytes,
        work: WorkMeter::unlimited(),
        bytes_read: Cell::new(0),
    };
    let before = Cell::new(0);
    let found = matched_whole(
        (image, whole_object_bytes),
        (&object, &object.bytes, &object.work),
        || before.set(object.work.spent()),
    )
    .unwrap();
    (found, object.work.spent() - before.get())
}

fn matched_whole(
    (image, whole_object_bytes): (&[u8], Option<u64>),
    (object, bytes, work): (&impl ChargedObjectBytes, &[u8], &WorkMeter),
    once_fed: impl FnOnce(),
) -> Result<Vec<String>, PatternScanError> {
    let image = Image::open(image).unwrap();
    let bounds = MatchingBounds {
        whole_object_bytes,
        ..MatchingBounds::DEFAULT
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &bounds,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.length(),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::reusing_with_layout_for(
        &image,
        request,
        bytes,
        |_| Ok(None),
        &MatchedGroups::default(),
        work,
    )
    .unwrap();
    for chunk in bytes.chunks(128 * 1024) {
        scan.feed(chunk).unwrap();
    }
    let waiting = match scan.finish().unwrap() {
        ScanEnd::WholeObjectNeeded(waiting) => Some(waiting),
        ScanEnd::Complete(_) | ScanEnd::OutOfWork(_) | ScanEnd::SecondPassNeeded(_) => None,
    }
    .unwrap();
    once_fed();
    let outcomes = match waiting.match_whole_object_within(object, &mut work.clone())? {
        WholeObjectEnd::Complete(outcomes) => Some(outcomes),
        WholeObjectEnd::OutOfWork(_) => None,
    }
    .unwrap();
    Ok(outcomes
        .logical
        .detections()
        .map(|detection| image.signature_name(detection.name).unwrap().text)
        .collect())
}

#[test]
fn an_expression_compiled_for_an_object_is_charged_by_its_size_held_or_paged() {
    let object = [b"MARK TEXT".to_vec(), b"a".repeat(700), b"Z".to_vec()].concat();
    let charged = |pattern: &str, whole_object_bytes| {
        let image = image_of(&[with_expression(leaf(1), regular(pattern))], None);
        matched_whole_and_charged(&image, object.clone(), whole_object_bytes).1
    };
    for whole_object_bytes in [None, Some(0)] {
        let short = charged("TEXT[ab]*a[ab]{15}Z", whole_object_bytes);
        let long = charged("TEXT[ab]*a[ab]{600}Z", whole_object_bytes);
        assert!(short > 1_000, "{whole_object_bytes:?}: {short} units");
        assert!(long > 4 * short, "{whole_object_bytes:?}: {long} units");
    }
}

struct NoLongerReadableFrom {
    bytes: Vec<u8>,
    unreadable_from: Cell<u64>,
    work: WorkMeter,
}

impl ObjectBytes for NoLongerReadableFrom {
    fn length(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if offset + into.len() as u64 > self.unreadable_from.get() {
            return Err(InputError::StreamTooLarge {
                largest: 0,
                length_read: offset,
            });
        }
        self.bytes.as_slice().read_at(offset, into)
    }
}

impl ChargedObjectBytes for NoLongerReadableFrom {
    fn meter_each_read_charges(&self) -> &WorkMeter {
        &self.work
    }
}

#[test]
fn a_read_that_fails_in_a_search_with_a_backreference_is_not_taken_for_no_match() {
    let repeated_word = backtracking(ExpressionTree::Concat(vec![
        ExpressionTree::Capture {
            group: 1,
            item: Box::new(word_run()),
        },
        ExpressionTree::literal(b"="),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::None,
        },
    ]));
    let image = image_of(&[with_expression(leaf(1), repeated_word)], None);
    let bytes = [b"MARK ".to_vec(), b" ".repeat(1 << 20), b"abc=abc".to_vec()].concat();
    let ended = |unreadable_from| {
        let object = NoLongerReadableFrom {
            unreadable_from: Cell::new(u64::MAX),
            work: WorkMeter::unlimited(),
            bytes: bytes.clone(),
        };
        matched_whole(
            (&image, Some(0)),
            (&object, &object.bytes, &object.work),
            || object.unreadable_from.set(unreadable_from),
        )
    };
    assert_eq!(ended(u64::MAX).unwrap(), ["Test.Regular"]);
    assert!(matches!(
        ended(600_000),
        Err(PatternScanError::Input(InputError::StreamTooLarge { .. }))
    ));
}

#[test]
fn looking_for_what_every_match_must_hold_is_charged_by_what_is_looked_at() {
    for (expression, between, lacking) in [
        ("[0-9]{64}[a-z]?", b"x ", "a run of digits"),
        ("[0-9 ]{0,900}[0-9]{0,900}wxyz", b"5 ", "a piece of text"),
    ] {
        let object = [b"MARK ".to_vec(), between.repeat(1 << 19)].concat();
        let image = image_of(&[with_expression(leaf(1), regular(expression))], None);
        let (found, charged) = matched_whole_and_charged(&image, object, None);
        assert_eq!(found, Vec::<String>::new());
        assert!(charged > 17_500, "{lacking}: {charged} units");
    }
}

#[test]
fn a_match_as_long_as_the_expression_allows_is_found_where_its_text_ends() {
    let object = [
        b"MARK ".to_vec(),
        b"b".to_vec(),
        b"a".repeat(900),
        b"wxyz".to_vec(),
        b".".repeat(600),
    ]
    .concat();
    assert!(detected(
        with_expression(leaf(1), regular("b[ab]{900}wxyz")),
        &object
    ));
    assert!(!detected(
        with_expression(leaf(1), regular("b[ab]{901}wxyz")),
        &object
    ));
}

#[test]
fn a_match_of_any_length_is_found_wherever_the_run_it_requires_ends() {
    let object = |between: usize| {
        [
            b"MARK b".as_slice(),
            b"a".repeat(between).as_slice(),
            b"wxyz",
        ]
        .concat()
    };
    for between in [0, 900, 9_000, 90_000] {
        for expression in ["b[ab]{0,900}[^#]*wxyz", "b(a|ba){0,}wxyz"] {
            assert!(
                detected(
                    with_expression(leaf(1), regular(expression)),
                    &object(between)
                ),
                "{expression} over {between} bytes"
            );
        }
    }
}

#[test]
fn an_expression_found_everywhere_is_charged_for_each_match_held_or_paged() {
    let matches: u32 = 3 * 1024 * 1024;
    let mut bytes = b"MARK".to_vec();
    for _ in 0..matches {
        bytes.extend_from_slice(b"ab");
    }
    let every_match = RegularExpressionSubsignature {
        matches: ExpressionMatches::EveryOneNotOverlapping,
        ..regular("ab")
    };
    let image = image_of(
        &[with_expression(
            counted(1, CountComparison::Exactly(matches)),
            every_match,
        )],
        None,
    );
    for (held_or_paged, whole_object_bytes) in [("held", None), ("paged", Some(0))] {
        let (found, charged) = matched_whole_and_charged(&image, bytes.clone(), whole_object_bytes);
        assert_eq!(found, ["Test.Regular"], "{held_or_paged}");
        let matches = u64::from(matches);
        assert!(
            (10 * matches..20 * matches).contains(&charged),
            "{held_or_paged}: {charged} units charged for matching {matches} times"
        );
    }
}

const INSTRUCTIONS_FOR_A_BYTE_STEPPED: u64 = 12;

#[test]
fn a_match_spanning_the_object_is_charged_for_its_search_forward_and_back_held_or_paged() {
    let mut bytes = b"MARK".to_vec();
    bytes.extend_from_slice(b"LONG-");
    bytes.resize(6 * 1024 * 1024 - 4, b'.');
    bytes.extend_from_slice(b"-END");
    let image = image_of(&[with_expression(leaf(1), regular("LONG-[.]*-END"))], None);
    let stepped_once = bytes.len() as u64 * INSTRUCTIONS_FOR_A_BYTE_STEPPED / 35;
    for (held_or_paged, whole_object_bytes) in [("held", None), ("paged", Some(0))] {
        let (found, charged) = matched_whole_and_charged(&image, bytes.clone(), whole_object_bytes);
        assert_eq!(found, ["Test.Regular"], "{held_or_paged}");
        assert!(
            (2 * stepped_once..3 * stepped_once).contains(&charged),
            "{held_or_paged}: {charged} units charged for a match whose bytes are {stepped_once} units, searched forward then back"
        );
    }
}

#[test]
fn a_search_is_charged_alike_held_or_paged() {
    let mut bytes = b"MARK".to_vec();
    bytes.resize(6 * 1024 * 1024, b'.');
    for at in [1, 2, 3, 4, 5] {
        let place = at * 1024 * 1024 - 100;
        bytes[place..place + 8].copy_from_slice(b"PQRSTUVW");
    }
    let every_match = RegularExpressionSubsignature {
        matches: ExpressionMatches::EveryOneNotOverlapping,
        ..regular("PQRSTUVW")
    };
    let image = image_of(
        &[with_expression(
            counted(1, CountComparison::Exactly(5)),
            every_match,
        )],
        None,
    );
    let (held_found, held) = matched_whole_and_charged(&image, bytes.clone(), None);
    let (paged_found, paged) = matched_whole_and_charged(&image, bytes, Some(0));
    assert_eq!(held_found, ["Test.Regular"]);
    assert_eq!(paged_found, held_found);
    assert!(
        held.abs_diff(paged) * 20 <= paged,
        "{held} units charged held, {paged} paged"
    );
}

#[test]
fn the_expression_triggers_from_an_index_are_every_trigger_from_there_on() {
    let signatures: Vec<Signature> = ["Test.One", "Test.Two", "Test.Three", "Test.Four"]
        .into_iter()
        .enumerate()
        .map(|(at, name)| Signature {
            name,
            ..with_expression(leaf(1), regular(&format!("x{at}[0-9]+y")))
        })
        .collect();
    let image = image_of(&signatures, None);
    let image = Image::open(&image).unwrap();
    let plug_ins = image.plug_in_subsignatures(GENERIC).unwrap().unwrap();
    let every: Vec<_> = plug_ins.expression_triggers().collect();
    assert_eq!(every.len(), signatures.len());

    for first in 0..=every.len() + 1 {
        let from_first: Vec<_> = plug_ins.expression_triggers_from(first).collect();
        assert_eq!(
            from_first,
            every.get(first..).unwrap_or(&[]),
            "from {first}"
        );
    }
}
