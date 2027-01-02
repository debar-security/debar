#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use debar_image::{
    Assertion, BacktrackingNotCompiled, BacktrackingProgram, ByteSet, CaseFolding,
    ExpressionMatches, ExpressionTree, Greed, LookDirection, TreeCondition, TreeConditional,
    TreeRepetition, compile_backtracking,
};
use debar_matching::{
    BacktrackingBound, BacktrackingBounds, BacktrackingSearch, backtracking_search,
};
use regex_automata::{Input, MatchKind, meta};

fn bytes(text: &[u8]) -> ExpressionTree {
    ExpressionTree::literal(text)
}

fn set(members: &[u8]) -> ExpressionTree {
    ExpressionTree::Byte(ByteSet::of(members.iter().copied()))
}

fn word() -> ExpressionTree {
    ExpressionTree::Byte(ByteSet::of(
        (0..=u8::MAX).filter(|byte| byte.is_ascii_alphanumeric() || *byte == b'_'),
    ))
}

fn any() -> ExpressionTree {
    ExpressionTree::Byte(ByteSet::of(0..=u8::MAX))
}

fn concat(items: Vec<ExpressionTree>) -> ExpressionTree {
    ExpressionTree::Concat(items)
}

fn alternation(branches: Vec<ExpressionTree>) -> ExpressionTree {
    ExpressionTree::Alternation(branches)
}

fn repeat(item: ExpressionTree, min: u32, max: Option<u32>, greed: Greed) -> ExpressionTree {
    ExpressionTree::Repetition(Box::new(TreeRepetition {
        min,
        max,
        greed,
        item,
    }))
}

fn capture(group: u32, item: ExpressionTree) -> ExpressionTree {
    ExpressionTree::Capture {
        group,
        item: Box::new(item),
    }
}

fn reference(group: u32) -> ExpressionTree {
    ExpressionTree::Backreference {
        group,
        folding: CaseFolding::None,
    }
}

fn look(direction: LookDirection, negated: bool, item: ExpressionTree) -> ExpressionTree {
    ExpressionTree::Lookaround {
        direction,
        negated,
        item: Box::new(item),
    }
}

fn search(tree: &ExpressionTree, subject: &[u8]) -> BacktrackingSearch {
    let program = compile_backtracking(tree).unwrap();
    let program = BacktrackingProgram::read(&program).unwrap();
    backtracking_search(&program, subject, 0, false, BacktrackingBounds::default()).unwrap()
}

fn found(tree: &ExpressionTree, subject: &[u8]) -> Option<(usize, usize)> {
    let searched = search(tree, subject);
    assert_ne!(
        searched,
        BacktrackingSearch::OutOfWork,
        "a search with unlimited work ran out of it"
    );
    match searched {
        BacktrackingSearch::Found { start, end } => Some((start, end)),
        BacktrackingSearch::NotFound
        | BacktrackingSearch::GaveUp(_)
        | BacktrackingSearch::OutOfWork => None,
    }
}

#[test]
fn a_backreference_matches_only_what_its_group_captured() {
    let tree = concat(vec![
        capture(1, repeat(word(), 1, None, Greed::Greedy)),
        bytes(b"="),
        reference(1),
    ]);
    assert_eq!(found(&tree, b"x abc=abc"), Some((2, 9)));
    assert_eq!(found(&tree, b"abc=abd"), None);
    assert_eq!(found(&tree, b"abc=bc"), Some((1, 6)));
}

#[test]
fn a_backreference_to_a_group_that_captured_nothing_matches_nothing_and_goes_on() {
    let optional = repeat(bytes(b"b"), 0, Some(1), Greed::Greedy);
    let tree = concat(vec![capture(1, optional), reference(1), bytes(b"c")]);
    assert_eq!(found(&tree, b"c"), Some((0, 1)));
    assert_eq!(found(&tree, b"bbc"), Some((0, 3)));

    let never_captured = alternation(vec![bytes(b"a"), capture(1, bytes(b"b"))]);
    let tree = concat(vec![never_captured, reference(1), bytes(b"c")]);
    assert_eq!(found(&tree, b"ac"), None);
}

#[test]
fn a_group_repeated_at_least_once_ends_with_the_first_turn_that_matches_nothing() {
    let sets_the_group_and_moves_nowhere =
        look(LookDirection::Ahead, false, capture(1, bytes(b"a")));
    let tree = repeat(
        alternation(vec![
            concat(vec![reference(1), bytes(b"b")]),
            sets_the_group_and_moves_nowhere,
        ]),
        1,
        None,
        Greed::Greedy,
    );
    assert_eq!(found(&tree, b"ab"), Some((0, 0)));
}

#[test]
fn a_caseless_backreference_ignores_ascii_case() {
    let tree = concat(vec![
        capture(1, bytes(b"ab")),
        ExpressionTree::Backreference {
            group: 1,
            folding: CaseFolding::AsciiLetters,
        },
    ]);
    assert_eq!(found(&tree, b"abAB"), Some((0, 4)));
    assert_eq!(found(&tree, b"ab\xc1\xc2"), None);
}

#[test]
fn a_backreference_to_a_group_that_took_no_part_fails() {
    let tree = concat(vec![
        alternation(vec![capture(1, bytes(b"a")), bytes(b"b")]),
        reference(1),
    ]);
    assert_eq!(found(&tree, b"b"), None);
    assert_eq!(found(&tree, b"aa"), Some((0, 2)));
}

#[test]
fn a_backreference_sees_the_last_iteration_of_a_repeated_group() {
    let tree = concat(vec![
        repeat(capture(1, set(b"ab")), 2, Some(2), Greed::Greedy),
        reference(1),
    ]);
    assert_eq!(found(&tree, b"abb"), Some((0, 3)));
    assert_eq!(found(&tree, b"aba"), None);
}

#[test]
fn lookahead_and_lookbehind_test_without_consuming() {
    let ahead = concat(vec![
        bytes(b"a"),
        look(LookDirection::Ahead, false, bytes(b"b")),
    ]);
    assert_eq!(found(&ahead, b"acab"), Some((2, 3)));
    let not_ahead = concat(vec![
        bytes(b"a"),
        look(LookDirection::Ahead, true, bytes(b"b")),
    ]);
    assert_eq!(found(&not_ahead, b"abac"), Some((2, 3)));
    let behind = concat(vec![
        look(LookDirection::Behind, false, bytes(b"x")),
        bytes(b"a"),
    ]);
    assert_eq!(found(&behind, b"ayaxa"), Some((4, 5)));
    let not_behind = concat(vec![
        look(LookDirection::Behind, true, word()),
        bytes(b"inject"),
    ]);
    assert_eq!(found(&not_behind, b"reinject inject"), Some((9, 15)));
}

#[test]
fn a_lookbehind_with_branches_of_different_lengths_tests_each() {
    let tree = concat(vec![
        bytes(b"("),
        look(
            LookDirection::Behind,
            true,
            alternation(vec![bytes(b"Unix("), bytes(b"Inet4("), bytes(b"Any(")]),
        ),
        bytes(b"x"),
    ]);
    assert_eq!(found(&tree, b"Unix(x"), None);
    assert_eq!(found(&tree, b"Inet4(x"), None);
    assert_eq!(found(&tree, b"Other(x"), Some((5, 7)));
}

#[test]
fn an_atomic_group_never_gives_back_what_it_matched() {
    let atomic = concat(vec![
        ExpressionTree::Atomic(Box::new(repeat(any(), 0, None, Greed::Greedy))),
        bytes(b"b"),
    ]);
    assert_eq!(found(&atomic, b"aab"), None);
    let plain = concat(vec![repeat(any(), 0, None, Greed::Greedy), bytes(b"b")]);
    assert_eq!(found(&plain, b"aab"), Some((0, 3)));
}

#[test]
fn a_possessive_quantifier_never_gives_back_what_it_matched() {
    let tree = concat(vec![
        repeat(set(b"a"), 1, None, Greed::Possessive),
        bytes(b"a"),
    ]);
    assert_eq!(found(&tree, b"aaa"), None);
    let group = concat(vec![
        repeat(capture(1, bytes(b"ab")), 1, None, Greed::Possessive),
        bytes(b"ab"),
    ]);
    assert_eq!(found(&group, b"ababab"), None);
}

#[test]
fn a_lazy_repetition_takes_as_little_as_it_can() {
    let tree = concat(vec![
        bytes(b"<"),
        repeat(any(), 0, None, Greed::Lazy),
        bytes(b">"),
    ]);
    assert_eq!(found(&tree, b"<a><b>"), Some((0, 3)));
}

#[test]
fn an_end_assertion_holds_before_a_final_newline_without_consuming_it() {
    let tree = concat(vec![
        bytes(b"a"),
        ExpressionTree::Assertion(Assertion::SubjectEndOrBeforeFinalNewline),
        bytes(b"\n"),
    ]);
    assert_eq!(found(&tree, b"a\n"), Some((0, 2)));
    assert_eq!(found(&tree, b"a\nb"), None);
}

#[test]
fn a_multiline_line_start_does_not_hold_after_a_final_newline() {
    let tree = concat(vec![
        bytes(b"\n"),
        ExpressionTree::Assertion(Assertion::LineStartNotAtSubjectEnd),
    ]);
    assert_eq!(found(&tree, b"a\n"), None);
    assert_eq!(found(&tree, b"a\nb"), Some((1, 2)));
}

#[test]
fn an_expression_that_exhausts_the_step_bound_does_not_match() {
    let nested = concat(vec![
        repeat(
            capture(1, repeat(set(b"a"), 1, None, Greed::Greedy)),
            1,
            None,
            Greed::Greedy,
        ),
        bytes(b"b"),
    ]);
    let mut subject = vec![b'a'; 25];
    subject.extend_from_slice(b"cab");
    assert_eq!(
        search(&nested, &subject),
        BacktrackingSearch::GaveUp(BacktrackingBound::Steps)
    );
    assert_eq!(found(&nested, b"aaaab"), Some((0, 5)));
}

#[test]
fn an_expression_that_exhausts_the_depth_bound_does_not_match() {
    let tree = concat(vec![
        repeat(
            alternation(vec![bytes(b"a"), bytes(b"ab")]),
            0,
            None,
            Greed::Greedy,
        ),
        bytes(b"c"),
    ]);
    let subject = |count: usize| {
        let mut subject = vec![b'a'; count];
        subject.push(b'c');
        subject
    };
    assert_eq!(found(&tree, &subject(500)), Some((0, 501)));
    assert_eq!(
        search(&tree, &subject(5_000)),
        BacktrackingSearch::GaveUp(BacktrackingBound::Choices)
    );
}

#[test]
fn a_repeated_group_that_can_match_nothing_stops_repeating() {
    let tree = concat(vec![
        repeat(
            capture(1, repeat(set(b"a"), 0, None, Greed::Greedy)),
            0,
            None,
            Greed::Greedy,
        ),
        bytes(b"b"),
    ]);
    assert_eq!(found(&tree, b"xxb"), Some((2, 3)));
    assert_eq!(found(&tree, b"aab"), Some((0, 3)));
}

#[test]
fn a_backreference_in_its_own_group_matches_what_the_group_captured_the_time_before() {
    let tree = concat(vec![
        repeat(
            capture(
                1,
                alternation(vec![set(b"ab"), concat(vec![bytes(b"-"), reference(1)])]),
            ),
            1,
            None,
            Greed::Greedy,
        ),
        bytes(b"z"),
    ]);
    assert_eq!(found(&tree, b"ab-bz"), Some((0, 5)));
    assert_eq!(found(&tree, b"ab-az"), Some((3, 5)));
    assert_eq!(found(&tree, b"-az"), Some((1, 3)));
}

#[test]
fn a_backreference_to_a_group_the_expression_does_not_hold_fails() {
    assert_eq!(
        found(
            &alternation(vec![concat(vec![bytes(b"a"), reference(9)]), bytes(b"b")]),
            b"ab"
        ),
        Some((1, 2))
    );
}

#[test]
fn a_lookbehind_of_varying_length_tries_its_longest_first_and_each_branch_in_turn() {
    let behind = |item| {
        concat(vec![
            look(LookDirection::Behind, false, item),
            bytes(b"="),
            reference(1),
            bytes(b";"),
        ])
    };
    let up_to_two = capture(1, repeat(set(b"ab"), 1, Some(2), Greed::Greedy));
    let of_one_branch = behind(concat(vec![up_to_two]));
    assert_eq!(found(&of_one_branch, b"ab=ab;"), Some((2, 6)));
    assert_eq!(found(&of_one_branch, b"ab=b;"), None);
    let of_two_branches = behind(alternation(vec![
        capture(1, bytes(b"b")),
        capture(1, bytes(b"ab")),
    ]));
    assert_eq!(found(&of_two_branches, b"ab=b;"), Some((2, 5)));
    assert_eq!(found(&of_two_branches, b"ab=ab;"), None);
}

#[test]
fn a_lookbehind_may_refer_to_a_group_of_a_bounded_length() {
    let tree = concat(vec![
        capture(1, repeat(set(b"ab"), 1, Some(3), Greed::Greedy)),
        bytes(b"-"),
        repeat(any(), 0, None, Greed::Greedy),
        look(
            LookDirection::Behind,
            false,
            concat(vec![bytes(b"<"), reference(1)]),
        ),
        bytes(b"z"),
    ]);
    assert_eq!(found(&tree, b"aba-  <abaz"), Some((0, 11)));
    assert_eq!(found(&tree, b"aba-  <bbbz"), None);
}

#[test]
fn a_group_that_must_match_and_can_match_nothing_still_repeats_what_takes_bytes() {
    let tree = concat(vec![
        repeat(
            capture(1, alternation(vec![bytes(b""), bytes(b"a")])),
            2,
            None,
            Greed::Greedy,
        ),
        bytes(b"z"),
    ]);
    assert_eq!(found(&tree, b"aaaz"), Some((0, 4)));
    assert_eq!(found(&tree, b"z"), Some((0, 1)));
}

#[test]
fn copies_of_what_says_nothing_take_no_room_in_a_program() {
    let mut tree = ExpressionTree::Concat(Vec::new());
    for _ in 0..200 {
        tree = repeat(tree, 65_535, Some(65_535), Greed::Greedy);
    }
    assert_eq!(found(&concat(vec![tree, bytes(b"a")]), b"ba"), Some((1, 2)));
}

#[test]
fn an_anchored_search_tries_only_its_starting_position() {
    let program = compile_backtracking(&bytes(b"b")).unwrap();
    let program = BacktrackingProgram::read(&program).unwrap();
    assert_eq!(
        backtracking_search(&program, b"ab", 0, true, BacktrackingBounds::default()).unwrap(),
        BacktrackingSearch::NotFound
    );
    assert_eq!(
        backtracking_search(&program, b"ab", 1, true, BacktrackingBounds::default()).unwrap(),
        BacktrackingSearch::Found { start: 1, end: 2 }
    );
}

#[test]
fn a_malformed_program_is_refused_or_never_matches_without_panicking() {
    let program =
        compile_backtracking(&concat(vec![capture(1, bytes(b"ab")), reference(1)])).unwrap();
    for cut in 0..program.len() {
        let _ = BacktrackingProgram::read(&program[..cut]);
    }
    for position in 0..program.len() {
        for value in [0u8, 1, 0x7f, 0xff] {
            let mut damaged = program.clone();
            damaged[position] = value;
            if let Ok(view) = BacktrackingProgram::read(&damaged) {
                let _ =
                    backtracking_search(&view, b"ababab", 0, false, BacktrackingBounds::default());
            }
        }
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

const ALPHABET: [u8; 4] = *b"ab \n";

fn random_tree(random: &mut Random, depth: u32, groups: &mut u32) -> ExpressionTree {
    let choice = if depth == 0 {
        random.below(3)
    } else {
        random.below(9)
    };
    match choice {
        0 => ExpressionTree::literal(&[ALPHABET[random.below(4) as usize]]),
        1 => {
            let members: Vec<u8> = ALPHABET
                .iter()
                .copied()
                .filter(|_| random.below(2) == 0)
                .collect();
            if members.is_empty() {
                ExpressionTree::literal(b"a")
            } else {
                ExpressionTree::Byte(ByteSet::of(members))
            }
        }
        2 => ExpressionTree::Assertion(match random.below(7) {
            0 => Assertion::SubjectStart,
            1 => Assertion::SubjectEnd,
            2 => Assertion::WordBoundary,
            3 => Assertion::NotWordBoundary,
            4 => Assertion::LineStartNotAtSubjectEnd,
            5 => Assertion::SubjectEndOrBeforeFinalNewline,
            _ => Assertion::LineEnd,
        }),
        3 | 4 => ExpressionTree::Concat(
            (0..=random.below(3))
                .map(|_| random_tree(random, depth - 1, groups))
                .collect(),
        ),
        5 => ExpressionTree::Alternation(
            (0..=random.below(2) + 1)
                .map(|_| random_tree(random, depth - 1, groups))
                .collect(),
        ),
        6 | 7 => {
            let min = random.below(3) as u32;
            let max = match random.below(3) {
                0 => None,
                _ => Some(min + random.below(3) as u32),
            };
            let greed = if random.below(2) == 0 {
                Greed::Greedy
            } else {
                Greed::Lazy
            };
            let item = random_tree(random, depth - 1, groups);
            repeat(item, min, max, greed)
        }
        _ => {
            *groups += 1;
            capture(*groups, random_tree(random, depth - 1, groups))
        }
    }
}

fn random_subject(random: &mut Random) -> Vec<u8> {
    (0..random.below(12))
        .map(|_| ALPHABET[random.below(4) as usize])
        .collect()
}

#[test]
fn the_backtracking_engine_agrees_with_the_linear_engine_where_both_can_match() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut compared = 0;
    let mut matches_with_a_needed_byte = 0;
    for _ in 0..4_000 {
        let mut groups = 0;
        let tree = random_tree(&mut random, 4, &mut groups);
        let Ok(hir) = tree.linear_form(ExpressionMatches::EveryOneNotOverlapping) else {
            continue;
        };
        let Ok(linear) = meta::Builder::new()
            .configure(
                meta::Config::new()
                    .match_kind(MatchKind::LeftmostFirst)
                    .utf8_empty(false),
            )
            .build_from_hir(&hir)
        else {
            continue;
        };
        let program = compile_backtracking(&tree).unwrap();
        let program = BacktrackingProgram::read(&program).unwrap();
        for _ in 0..8 {
            let subject = random_subject(&mut random);
            let expected = linear
                .search(&Input::new(&subject))
                .map(|found| (found.start(), found.end()));
            let searched =
                backtracking_search(&program, &subject, 0, false, BacktrackingBounds::default())
                    .unwrap();
            assert_ne!(
                searched,
                BacktrackingSearch::OutOfWork,
                "pattern {hir} ran out of unlimited work"
            );
            let actual = match searched {
                BacktrackingSearch::Found { start, end } => Some((start, end)),
                BacktrackingSearch::NotFound => None,
                BacktrackingSearch::GaveUp(_) | BacktrackingSearch::OutOfWork => continue,
            };
            let takes_the_final_newline = subject.ends_with(b"\n")
                && actual.map(|(start, end)| (start, end + 1)) == expected
                && expected.map(|(_, end)| end) == Some(subject.len());
            assert!(
                actual == expected || takes_the_final_newline,
                "pattern {hir} on {:?}: {actual:?}, not {expected:?}",
                String::from_utf8_lossy(&subject)
            );
            if let (Some((start, end)), Some(needed)) = (expected, tree.byte_every_match_needs()) {
                let from = start + needed.least_before as usize;
                assert!(
                    subject[from..end]
                        .iter()
                        .any(|byte| needed.set.contains(*byte)),
                    "pattern {hir} on {:?} needs {needed:?}",
                    String::from_utf8_lossy(&subject)
                );
                matches_with_a_needed_byte += 1;
            }
            compared += 1;
        }
    }
    assert!(compared > 20_000);
    assert!(
        matches_with_a_needed_byte > 2_000,
        "{matches_with_a_needed_byte}"
    );
}

fn random_run_of_repeats(random: &mut Random) -> ExpressionTree {
    concat(
        (0..=random.below(4) + 1)
            .map(|_| {
                let members: Vec<u8> = b"abc"
                    .iter()
                    .copied()
                    .filter(|_| random.below(2) == 0)
                    .collect();
                let item = if members.is_empty() {
                    set(b"b")
                } else {
                    set(&members)
                };
                let min = random.below(3) as u32;
                let max = match random.below(4) {
                    0 => Some(min + random.below(20) as u32),
                    1 => Some(1.max(min)),
                    _ => None,
                };
                let greed = if random.below(2) == 0 {
                    Greed::Greedy
                } else {
                    Greed::Lazy
                };
                if random.below(3) == 0 {
                    item
                } else {
                    repeat(item, min, max, greed)
                }
            })
            .collect(),
    )
}

fn long_runs(random: &mut Random) -> Vec<u8> {
    let mut subject = Vec::new();
    for _ in 0..=random.below(5) {
        let byte = b"abcd"[random.below(4) as usize];
        subject.extend(std::iter::repeat_n(byte, random.below(40) as usize));
    }
    subject
}

#[test]
fn repeats_in_a_row_match_what_the_linear_engine_matches_over_runs_longer_than_a_few_bytes() {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    let mut matched = 0;
    for _ in 0..3_000 {
        let tree = random_run_of_repeats(&mut random);
        let hir = tree.linear_form(ExpressionMatches::First).unwrap();
        let linear = meta::Builder::new()
            .configure(
                meta::Config::new()
                    .match_kind(MatchKind::LeftmostFirst)
                    .utf8_empty(false),
            )
            .build_from_hir(&hir)
            .unwrap();
        for _ in 0..8 {
            let subject = long_runs(&mut random);
            let expected = linear
                .search(&Input::new(&subject))
                .map(|found| (found.start(), found.end()));
            if let BacktrackingSearch::GaveUp(_) = search(&tree, &subject) {
                continue;
            }
            assert_eq!(
                found(&tree, &subject),
                expected,
                "pattern {hir} on {:?}",
                String::from_utf8_lossy(&subject)
            );
            matched += usize::from(expected.is_some());
        }
    }
    assert!(matched > 5_000, "{matched}");
}

#[test]
fn lengths_a_repeat_passes_over_count_towards_the_steps_of_a_start() {
    const RUN: usize = 100;
    let tree = alternation(vec![
        concat(vec![
            repeat(set(b"axy"), 0, None, Greed::Greedy),
            bytes(b"x"),
        ]),
        concat(vec![
            repeat(set(b"axy"), 0, None, Greed::Greedy),
            bytes(b"y"),
        ]),
    ]);
    let program = compile_backtracking(&tree).unwrap();
    let program = BacktrackingProgram::read(&program).unwrap();
    let subject = vec![b'a'; RUN];
    let searched = |steps: usize| {
        let bounds = BacktrackingBounds {
            steps_per_start: Some(steps as u64),
            ..BacktrackingBounds::default()
        };
        backtracking_search(&program, &subject, 0, true, bounds).unwrap()
    };

    assert_eq!(searched(3 * RUN), BacktrackingSearch::NotFound);
    assert_eq!(
        searched(RUN + RUN / 2),
        BacktrackingSearch::GaveUp(BacktrackingBound::Steps)
    );
}

fn steps_needed(tree: &ExpressionTree, subject: &[u8]) -> u64 {
    let program = compile_backtracking(tree).unwrap();
    let program = BacktrackingProgram::read(&program).unwrap();
    (0..1_000)
        .find(|steps| {
            let bounds = BacktrackingBounds {
                steps_per_start: Some(*steps),
                ..BacktrackingBounds::default()
            };
            !matches!(
                backtracking_search(&program, subject, 0, true, bounds).unwrap(),
                BacktrackingSearch::GaveUp(_)
            )
        })
        .unwrap()
}

#[test]
fn a_run_that_nothing_behind_it_can_stand_in_takes_no_steps_to_give_up() {
    const RUN: usize = 100;
    let subject = [[b' '; RUN].as_slice(), b"-{"].concat();
    let spaces = |greed| repeat(set(b" \n"), 0, None, greed);
    for greed in [Greed::Greedy, Greed::Lazy] {
        let run = || spaces(greed);
        let optional_x = || repeat(bytes(b"x"), 0, Some(1), Greed::Greedy);
        for tree in [
            concat(vec![run(), bytes(b"{")]),
            concat(vec![run(), optional_x(), bytes(b"{")]),
            concat(vec![capture(1, run()), bytes(b"{")]),
            concat(vec![run(), alternation(vec![bytes(b"x"), bytes(b"{")])]),
            concat(vec![
                look(LookDirection::Ahead, true, bytes(b"q")),
                run(),
                bytes(b"{"),
            ]),
            concat(vec![
                run(),
                look(LookDirection::Ahead, false, bytes(b"{")),
                any(),
            ]),
        ] {
            assert!(steps_needed(&tree, &subject) <= 2, "{tree:?}");
        }
        for tree in [
            concat(vec![run(), bytes(b" "), bytes(b"{")]),
            concat(vec![run(), look(LookDirection::Behind, false, bytes(b"x"))]),
            concat(vec![
                run(),
                repeat(set(b" x"), 0, Some(1), Greed::Greedy),
                bytes(b"{"),
            ]),
        ] {
            assert!(steps_needed(&tree, &subject) >= RUN as u64 - 1, "{tree:?}");
        }
    }
}

#[test]
fn a_greedy_run_takes_a_step_for_each_length_but_its_shortest() {
    let tree = concat(vec![
        repeat(set(b"a"), 0, None, Greed::Greedy),
        bytes(b"ab"),
    ]);
    for run in [1, 2, 5, 40] {
        assert_eq!(
            steps_needed(&tree, &[vec![b'a'; run], b"-b".to_vec()].concat()),
            run as u64
        );
    }
}

#[test]
fn a_start_is_given_up_only_where_the_byte_every_match_needs_lies_ahead() {
    let nested = |end: ExpressionTree| {
        concat(vec![
            bytes(b"b"),
            repeat(
                capture(1, repeat(set(b"a"), 1, None, Greed::Greedy)),
                1,
                None,
                Greed::Greedy,
            ),
            end,
            repeat(set(b"xyz"), 0, None, Greed::Greedy),
        ])
    };
    let gave_up = BacktrackingSearch::GaveUp(BacktrackingBound::Steps);
    let after_the_run = |rest: &[u8]| [b"cb", [b'a'; 40].as_slice(), rest].concat();
    let either_b = || alternation(vec![bytes(b"qb"), bytes(b"b")]);
    let either = || alternation(vec![bytes(b"c"), bytes(b"b")]);
    for (end, rest, expected) in [
        (bytes(b"b"), &b"--"[..], BacktrackingSearch::NotFound),
        (bytes(b"b"), b"-b", gave_up),
        (set(b"bB"), b"--", BacktrackingSearch::NotFound),
        (set(b"bB"), b"-B", gave_up),
        (either_b(), b"--", BacktrackingSearch::NotFound),
        (either_b(), b"-b", gave_up),
        (either(), b"--", gave_up),
    ] {
        assert_eq!(
            search(&nested(end.clone()), &after_the_run(rest)),
            expected,
            "{end:?} {rest:?}"
        );
    }
}

#[test]
fn no_start_is_tried_without_room_for_the_shortest_match() {
    let two_letters_or_more = || {
        concat(vec![
            repeat(word(), 0, None, Greed::Greedy),
            repeat(word(), 2, Some(2), Greed::Greedy),
            repeat(any(), 100, Some(100), Greed::Greedy),
        ])
    };
    assert_eq!(steps_needed(&two_letters_or_more(), &[b'a'; 101]), 0);
    assert!(steps_needed(&two_letters_or_more(), &[b'a'; 102]) > 90);
    assert_eq!(found(&two_letters_or_more(), &[b'a'; 103]), Some((0, 103)));
}

#[test]
fn a_run_gives_back_what_the_items_behind_it_need() {
    let run = |least: u32, most: Option<u32>| repeat(set(b"a"), least, most, Greed::Greedy);
    let b_and_a_run = || concat(vec![bytes(b"b"), run(0, None)]);
    let x_run_or_ay = || alternation(vec![concat(vec![bytes(b"x"), run(0, None)]), bytes(b"ay")]);
    for (tree, subject, expected) in [
        (
            concat(vec![capture(1, bytes(b"a")), run(0, None), reference(1)]),
            &b"aaaa"[..],
            (0, 4),
        ),
        (
            concat(vec![
                repeat(b_and_a_run(), 1, None, Greed::Greedy),
                bytes(b"ac"),
            ]),
            b"baabaac",
            (0, 7),
        ),
        (
            concat(vec![
                repeat(b_and_a_run(), 2, Some(2), Greed::Greedy),
                bytes(b"ac"),
            ]),
            b"baabaac",
            (0, 7),
        ),
        (
            concat(vec![
                repeat(x_run_or_ay(), 0, Some(2), Greed::Greedy),
                bytes(b"c"),
            ]),
            b"xaaayc",
            (0, 6),
        ),
        (
            concat(vec![
                look(
                    LookDirection::Behind,
                    false,
                    concat(vec![bytes(b"x"), run(0, Some(3))]),
                ),
                bytes(b"ab"),
            ]),
            b"xaaab",
            (3, 5),
        ),
    ] {
        assert_eq!(found(&tree, subject), Some(expected), "{tree:?}");
    }
}

#[test]
fn a_run_gives_back_what_the_next_turn_of_a_group_that_may_match_nothing_needs() {
    let tree = concat(vec![
        repeat(
            alternation(vec![
                concat(vec![bytes(b"b"), repeat(set(b"a"), 0, None, Greed::Greedy)]),
                bytes(b"ac"),
                bytes(b""),
            ]),
            1,
            None,
            Greed::Greedy,
        ),
        bytes(b"z"),
    ]);
    assert_eq!(found(&tree, b"baacz"), Some((0, 5)));
}

#[test]
fn a_run_in_a_group_that_refers_to_itself_gives_back_what_stands_behind_the_group() {
    let tree = concat(vec![
        repeat(
            capture(
                1,
                alternation(vec![
                    concat(vec![bytes(b"b"), repeat(set(b"a"), 0, None, Greed::Greedy)]),
                    concat(vec![bytes(b"-"), reference(1)]),
                ]),
            ),
            1,
            Some(2),
            Greed::Greedy,
        ),
        bytes(b"ac"),
    ]);
    assert_eq!(found(&tree, b"baac"), Some((0, 4)));
    assert_eq!(found(&tree, b"baa-baaac"), Some((0, 9)));
}

#[test]
fn a_lazy_run_in_what_gives_nothing_back_takes_no_more_for_what_stands_behind() {
    let x_and_a_lazy_run = || concat(vec![bytes(b"x"), repeat(set(b"a"), 0, None, Greed::Lazy)]);
    for given_nothing_back in [
        repeat(x_and_a_lazy_run(), 1, None, Greed::Possessive),
        ExpressionTree::Atomic(Box::new(x_and_a_lazy_run())),
    ] {
        let tree = concat(vec![given_nothing_back, bytes(b"b")]);
        assert_eq!(found(&tree, b"xaab"), None, "{tree:?}");
        assert_eq!(found(&tree, b"xb"), Some((0, 2)), "{tree:?}");
    }
}

#[test]
fn a_lookbehind_that_matched_leaves_none_of_its_lengths_among_the_choices() {
    let behind_one_to_three = look(
        LookDirection::Behind,
        false,
        repeat(set(b"ab"), 1, Some(3), Greed::Greedy),
    );
    let ten_times = repeat(
        concat(vec![behind_one_to_three, bytes(b"a")]),
        10,
        Some(10),
        Greed::Greedy,
    );
    let program = compile_backtracking(&concat(vec![bytes(b"b"), ten_times])).unwrap();
    let program = BacktrackingProgram::read(&program).unwrap();
    let bounds = BacktrackingBounds {
        live_choices: Some(3),
        ..BacktrackingBounds::default()
    };
    assert_eq!(
        backtracking_search(&program, b"baaaaaaaaaa", 0, false, bounds).unwrap(),
        BacktrackingSearch::Found { start: 0, end: 11 }
    );
}

#[test]
fn a_repeat_with_a_maximum_takes_no_more_of_a_run_seen_to_be_longer() {
    let tree = concat(vec![
        look(
            LookDirection::Ahead,
            false,
            concat(vec![repeat(set(b"a"), 0, None, Greed::Greedy), bytes(b"b")]),
        ),
        repeat(set(b"a"), 0, Some(20), Greed::Greedy),
    ]);
    let subject = [vec![b'a'; 40], b"b".to_vec()].concat();

    assert_eq!(found(&tree, &subject), Some((0, 20)));
}

fn call(group: u32) -> ExpressionTree {
    ExpressionTree::Call { group }
}

fn either(first: ExpressionTree, second: ExpressionTree) -> ExpressionTree {
    alternation(vec![first, second])
}

fn optional(item: ExpressionTree) -> ExpressionTree {
    repeat(item, 0, Some(1), Greed::Greedy)
}

#[test]
fn a_call_gives_back_what_the_groups_had_captured_before_it() {
    let first_or_b = capture(1, either(capture(2, bytes(b"a")), bytes(b"b")));
    let tree = concat(vec![first_or_b, call(1), reference(2), bytes(b"z")]);

    assert_eq!(found(&tree, b"abaz"), Some((0, 4)));
    assert_eq!(found(&tree, b"baaz"), None);
}

#[test]
fn a_call_whose_match_does_not_go_on_is_tried_in_its_other_ways() {
    let tree = concat(vec![
        capture(1, either(bytes(b"a"), bytes(b"ab"))),
        call(1),
        bytes(b"c"),
    ]);

    assert_eq!(found(&tree, b"aabc"), Some((0, 4)));
    assert_eq!(found(&tree, b"ababc"), Some((0, 5)));
}

#[test]
fn a_group_that_calls_itself_matches_what_is_nested() {
    let nested = capture(1, concat(vec![bytes(b"("), optional(call(1)), bytes(b")")]));
    let tree = concat(vec![nested, bytes(b"z")]);

    assert_eq!(found(&tree, b"((()))z"), Some((0, 7)));
    assert_eq!(found(&tree, b"((())z"), Some((1, 6)));
}

#[test]
fn a_group_that_calls_itself_before_it_matched_a_byte_ends_at_a_bound() {
    let endless = capture(1, either(concat(vec![call(1), bytes(b"a")]), bytes(b"b")));
    let program = compile_backtracking(&endless).unwrap();
    let program = BacktrackingProgram::read(&program).unwrap();
    let gave_up_at = |bounds| backtracking_search(&program, b"ba", 0, false, bounds).unwrap();

    assert_eq!(
        gave_up_at(BacktrackingBounds::default()),
        BacktrackingSearch::GaveUp(BacktrackingBound::Choices)
    );
    let unbounded = BacktrackingBounds {
        steps_per_start: None,
        live_choices: None,
        ..BacktrackingBounds::default()
    };
    assert_eq!(
        gave_up_at(unbounded),
        BacktrackingSearch::GaveUp(BacktrackingBound::Stack)
    );
}

#[test]
fn a_group_defined_where_nothing_matches_it_is_called_all_the_same() {
    let defined = ExpressionTree::Defined(Box::new(capture(1, set(b"ab"))));
    let tree = concat(vec![defined, bytes(b"q"), call(1), call(1)]);

    assert_eq!(found(&tree, b"abqab"), Some((2, 5)));
}

#[test]
fn a_condition_that_looks_keeps_what_its_groups_captured() {
    let condition = TreeCondition::Look {
        direction: LookDirection::Ahead,
        negated: false,
        item: Box::new(capture(1, set(b"ab"))),
    };
    let tree = concat(vec![
        ExpressionTree::Conditional(Box::new(TreeConditional {
            condition,
            yes: any(),
            no: Some(bytes(b"c")),
        })),
        reference(1),
    ]);

    assert_eq!(found(&tree, b"cabb"), Some((2, 4)));
    assert_eq!(found(&tree, b"cc"), None);
}

#[test]
fn a_match_starts_where_the_expression_last_said_it_does() {
    let tree = concat(vec![
        bytes(b"a"),
        ExpressionTree::MatchStart,
        optional(concat(vec![
            bytes(b"b"),
            ExpressionTree::MatchStart,
            bytes(b"c"),
        ])),
    ]);

    assert_eq!(found(&tree, b"xabc"), Some((3, 4)));
    assert_eq!(found(&tree, b"xabd"), Some((2, 2)));
}

#[test]
fn a_repeated_backreference_to_an_empty_group_takes_no_step() {
    let steps = |repeated: u32| {
        let tree = concat(vec![
            capture(1, optional(bytes(b"x"))),
            repeat(reference(1), 0, Some(repeated), Greed::Greedy),
            bytes(b"a"),
        ]);
        steps_needed(&tree, b"a")
    };

    assert_eq!(steps(50), steps(1));
}

fn line_break() -> ExpressionTree {
    ExpressionTree::LineBreakOr(ByteSet::of(*b"\n\x0b\x0c\r\x85"))
}

fn any_or_a_line_break() -> ExpressionTree {
    ExpressionTree::LineBreakOr(ByteSet::of(0..=u8::MAX))
}

fn neither_bracket() -> ExpressionTree {
    ExpressionTree::Byte(ByteSet::of(
        (0..=u8::MAX).filter(|byte| !matches!(byte, b'(' | b')')),
    ))
}

fn brackets_that_match(item: ExpressionTree) -> ExpressionTree {
    concat(vec![
        capture(1, concat(vec![bytes(b"("), item, bytes(b")")])),
        bytes(b"x"),
    ])
}

#[test]
fn a_possessive_group_keeps_no_way_through_its_finished_turns() {
    let within = alternation(vec![
        repeat(neither_bracket(), 1, None, Greed::Possessive),
        call(1),
    ]);
    let subject = [b"(".as_slice(), &b"(ab)c".repeat(5_000), b")x"].concat();
    for min in [0, 1] {
        let balanced = brackets_that_match(repeat(within.clone(), min, None, Greed::Possessive));
        assert_eq!(found(&balanced, &subject), Some((0, 25_003)), "{min}");
        assert_eq!(found(&balanced, &subject[..25_002]), None, "{min}");
    }
    let turns = alternation(vec![bytes(b"ab"), capture(1, bytes(b"c"))]);
    let loops = concat(vec![
        repeat(turns, 0, None, Greed::Possessive),
        reference(1),
        bytes(b"x"),
    ]);
    let subject = [b"abc".repeat(1_500).as_slice(), b"cx"].concat();
    assert_eq!(found(&loops, &subject), None);
    let subject = [b"abc".repeat(1_500).as_slice(), b"abx"].concat();
    assert_eq!(found(&loops, &subject), None);
}

#[test]
fn a_possessive_group_ends_with_a_turn_that_matches_nothing_and_gives_nothing_back() {
    let turn = || alternation(vec![bytes(b"a"), ExpressionTree::Empty]);
    for min in [0, 1, 2, 5] {
        let loops = concat(vec![
            repeat(capture(1, turn()), min, None, Greed::Possessive),
            reference(1),
            bytes(b"b"),
        ]);
        assert_eq!(found(&loops, b"aaab"), Some((0, 4)), "{min}");
        let nothing_left = concat(vec![
            repeat(capture(1, bytes(b"a")), min, None, Greed::Possessive),
            bytes(b"a"),
        ]);
        assert_eq!(found(&nothing_left, b"aaaaaaa"), None, "{min}");
    }
    let captured_last = concat(vec![
        repeat(
            alternation(vec![capture(1, bytes(b"a")), bytes(b"b")]),
            1,
            None,
            Greed::Possessive,
        ),
        reference(1),
    ]);
    assert_eq!(found(&captured_last, b"abbcab"), None);
    let twice = alternation(vec![captured_last, bytes(b"ab-")]);
    assert_eq!(found(&twice, b"abab-"), Some((2, 5)));
}

#[test]
fn a_run_of_line_breaks_gives_back_a_carriage_return_and_its_newline_together() {
    let run = |item: ExpressionTree, min, max, greed, next: &[u8]| {
        concat(vec![repeat(item, min, max, greed), bytes(next)])
    };
    let greedy = run(line_break(), 1, None, Greed::Greedy, b"\n");
    assert_eq!(found(&greedy, b"\r\n"), None);
    assert_eq!(found(&greedy, b"\n\r\n\n"), Some((0, 4)));
    assert_eq!(found(&greedy, b"\n\n\r\n"), Some((0, 2)));
    let lazy = run(any_or_a_line_break(), 1, None, Greed::Lazy, b"\n");
    assert_eq!(found(&lazy, b"\r\n"), None);
    assert_eq!(found(&lazy, b"a\r\n\n"), Some((0, 4)));
    let possessive = run(line_break(), 0, None, Greed::Possessive, b"\r");
    assert_eq!(found(&possessive, b"\n\r"), None);
    let counted = run(any_or_a_line_break(), 2, Some(3), Greed::Greedy, b"b");
    assert_eq!(found(&counted, b"\r\n\r\n\r\nb"), Some((0, 7)));
    assert_eq!(found(&counted, b"a\r\nbb"), Some((0, 5)));
    assert_eq!(found(&counted, b"\r\nb"), None);
    let lazily_counted = run(any_or_a_line_break(), 1, Some(2), Greed::Lazy, b"b");
    assert_eq!(found(&lazily_counted, b"\r\n\r\n\r\nb"), Some((2, 7)));
}

#[test]
fn a_run_of_line_breaks_keeps_one_choice_open_and_takes_one_instruction() {
    let subject = [b"\r\n".repeat(20_000).as_slice(), b"a\nb"].concat();
    let long = concat(vec![
        repeat(any_or_a_line_break(), 0, None, Greed::Greedy),
        bytes(b"a"),
        capture(1, any()),
        reference(1),
    ]);
    assert_eq!(found(&long, &subject), None);
    let most = concat(vec![
        repeat(line_break(), 65_535, Some(65_535), Greed::Greedy),
        bytes(b"a"),
    ]);
    assert!(compile_backtracking(&most).unwrap().len() < 1_000);
    assert_eq!(
        found(&most, &[b"\r\n".repeat(65_535).as_slice(), b"a"].concat()),
        Some((0, 131_071))
    );
}

#[test]
fn an_expression_that_takes_too_long_to_compile_is_refused_as_too_large() {
    let never = |yes| {
        ExpressionTree::Conditional(Box::new(TreeConditional {
            condition: TreeCondition::Decided(false),
            yes,
            no: None,
        }))
    };
    let wide = |parts| concat((0..parts).map(|_| set(b"ab")).collect());
    let copies = |parts| {
        concat(vec![
            repeat(
                concat(vec![bytes(b"b"), never(wide(parts))]),
                20_000,
                Some(20_000),
                Greed::Greedy,
            ),
            look(LookDirection::Ahead, false, ExpressionTree::Empty),
        ])
    };
    assert!(compile_backtracking(&copies(10)).is_ok());
    assert_eq!(
        compile_backtracking(&copies(10_000)).unwrap_err(),
        BacktrackingNotCompiled::TooLarge
    );
    let nested = (0..3).fold(never(bytes(b"a")), |item, _| {
        repeat(item, 60_000, Some(60_000), Greed::Greedy)
    });
    let nothing = concat(vec![capture(1, bytes(b"a")), nested, reference(1)]);
    assert_eq!(found(&nothing, b"xaa"), Some((1, 3)));
}

#[test]
fn the_start_a_condition_moved_while_it_looked_is_put_back() {
    let looks = |negated| {
        ExpressionTree::Conditional(Box::new(TreeConditional {
            condition: TreeCondition::Look {
                direction: LookDirection::Ahead,
                negated,
                item: Box::new(concat(vec![bytes(b"a"), ExpressionTree::MatchStart])),
            },
            yes: bytes(b"ab"),
            no: Some(bytes(b"cd")),
        }))
    };
    assert_eq!(found(&looks(false), b"xab"), Some((1, 3)));
    assert_eq!(found(&looks(true), b"xcd"), None);
    assert_eq!(found(&looks(false), b"xcd"), Some((1, 3)));
}

#[test]
fn what_an_atomic_group_captured_is_kept_once_for_each_capture() {
    let group = ExpressionTree::Atomic(Box::new(repeat(
        capture(1, bytes(b"a")),
        200,
        Some(200),
        Greed::Greedy,
    )));
    let groups = concat(vec![
        repeat(group, 1, None, Greed::Greedy),
        bytes(b"b"),
        reference(1),
    ]);
    let subject = [b"a".repeat(200_000).as_slice(), b"ba"].concat();
    assert_eq!(found(&groups, &subject), Some((0, 200_002)));
}

#[test]
fn a_turn_of_a_possessive_group_takes_no_step_beside_those_of_its_branches() {
    const TURNS: u64 = 100;
    let branches = || alternation(vec![bytes(b"x"), bytes(b"c"), bytes(b"d")]);
    let kept = |item| ExpressionTree::Atomic(Box::new(item));
    let subject = b"c".repeat(100);
    for turn in [
        branches(),
        kept(branches()),
        kept(kept(branches())),
        capture(1, kept(branches())),
    ] {
        let loops = concat(vec![
            repeat(turn, 0, None, Greed::Possessive),
            reference(2),
            capture(2, ExpressionTree::Empty),
        ]);
        let steps = steps_needed(&loops, &subject);
        assert!((2 * TURNS..=2 * TURNS + 5).contains(&steps), "{steps}");
    }
}

#[test]
fn what_the_turns_of_a_possessive_group_captured_is_kept_once() {
    let captures = concat((1..=4).map(|group| capture(group, bytes(b"a"))).collect());
    let loops = concat(vec![
        repeat(captures, 0, None, Greed::Possessive),
        reference(4),
        bytes(b"b"),
    ]);
    let loops = alternation(vec![loops, bytes(b"z")]);
    let turns = b"a".repeat(80_000);
    assert_eq!(
        found(&loops, &[turns.as_slice(), b"ab"].concat()),
        Some((0, 80_002))
    );
}
