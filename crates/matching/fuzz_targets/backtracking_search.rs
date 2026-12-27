#![forbid(unsafe_code)]
#![no_main]

use debar_image::{
    Assertion, BacktrackingProgram, ByteSet, ExpressionMatches, ExpressionTree, Greed,
    LookDirection, TreeRepetition, compile_backtracking,
};
use debar_matching::{BacktrackingBounds, DEFAULT_STACK_ENTRIES, backtracking_search};
use std::num::NonZeroU32;

const FUZZ_BOUNDS: BacktrackingBounds = BacktrackingBounds {
    steps_per_start: Some(2_000),
    live_choices: Some(200),
    stack_entries: DEFAULT_STACK_ENTRIES,
};
const DEEPEST: u32 = 6;
const LONGEST_SUBJECT: usize = 256;
const ASSERTION_COUNT: usize = 7;
const ASSERTIONS: [Assertion; ASSERTION_COUNT] = [
    Assertion::SubjectStart,
    Assertion::SubjectEnd,
    Assertion::SubjectEndOrBeforeFinalNewline,
    Assertion::LineStartNotAtSubjectEnd,
    Assertion::LineEnd,
    Assertion::WordBoundary,
    Assertion::NotWordBoundary,
];

struct Bytes<'d> {
    data: &'d [u8],
    groups: u32,
}

impl Bytes<'_> {
    fn next(&mut self) -> u8 {
        match self.data.split_first() {
            Some((first, rest)) => {
                self.data = rest;
                *first
            }
            None => 0,
        }
    }

    fn tree(&mut self, depth: u32) -> ExpressionTree {
        let choice = if depth >= DEEPEST {
            self.next() % 3
        } else {
            self.next() % 14
        };
        let deeper = depth.saturating_add(1);
        let child = |bytes: &mut Self| Box::new(bytes.tree(deeper));
        match choice {
            0 => ExpressionTree::Byte(ByteSet::of([(self.next() % 4).saturating_add(b'a')])),
            1 => {
                let low = self.next();
                let high = low.saturating_add(self.next() % 8);
                ExpressionTree::Byte(ByteSet::of(low..=high))
            }
            2 => {
                let mut assertions = ASSERTIONS;
                assertions.rotate_left(usize::from(self.next()) % ASSERTION_COUNT);
                let [assertion, ..] = assertions;
                ExpressionTree::Assertion(assertion)
            }
            3 | 4 => {
                ExpressionTree::Concat((0..self.next() % 4).map(|_| self.tree(deeper)).collect())
            }
            5 => ExpressionTree::Alternation(
                (0..=self.next() % 3).map(|_| self.tree(deeper)).collect(),
            ),
            6 => {
                let min = u32::from(self.next() % 4);
                let max = match self.next() % 3 {
                    0 => None,
                    _ => Some(min.saturating_add(u32::from(self.next() % 4))),
                };
                let greed = match self.next() % 3 {
                    0 => Greed::Greedy,
                    1 => Greed::Lazy,
                    _ => Greed::Possessive,
                };
                ExpressionTree::Repetition(Box::new(TreeRepetition {
                    min,
                    max,
                    greed,
                    item: self.tree(deeper),
                }))
            }
            7 => {
                self.groups = self.groups.saturating_add(1);
                ExpressionTree::Capture {
                    group: self.groups,
                    item: child(self),
                }
            }
            8 => match NonZeroU32::new(self.groups) {
                Some(groups) => ExpressionTree::Backreference {
                    group: (u32::from(self.next()) % groups).saturating_add(1),
                    caseless: self.next().is_multiple_of(2),
                },
                None => ExpressionTree::Empty,
            },
            9 => ExpressionTree::Lookaround {
                direction: if self.next().is_multiple_of(2) {
                    LookDirection::Ahead
                } else {
                    LookDirection::Behind
                },
                negated: self.next().is_multiple_of(2),
                item: child(self),
            },
            10 => ExpressionTree::Atomic(child(self)),
            _ => ExpressionTree::Empty,
        }
    }
}

#[expect(clippy::expect_used)]
fn read_back(compiled: &[u8]) -> BacktrackingProgram<'_> {
    BacktrackingProgram::read(compiled).expect("a compiled program reads back")
}

fn fuzzed(data: &[u8]) {
    let mut parts = data.splitn(2, |byte| *byte == 0xff);
    let (Some(shape), Some(subject)) = (parts.next(), parts.next()) else {
        return;
    };
    let (subject, _) = subject.split_at(subject.len().min(LONGEST_SUBJECT));
    if shape.first() == Some(&0) {
        if let Ok(program) = BacktrackingProgram::read(shape) {
            let _ = backtracking_search(&program, subject, 0, false, FUZZ_BOUNDS);
        }
        return;
    }
    let mut bytes = Bytes {
        data: shape,
        groups: 0,
    };
    let tree = bytes.tree(0);
    for matches in [
        ExpressionMatches::First,
        ExpressionMatches::EveryOneNotOverlapping,
    ] {
        let _ = tree.linear_form(matches);
    }
    let Ok(program) = compile_backtracking(&tree) else {
        return;
    };
    let program = read_back(&program);
    let _ = backtracking_search(&program, subject, 0, false, FUZZ_BOUNDS);
    let _ = backtracking_search(&program, subject, subject.len() / 2, true, FUZZ_BOUNDS);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
