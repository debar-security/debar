use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir, Look, Repetition};

use crate::model::{ByteSet, ExpressionMatches};
use crate::written_forms::WrittenForm;

const NEWLINE: u8 = b'\n';
const CARRIAGE_RETURN: u8 = b'\r';
pub(crate) const LONGEST_LINE_BREAK: u32 = 2;
const CASE_BIT: u8 = 0x20;
const LENGTH_THAT_NEVER_FITS_THE_FINAL_NEWLINE: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeededByte {
    pub set: ByteSet,
    pub least_before: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpressionTree {
    Empty,
    Byte(ByteSet),
    LineBreakOr(ByteSet),
    Concat(Vec<ExpressionTree>),
    Alternation(Vec<ExpressionTree>),
    Repetition(Box<TreeRepetition>),
    Capture {
        group: u32,
        item: Box<ExpressionTree>,
    },
    Backreference {
        group: u32,
        folding: CaseFolding,
    },
    BackreferenceToTheFirstCaptured {
        groups: Vec<u32>,
        folding: CaseFolding,
    },
    Call {
        group: u32,
    },
    MatchStart,
    Assertion(Assertion),
    Lookaround {
        direction: LookDirection,
        negated: bool,
        item: Box<ExpressionTree>,
    },
    Atomic(Box<ExpressionTree>),
    Defined(Box<ExpressionTree>),
    Conditional(Box<TreeConditional>),
    Written {
        form: WrittenForm,
        item: Box<ExpressionTree>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeConditional {
    pub condition: TreeCondition,
    pub yes: ExpressionTree,
    pub no: Option<ExpressionTree>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeCondition {
    Decided(bool),
    Captured(Vec<u32>),
    InACall,
    InACallOf(Vec<u32>),
    Look {
        direction: LookDirection,
        negated: bool,
        item: Box<ExpressionTree>,
    },
}

impl TreeConditional {
    pub(crate) fn branch_taken(&self, holds: bool) -> Option<&ExpressionTree> {
        if holds {
            Some(&self.yes)
        } else {
            self.no.as_ref()
        }
    }

    pub(crate) fn branches(&self) -> impl Iterator<Item = &ExpressionTree> {
        std::iter::once(&self.yes).chain(&self.no)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRepetition {
    pub min: u32,
    pub max: Option<u32>,
    pub greed: Greed,
    pub item: ExpressionTree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Greed {
    Greedy,
    Lazy,
    Possessive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CaseFolding {
    None,
    AsciiLetters,
    LatinOneLetters,
}

impl CaseFolding {
    #[must_use]
    pub const fn other_case(self, byte: u8) -> Option<u8> {
        let has_two_cases = match self {
            Self::None => false,
            Self::AsciiLetters => byte.is_ascii_alphabetic(),
            Self::LatinOneLetters => {
                byte.is_ascii_alphabetic()
                    || matches!(byte, 0xc0..=0xd6 | 0xd8..=0xde | 0xe0..=0xf6 | 0xf8..=0xfe)
            }
        };
        if has_two_cases {
            Some(byte ^ CASE_BIT)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LookDirection {
    Ahead,
    Behind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Assertion {
    SubjectStart,
    SubjectEnd,
    SubjectEndOrBeforeFinalNewline,
    LineStartNotAtSubjectEnd,
    LineEnd,
    WordBoundary,
    NotWordBoundary,
    NotWhereTheMatchStarted,
    NotWhereTheSearchStarted,
    WhereTheSearchStarted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeedsBacktracking {
    Backreference,
    Lookaround,
    AtomicGroup,
    PossessiveQuantifier,
    WhatFollowsTheEndBeforeAFinalNewline,
    LineStartThatMayBeTheSubjectEnd,
    PlaceOfTheSearch,
    Call,
    Condition,
    MatchStart,
    WhichEmptyMatchComesFirst,
    MatchBetweenTheFinalNewlineAndTheEnd,
}

impl ExpressionTree {
    #[must_use]
    pub fn written_as(self, form: WrittenForm) -> Self {
        Self::Written {
            form,
            item: Box::new(self),
        }
    }

    pub(crate) fn as_written_within(&self) -> &Self {
        let mut tree = self;
        while let Self::Written { item, .. } = tree {
            tree = item;
        }
        tree
    }

    pub(crate) fn as_one_byte(&self) -> Option<&ByteSet> {
        match self.as_written_within() {
            Self::Byte(bytes) => Some(bytes),
            _ => None,
        }
    }

    #[must_use]
    pub fn literal(bytes: &[u8]) -> Self {
        Self::Concat(
            bytes
                .iter()
                .map(|byte| Self::Byte(ByteSet::of([*byte])))
                .collect(),
        )
    }

    pub fn linear_form(&self, matches: ExpressionMatches) -> Result<Hir, NeedsBacktracking> {
        let form = self.linear_form_before(Following::NOTHING)?;
        match matches {
            ExpressionMatches::First => {}
            ExpressionMatches::EveryOneNotOverlapping => {
                if !self.chooses_among_empty_matches_in_order() {
                    return Err(NeedsBacktracking::WhichEmptyMatchComesFirst);
                }
                if self.shortest_match() < LENGTH_THAT_NEVER_FITS_THE_FINAL_NEWLINE
                    && self.asserts_the_end_before_a_final_newline()
                {
                    return Err(NeedsBacktracking::MatchBetweenTheFinalNewlineAndTheEnd);
                }
            }
        }
        Ok(form)
    }

    fn linear_form_before(&self, following: Following) -> Result<Hir, NeedsBacktracking> {
        Ok(match self {
            Self::Empty | Self::Defined(_) => Hir::empty(),
            Self::Byte(set) => byte_set_hir(set),
            Self::Concat(items) => {
                let mut converted = Vec::with_capacity(items.len());
                let mut following = following;
                for item in items.iter().rev() {
                    converted.push(item.linear_form_before(following)?);
                    following = item.lead().then(following);
                }
                converted.reverse();
                Hir::concat(converted)
            }
            Self::Alternation(branches) => Hir::alternation(
                branches
                    .iter()
                    .map(|branch| branch.linear_form_before(following))
                    .collect::<Result<_, _>>()?,
            ),
            Self::Repetition(repetition) => {
                let greedy = match repetition.greed {
                    Greed::Greedy => true,
                    Greed::Lazy => false,
                    Greed::Possessive => return Err(NeedsBacktracking::PossessiveQuantifier),
                };
                let following = if repetition.max.is_some_and(|max| max <= 1) {
                    following
                } else {
                    following.or(repetition.item.lead().then(following))
                };
                Hir::repetition(Repetition {
                    min: repetition.min,
                    max: repetition.max,
                    greedy,
                    sub: Box::new(repetition.item.linear_form_before(following)?),
                })
            }
            Self::Capture { item, .. } | Self::Written { item, .. } => {
                item.linear_form_before(following)?
            }
            Self::Backreference { .. } | Self::BackreferenceToTheFirstCaptured { .. } => {
                return Err(NeedsBacktracking::Backreference);
            }
            Self::Conditional(conditional) => match conditional.condition {
                TreeCondition::Decided(holds) => match conditional.branch_taken(holds) {
                    Some(taken) => taken.linear_form_before(following)?,
                    None => Hir::empty(),
                },
                TreeCondition::Captured(_)
                | TreeCondition::InACall
                | TreeCondition::InACallOf(_)
                | TreeCondition::Look { .. } => return Err(NeedsBacktracking::Condition),
            },
            Self::Call { .. } => return Err(NeedsBacktracking::Call),
            Self::MatchStart => return Err(NeedsBacktracking::MatchStart),
            Self::Assertion(assertion) => assertion_hir(*assertion, following)?,
            Self::Lookaround { .. } => return Err(NeedsBacktracking::Lookaround),
            Self::Atomic(_) | Self::LineBreakOr(_) => return Err(NeedsBacktracking::AtomicGroup),
        })
    }

    fn lead(&self) -> Following {
        match self {
            Self::Empty | Self::Defined(_) | Self::MatchStart => Following::NOTHING,
            Self::Byte(set) => Following {
                consumes: true,
                may_take_a_newline: set.contains(NEWLINE),
                may_assert_the_place: false,
            },
            Self::LineBreakOr(_) => Following {
                consumes: true,
                may_take_a_newline: true,
                may_assert_the_place: false,
            },
            Self::Concat(items) => {
                let mut lead = Following::NOTHING;
                for item in items {
                    if lead.consumes {
                        break;
                    }
                    lead = lead.then(item.lead());
                }
                lead
            }
            Self::Alternation(branches) => branches
                .iter()
                .map(Self::lead)
                .reduce(Following::or)
                .unwrap_or(Following::NOTHING),
            Self::Repetition(repetition) => {
                let item = repetition.item.lead();
                if repetition.min == 0 {
                    item.or(Following::NOTHING)
                } else {
                    item
                }
            }
            Self::Capture { item, .. } | Self::Written { item, .. } | Self::Atomic(item) => {
                item.lead()
            }
            Self::Conditional(conditional) => match &conditional.no {
                Some(no) => conditional.yes.lead().or(no.lead()),
                None => conditional.yes.lead().or(Following::NOTHING),
            },
            Self::Assertion(assertion) => Following {
                may_assert_the_place: match assertion {
                    Assertion::SubjectEndOrBeforeFinalNewline | Assertion::LineEnd => false,
                    Assertion::SubjectStart
                    | Assertion::SubjectEnd
                    | Assertion::LineStartNotAtSubjectEnd
                    | Assertion::WordBoundary
                    | Assertion::NotWordBoundary
                    | Assertion::NotWhereTheMatchStarted
                    | Assertion::NotWhereTheSearchStarted
                    | Assertion::WhereTheSearchStarted => true,
                },
                ..Following::NOTHING
            },
            Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. }
            | Self::Lookaround { .. } => Following {
                consumes: false,
                may_take_a_newline: true,
                may_assert_the_place: true,
            },
        }
    }

    fn chooses_among_empty_matches_in_order(&self) -> bool {
        match self {
            Self::Repetition(repetition) => {
                repetition.item.chooses_among_empty_matches_in_order()
                    && (repetition.max.is_some() || repetition.item.matches_nothing_last())
            }
            Self::Concat(items) | Self::Alternation(items) => {
                items.iter().all(Self::chooses_among_empty_matches_in_order)
            }
            Self::Capture { item, .. }
            | Self::Written { item, .. }
            | Self::Atomic(item)
            | Self::Lookaround { item, .. } => item.chooses_among_empty_matches_in_order(),
            Self::Conditional(conditional) => conditional
                .branches()
                .all(Self::chooses_among_empty_matches_in_order),
            Self::Empty
            | Self::Byte(_)
            | Self::LineBreakOr(_)
            | Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. }
            | Self::MatchStart
            | Self::Assertion(_)
            | Self::Defined(_) => true,
        }
    }

    fn matches_nothing_last(&self) -> bool {
        if self.shortest_match() > 0 || self.longest_match() == Some(0) {
            return true;
        }
        match self {
            Self::Empty
            | Self::Byte(_)
            | Self::LineBreakOr(_)
            | Self::Assertion(_)
            | Self::Lookaround { .. }
            | Self::MatchStart
            | Self::Defined(_) => true,
            Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. } => false,
            Self::Conditional(conditional) => {
                conditional.branches().all(Self::matches_nothing_last)
            }
            Self::Concat(items) => items.iter().all(Self::matches_nothing_last),
            Self::Alternation(branches) => branches.split_last().is_none_or(|(last, others)| {
                last.matches_nothing_last()
                    && others.iter().all(|branch| branch.shortest_match() > 0)
            }),
            Self::Repetition(repetition) => {
                repetition.greed != Greed::Lazy && repetition.item.matches_nothing_last()
            }
            Self::Capture { item, .. } | Self::Written { item, .. } | Self::Atomic(item) => {
                item.matches_nothing_last()
            }
        }
    }

    fn asserts_the_end_before_a_final_newline(&self) -> bool {
        match self {
            Self::Assertion(assertion) => *assertion == Assertion::SubjectEndOrBeforeFinalNewline,
            Self::Concat(items) | Self::Alternation(items) => items
                .iter()
                .any(Self::asserts_the_end_before_a_final_newline),
            Self::Repetition(repetition) => {
                repetition.item.asserts_the_end_before_a_final_newline()
            }
            Self::Capture { item, .. }
            | Self::Written { item, .. }
            | Self::Atomic(item)
            | Self::Lookaround { item, .. } => item.asserts_the_end_before_a_final_newline(),
            Self::Conditional(conditional) => conditional
                .branches()
                .any(Self::asserts_the_end_before_a_final_newline),
            Self::Empty
            | Self::Byte(_)
            | Self::LineBreakOr(_)
            | Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. }
            | Self::MatchStart
            | Self::Defined(_) => false,
        }
    }

    #[must_use]
    pub fn shortest_match(&self) -> u32 {
        match self {
            Self::Empty
            | Self::Assertion(_)
            | Self::Lookaround { .. }
            | Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. }
            | Self::MatchStart
            | Self::Defined(_) => 0,
            Self::Conditional(conditional) => conditional.no.as_ref().map_or(0, |no| {
                conditional.yes.shortest_match().min(no.shortest_match())
            }),
            Self::Byte(_) | Self::LineBreakOr(_) => 1,
            Self::Concat(items) => items.iter().fold(0u32, |total, item| {
                total.saturating_add(item.shortest_match())
            }),
            Self::Alternation(branches) => {
                branches.iter().map(Self::shortest_match).min().unwrap_or(0)
            }
            Self::Repetition(repetition) => repetition
                .item
                .shortest_match()
                .saturating_mul(repetition.min),
            Self::Capture { item, .. } | Self::Written { item, .. } | Self::Atomic(item) => {
                item.shortest_match()
            }
        }
    }

    #[must_use]
    pub fn byte_every_match_needs(&self) -> Option<NeededByte> {
        match self {
            Self::Empty
            | Self::Assertion(_)
            | Self::Lookaround { .. }
            | Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. }
            | Self::MatchStart
            | Self::Defined(_)
            | Self::LineBreakOr(_)
            | Self::Conditional(_) => None,
            Self::Byte(set) => set.is_one_letter_or_byte().then_some(NeededByte {
                set: *set,
                least_before: 0,
            }),
            Self::Concat(items) => {
                let mut last = None;
                let mut before = 0u32;
                for item in items {
                    if let Some(needed) = item.byte_every_match_needs() {
                        last = Some(NeededByte {
                            set: needed.set,
                            least_before: before.saturating_add(needed.least_before),
                        });
                    }
                    before = before.saturating_add(item.shortest_match());
                }
                last
            }
            Self::Alternation(branches) => {
                let mut needed = branches.iter().map(Self::byte_every_match_needs);
                let first = needed.next()??;
                needed.try_fold(first, |all, branch| {
                    branch
                        .filter(|branch| branch.set == all.set)
                        .map(|branch| NeededByte {
                            set: all.set,
                            least_before: all.least_before.min(branch.least_before),
                        })
                })
            }
            Self::Repetition(repetition) => (repetition.min > 0)
                .then(|| repetition.item.byte_every_match_needs())
                .flatten(),
            Self::Capture { item, .. } | Self::Written { item, .. } | Self::Atomic(item) => {
                item.byte_every_match_needs()
            }
        }
    }

    #[must_use]
    pub fn longest_match(&self) -> Option<u32> {
        match self {
            Self::Empty
            | Self::Assertion(_)
            | Self::Lookaround { .. }
            | Self::MatchStart
            | Self::Defined(_) => Some(0),
            Self::Byte(_) => Some(1),
            Self::LineBreakOr(_) => Some(LONGEST_LINE_BREAK),
            Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. } => None,
            Self::Conditional(conditional) => {
                conditional.branches().try_fold(0u32, |longest, branch| {
                    Some(longest.max(branch.longest_match()?))
                })
            }
            Self::Concat(items) => items
                .iter()
                .try_fold(0u32, |total, item| total.checked_add(item.longest_match()?)),
            Self::Alternation(branches) => branches
                .iter()
                .map(Self::longest_match)
                .try_fold(0u32, |longest, branch| Some(longest.max(branch?))),
            Self::Repetition(repetition) => {
                let item = repetition.item.longest_match()?;
                if item == 0 {
                    return Some(0);
                }
                item.checked_mul(repetition.max?)
            }
            Self::Capture { item, .. } | Self::Written { item, .. } | Self::Atomic(item) => {
                item.longest_match()
            }
        }
    }

    pub(crate) fn starts(&self) -> Starts {
        let everything = ByteSet::of(0..=u8::MAX);
        let nothing = ByteSet::of([]);
        let empty = Starts {
            bytes: nothing,
            shortest: 0,
        };
        match self {
            Self::Empty
            | Self::Assertion(_)
            | Self::Lookaround { .. }
            | Self::MatchStart
            | Self::Defined(_) => empty,
            Self::Byte(set) => Starts {
                bytes: *set,
                shortest: 1,
            },
            Self::LineBreakOr(set) => Starts {
                bytes: set.with(&ByteSet::of([CARRIAGE_RETURN])),
                shortest: 1,
            },
            Self::Backreference { .. }
            | Self::BackreferenceToTheFirstCaptured { .. }
            | Self::Call { .. } => Starts {
                bytes: everything,
                shortest: 0,
            },
            Self::Conditional(conditional) => {
                let yes = conditional.yes.starts();
                yes.or(conditional.no.as_ref().map_or(empty, Self::starts))
            }
            Self::Repetition(repetition) => {
                let once = repetition.item.starts();
                Starts {
                    shortest: once.shortest.saturating_mul(repetition.min),
                    ..once
                }
            }
            Self::Capture { item, .. } | Self::Written { item, .. } | Self::Atomic(item) => {
                item.starts()
            }
            Self::Concat(items) => items.iter().fold(empty, |before, item| {
                let item = item.starts();
                Starts {
                    bytes: if before.shortest > 0 {
                        before.bytes
                    } else {
                        before.bytes.with(&item.bytes)
                    },
                    shortest: before.shortest.saturating_add(item.shortest),
                }
            }),
            Self::Alternation(branches) => branches
                .iter()
                .map(Self::starts)
                .reduce(Starts::or)
                .unwrap_or(empty),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Starts {
    pub(crate) bytes: ByteSet,
    shortest: u32,
}

impl Starts {
    fn or(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.with(&other.bytes),
            shortest: self.shortest.min(other.shortest),
        }
    }
}

#[derive(Clone, Copy)]
struct Following {
    consumes: bool,
    may_take_a_newline: bool,
    may_assert_the_place: bool,
}

impl Following {
    const NOTHING: Self = Self {
        consumes: false,
        may_take_a_newline: false,
        may_assert_the_place: false,
    };

    const fn then(self, following: Self) -> Self {
        if self.consumes {
            return self;
        }
        Self {
            consumes: following.consumes,
            may_take_a_newline: self.may_take_a_newline || following.may_take_a_newline,
            may_assert_the_place: self.may_assert_the_place || following.may_assert_the_place,
        }
    }

    const fn or(self, other: Self) -> Self {
        Self {
            consumes: self.consumes && other.consumes,
            may_take_a_newline: self.may_take_a_newline || other.may_take_a_newline,
            may_assert_the_place: self.may_assert_the_place || other.may_assert_the_place,
        }
    }
}

fn assertion_hir(assertion: Assertion, following: Following) -> Result<Hir, NeedsBacktracking> {
    Ok(match assertion {
        Assertion::SubjectStart => Hir::look(Look::Start),
        Assertion::SubjectEnd => Hir::look(Look::End),
        Assertion::SubjectEndOrBeforeFinalNewline => {
            if following.may_take_a_newline || following.may_assert_the_place {
                return Err(NeedsBacktracking::WhatFollowsTheEndBeforeAFinalNewline);
            }
            Hir::alternation(vec![
                Hir::look(Look::End),
                Hir::concat(vec![Hir::literal(vec![NEWLINE]), Hir::look(Look::End)]),
            ])
        }
        Assertion::LineStartNotAtSubjectEnd => {
            if !following.consumes {
                return Err(NeedsBacktracking::LineStartThatMayBeTheSubjectEnd);
            }
            Hir::look(Look::StartLF)
        }
        Assertion::LineEnd => Hir::look(Look::EndLF),
        Assertion::WordBoundary => Hir::look(Look::WordAscii),
        Assertion::NotWordBoundary => Hir::look(Look::WordAsciiNegate),
        Assertion::NotWhereTheMatchStarted
        | Assertion::NotWhereTheSearchStarted
        | Assertion::WhereTheSearchStarted => {
            return Err(NeedsBacktracking::PlaceOfTheSearch);
        }
    })
}

#[must_use]
pub fn byte_set_hir(set: &ByteSet) -> Hir {
    let members: Vec<u8> = (0..=u8::MAX).filter(|byte| set.contains(*byte)).collect();
    if let [only] = members.as_slice() {
        return Hir::literal(vec![*only]);
    }
    let mut ranges = Vec::new();
    let mut start: Option<u8> = None;
    for byte in 0..=u8::MAX {
        match (set.contains(byte), start) {
            (true, None) => start = Some(byte),
            (false, Some(low)) => {
                ranges.push(ClassBytesRange::new(low, byte.saturating_sub(1)));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(low) = start {
        ranges.push(ClassBytesRange::new(low, u8::MAX));
    }
    Hir::class(Class::Bytes(ClassBytes::new(ranges)))
}
