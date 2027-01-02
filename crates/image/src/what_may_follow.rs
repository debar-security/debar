use crate::expression_tree::{Assertion, ExpressionTree, Greed, LookDirection};
use crate::model::ByteSet;

const NEWLINE: u8 = b'\n';
const CARRIAGE_RETURN: u8 = b'\r';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhatFollows {
    SureToMatch,
    OnlyBefore(ByteSet),
}

impl WhatFollows {
    pub(crate) fn anything() -> Self {
        Self::OnlyBefore(ByteSet::of(0..=u8::MAX))
    }

    fn next_bytes(self) -> ByteSet {
        match self {
            Self::SureToMatch => ByteSet::of(0..=u8::MAX),
            Self::OnlyBefore(bytes) => bytes,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::OnlyBefore(bytes), Self::OnlyBefore(others)) => {
                Self::OnlyBefore(bytes.with(&others))
            }
            (Self::SureToMatch, _) | (_, Self::SureToMatch) => Self::SureToMatch,
        }
    }

    fn whichever_of(self, other: Self) -> Self {
        match (self, other) {
            (Self::SureToMatch, Self::SureToMatch) => Self::SureToMatch,
            _ => Self::OnlyBefore(self.next_bytes().with(&other.next_bytes())),
        }
    }

    fn if_next_is_in(self, allowed: &ByteSet) -> Self {
        Self::OnlyBefore(self.next_bytes().shared_with(allowed))
    }

    pub(crate) fn behind(self, item: &ExpressionTree) -> Self {
        match item {
            ExpressionTree::Empty | ExpressionTree::Defined(_) | ExpressionTree::MatchStart => self,
            ExpressionTree::Byte(set) => Self::OnlyBefore(*set),
            ExpressionTree::LineBreakOr(set) => {
                Self::OnlyBefore(set.with(&ByteSet::of([CARRIAGE_RETURN])))
            }
            ExpressionTree::Concat(items) => items.iter().rev().fold(self, Self::behind),
            ExpressionTree::Alternation(branches) => branches
                .iter()
                .map(|branch| self.behind(branch))
                .reduce(Self::or)
                .unwrap_or(self),
            ExpressionTree::Repetition(repetition) => {
                let once = self.behind(&repetition.item);
                match (repetition.min, repetition.max) {
                    (_, Some(0)) => self,
                    (0, _) => once.or(self),
                    _ => once,
                }
            }
            ExpressionTree::Capture { item, .. }
            | ExpressionTree::Written { item, .. }
            | ExpressionTree::Atomic(item) => self.behind(item),
            ExpressionTree::Backreference { .. }
            | ExpressionTree::BackreferenceToTheFirstCaptured { .. }
            | ExpressionTree::Call { .. } => Self::anything(),
            ExpressionTree::Conditional(conditional) => {
                let yes = self.behind(&conditional.yes);
                let no = conditional.no.as_ref().map_or(self, |no| self.behind(no));
                yes.whichever_of(no)
            }
            ExpressionTree::Assertion(assertion) => match assertion {
                Assertion::SubjectEnd => self.if_next_is_in(&ByteSet::of([])),
                Assertion::SubjectEndOrBeforeFinalNewline | Assertion::LineEnd => {
                    self.if_next_is_in(&ByteSet::of([NEWLINE]))
                }
                Assertion::SubjectStart
                | Assertion::LineStartNotAtSubjectEnd
                | Assertion::WordBoundary
                | Assertion::NotWordBoundary
                | Assertion::NotWhereTheMatchStarted
                | Assertion::NotWhereTheSearchStarted
                | Assertion::WhereTheSearchStarted => Self::OnlyBefore(self.next_bytes()),
            },
            ExpressionTree::Lookaround {
                direction: LookDirection::Ahead,
                negated: false,
                item,
            } => self.if_next_is_in(&Self::SureToMatch.behind(item).next_bytes()),
            ExpressionTree::Lookaround { .. } => Self::OnlyBefore(self.next_bytes()),
        }
    }

    pub(crate) fn matches_only_behind_the_longest_run(
        self,
        repeated: &ByteSet,
        greed: Greed,
    ) -> bool {
        match self {
            Self::SureToMatch => greed == Greed::Greedy,
            Self::OnlyBefore(bytes) => bytes.shared_with(repeated) == ByteSet::of([]),
        }
    }
}

pub(crate) struct AroundCopies {
    pub(crate) an_earlier_copy_that_must_match: WhatFollows,
    pub(crate) the_last_copy_that_must_match: WhatFollows,
    pub(crate) a_copy_with_another_behind_it: WhatFollows,
}

impl WhatFollows {
    pub(crate) fn around_copies(
        self,
        item: &ExpressionTree,
        more_may_follow: bool,
    ) -> AroundCopies {
        let another = self.or(self.behind(item));
        let last = if more_may_follow { another } else { self };
        AroundCopies {
            an_earlier_copy_that_must_match: last.behind(item),
            the_last_copy_that_must_match: last,
            a_copy_with_another_behind_it: another,
        }
    }
}
