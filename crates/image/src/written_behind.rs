use std::collections::BTreeMap;

use crate::expression_tree::{Assertion, ExpressionTree, Greed, TreeRepetition};
use crate::model::ByteSet;
use crate::written_forms::{
    Character, OneCharacter, PropertyFamily, Shorthand, WrittenForm, WrittenProperty,
};

const VERTICAL_SPACE: [u8; 5] = [b'\n', 0x0b, 0x0c, b'\r', 0x85];
const MOST_PROPERTIES: usize = 4;
const COPIES_TOLD_APART: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShorthandSet(u16);

impl ShorthandSet {
    const NONE: Self = Self(0);

    const fn of(shorthands: &[Shorthand]) -> Self {
        let mut set = 0;
        let mut rest = shorthands;
        while let [first, others @ ..] = rest {
            set |= Self::bit_of(*first);
            rest = others;
        }
        Self(set)
    }

    const fn bit_of(shorthand: Shorthand) -> u16 {
        1 << match shorthand {
            Shorthand::Digit => 0,
            Shorthand::NotDigit => 1,
            Shorthand::Space => 2,
            Shorthand::NotSpace => 3,
            Shorthand::Word => 4,
            Shorthand::NotWord => 5,
            Shorthand::NotTheNewline => 6,
            Shorthand::AnyByte => 7,
            Shorthand::LineBreak => 8,
            Shorthand::CharacterCluster => 9,
            Shorthand::HorizontalSpace => 10,
            Shorthand::NotHorizontalSpace => 11,
            Shorthand::VerticalSpace => 12,
            Shorthand::NotVerticalSpace => 13,
        }
    }

    const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn has_one_of(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    const fn are_all_among(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }
}

const NOT_COMPARED_WITH_A_LITERAL: ShorthandSet = ShorthandSet::of(&[
    Shorthand::NotTheNewline,
    Shorthand::AnyByte,
    Shorthand::CharacterCluster,
]);
const COMPARED_WITH_A_CLASS: ShorthandSet = ShorthandSet::of(&[
    Shorthand::Digit,
    Shorthand::NotDigit,
    Shorthand::Space,
    Shorthand::NotSpace,
    Shorthand::Word,
    Shorthand::NotWord,
]);
const APART_FROM_THE_END_OF_A_LINE: ShorthandSet =
    ShorthandSet::of(&[Shorthand::Digit, Shorthand::NotSpace, Shorthand::Word]);

const fn taken_for_apart_from(shorthand: Shorthand) -> ShorthandSet {
    use Shorthand::{
        AnyByte, CharacterCluster, Digit, HorizontalSpace, LineBreak, NotDigit, NotHorizontalSpace,
        NotSpace, NotTheNewline, NotVerticalSpace, NotWord, Space, VerticalSpace, Word,
    };
    match shorthand {
        Digit => ShorthandSet::of(&[
            NotDigit,
            Space,
            NotWord,
            LineBreak,
            HorizontalSpace,
            VerticalSpace,
        ]),
        NotDigit => ShorthandSet::of(&[Digit]),
        Space => ShorthandSet::of(&[Digit, NotSpace, Word]),
        NotSpace => ShorthandSet::of(&[Space, LineBreak, HorizontalSpace, VerticalSpace]),
        Word => ShorthandSet::of(&[Space, NotWord, LineBreak, HorizontalSpace, VerticalSpace]),
        NotWord => ShorthandSet::of(&[Digit, Word]),
        NotTheNewline => ShorthandSet::of(&[LineBreak]),
        AnyByte | CharacterCluster => ShorthandSet::NONE,
        LineBreak => ShorthandSet::of(&[Digit, Space, Word, NotTheNewline, HorizontalSpace]),
        HorizontalSpace => ShorthandSet::of(&[
            Digit,
            NotSpace,
            Word,
            LineBreak,
            NotHorizontalSpace,
            VerticalSpace,
        ]),
        NotHorizontalSpace => ShorthandSet::of(&[HorizontalSpace]),
        VerticalSpace => {
            ShorthandSet::of(&[Digit, NotSpace, Word, HorizontalSpace, NotVerticalSpace])
        }
        NotVerticalSpace => ShorthandSet::of(&[LineBreak, VerticalSpace]),
    }
}

impl WrittenProperty {
    fn is_taken_for_apart_from(self, bytes: &ByteSet, next: Self, next_bytes: &ByteSet) -> bool {
        use PropertyFamily::{
            CasedLetters, ClassOfSeveral, General, LettersAndNumbers, Particular, Script, Spaces,
            Words, YesOrNo,
        };
        let same_side = self.negated == next.negated;
        match (self.family, next.family) {
            (General, General) | (Particular, Particular) | (Script, Script) => {
                (self.value == next.value) != same_side
            }
            (CasedLetters | LettersAndNumbers, CasedLetters | LettersAndNumbers)
            | (Spaces, Spaces)
            | (Words, Words) => !same_side,
            (CasedLetters | LettersAndNumbers | Words, Spaces)
            | (Spaces, CasedLetters | LettersAndNumbers | Words) => !self.negated && !next.negated,
            (General | Particular | LettersAndNumbers | Spaces | Words, General | Particular)
            | (General | Particular, LettersAndNumbers | Spaces | Words) => {
                bytes.has_nothing_in_common_with(next_bytes)
            }
            (CasedLetters, General | Particular | Words | Script | YesOrNo | ClassOfSeveral)
            | (
                LettersAndNumbers | General | Particular | Spaces,
                Script | YesOrNo | ClassOfSeveral,
            )
            | (General | Particular, CasedLetters)
            | (LettersAndNumbers, Words)
            | (Words, CasedLetters | LettersAndNumbers | Script | YesOrNo | ClassOfSeveral)
            | (
                Script,
                General | Particular | CasedLetters | LettersAndNumbers | Spaces | Words | YesOrNo
                | ClassOfSeveral,
            )
            | (YesOrNo | ClassOfSeveral, _) => false,
        }
    }
}

#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrittenBehind {
    all: ByteSet,
    literals_and_classes: ByteSet,
    has_a_literal: bool,
    has_a_class: bool,
    shorthands: ShorthandSet,
    properties: [Option<(WrittenProperty, ByteSet)>; MOST_PROPERTIES],
    end_of_the_text: bool,
    end_of_a_line: bool,
    nothing_to_compare_with: bool,
    end_of_a_group: bool,
    end_of_an_atomic_group: bool,
}

impl WrittenBehind {
    const NO_BYTES: ByteSet = ByteSet([0; 32]);
    const NOTHING: Self = Self {
        all: Self::NO_BYTES,
        literals_and_classes: Self::NO_BYTES,
        has_a_literal: false,
        has_a_class: false,
        shorthands: ShorthandSet::NONE,
        properties: [None; MOST_PROPERTIES],
        end_of_the_text: false,
        end_of_a_line: false,
        nothing_to_compare_with: false,
        end_of_a_group: false,
        end_of_an_atomic_group: false,
    };
    pub(crate) const NOTHING_TO_COMPARE_WITH: Self = Self {
        nothing_to_compare_with: true,
        ..Self::NOTHING
    };
    pub(crate) const END_OF_THE_EXPRESSION: Self = Self {
        end_of_a_group: true,
        ..Self::NOTHING
    };
    pub(crate) const END_OF_AN_ATOMIC_GROUP: Self = Self {
        end_of_an_atomic_group: true,
        ..Self::END_OF_THE_EXPRESSION
    };

    fn only(one: &OneCharacter) -> Self {
        let bytes = match one.written {
            Character::Shorthand(Shorthand::LineBreak) => ByteSet::of(VERTICAL_SPACE),
            Character::Literal
            | Character::Class
            | Character::Shorthand(_)
            | Character::Property(_) => one.bytes,
        };
        let found = Self {
            all: bytes,
            ..Self::NOTHING
        };
        match one.written {
            Character::Literal => Self {
                literals_and_classes: bytes,
                has_a_literal: true,
                ..found
            },
            Character::Class => Self {
                literals_and_classes: bytes,
                has_a_class: true,
                ..found
            },
            Character::Shorthand(shorthand) => Self {
                shorthands: ShorthandSet::of(&[shorthand]),
                ..found
            },
            Character::Property(property) => {
                let mut properties = [None; MOST_PROPERTIES];
                if let Some(first) = properties.first_mut() {
                    *first = Some((property, bytes));
                }
                Self {
                    properties,
                    ..found
                }
            }
        }
    }

    pub(crate) fn or(mut self, other: Self) -> Self {
        for property in other.properties.into_iter().flatten() {
            if self.properties.contains(&Some(property)) {
                continue;
            }
            match self.properties.iter_mut().find(|place| place.is_none()) {
                Some(place) => *place = Some(property),
                None => self.nothing_to_compare_with = true,
            }
        }
        Self {
            all: self.all.with(&other.all),
            literals_and_classes: self.literals_and_classes.with(&other.literals_and_classes),
            has_a_literal: self.has_a_literal || other.has_a_literal,
            has_a_class: self.has_a_class || other.has_a_class,
            shorthands: self.shorthands.with(other.shorthands),
            properties: self.properties,
            end_of_the_text: self.end_of_the_text || other.end_of_the_text,
            end_of_a_line: self.end_of_a_line || other.end_of_a_line,
            nothing_to_compare_with: self.nothing_to_compare_with || other.nothing_to_compare_with,
            end_of_a_group: self.end_of_a_group || other.end_of_a_group,
            end_of_an_atomic_group: self.end_of_an_atomic_group || other.end_of_an_atomic_group,
        }
    }

    pub(crate) const fn past_the_end_of_a_group(self) -> Self {
        Self {
            end_of_a_group: true,
            ..self
        }
    }

    const fn read_afresh(self) -> Self {
        Self {
            end_of_an_atomic_group: false,
            ..self
        }
    }

    const fn read_from_within_a_group(self) -> Self {
        Self {
            nothing_to_compare_with: self.nothing_to_compare_with || self.end_of_an_atomic_group,
            end_of_an_atomic_group: false,
            ..self
        }
    }

    pub(crate) fn is_taken_for_apart_from(&self, repeated: &OneCharacter, greed: Greed) -> bool {
        if self.nothing_to_compare_with || (self.end_of_a_group && greed != Greed::Greedy) {
            return false;
        }
        let mut properties = self.properties.iter().flatten();
        let has_a_property = self.properties.iter().any(Option::is_some);
        match repeated.written {
            Character::Literal => {
                !self.shorthands.has_one_of(NOT_COMPARED_WITH_A_LITERAL)
                    && properties.all(|(property, _)| property.family != PropertyFamily::YesOrNo)
                    && repeated.bytes.has_nothing_in_common_with(&self.all)
            }
            Character::Class => {
                self.shorthands.are_all_among(COMPARED_WITH_A_CLASS)
                    && !has_a_property
                    && !self.end_of_the_text
                    && !self.end_of_a_line
                    && repeated.bytes.has_nothing_in_common_with(&self.all)
            }
            Character::Shorthand(shorthand) => {
                let own = ShorthandSet::of(&[shorthand]);
                let bytes = match shorthand {
                    Shorthand::LineBreak => ByteSet::of(VERTICAL_SPACE),
                    _ => repeated.bytes,
                };
                !has_a_property
                    && self
                        .shorthands
                        .are_all_among(taken_for_apart_from(shorthand))
                    && (!self.has_a_literal || !own.has_one_of(NOT_COMPARED_WITH_A_LITERAL))
                    && (!self.has_a_class || own.has_one_of(COMPARED_WITH_A_CLASS))
                    && bytes.has_nothing_in_common_with(&self.literals_and_classes)
                    && (!self.end_of_a_line || own.has_one_of(APART_FROM_THE_END_OF_A_LINE))
            }
            Character::Property(property) => {
                self.shorthands == ShorthandSet::NONE
                    && !self.has_a_class
                    && !self.end_of_a_line
                    && (!self.has_a_literal
                        || (property.family != PropertyFamily::YesOrNo
                            && repeated
                                .bytes
                                .has_nothing_in_common_with(&self.literals_and_classes)))
                    && properties.all(|(next, bytes)| {
                        property.is_taken_for_apart_from(&repeated.bytes, *next, bytes)
                    })
            }
        }
    }
}

#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WaysThrough {
    straight: bool,
    past_what_may_be_left_out: bool,
    out_of_a_group_read_afresh: bool,
    out_of_the_group_entered: bool,
}

impl WaysThrough {
    const NONE: Self = Self {
        straight: false,
        past_what_may_be_left_out: false,
        out_of_a_group_read_afresh: false,
        out_of_the_group_entered: false,
    };

    const fn or(self, other: Self) -> Self {
        Self {
            straight: self.straight || other.straight,
            past_what_may_be_left_out: self.past_what_may_be_left_out
                || other.past_what_may_be_left_out,
            out_of_a_group_read_afresh: self.out_of_a_group_read_afresh
                || other.out_of_a_group_read_afresh,
            out_of_the_group_entered: self.out_of_the_group_entered
                || other.out_of_the_group_entered,
        }
    }

    const fn some(self) -> bool {
        self.straight
            || self.past_what_may_be_left_out
            || self.out_of_a_group_read_afresh
            || self.out_of_the_group_entered
    }

    const fn then(self, next: Self) -> Self {
        let crossed = self.out_of_a_group_read_afresh || self.out_of_the_group_entered;
        Self {
            straight: self.straight && next.straight,
            past_what_may_be_left_out: (self.straight && next.past_what_may_be_left_out)
                || (self.past_what_may_be_left_out
                    && (next.straight || next.past_what_may_be_left_out)),
            out_of_a_group_read_afresh: (self.some() && next.out_of_a_group_read_afresh)
                || (crossed && next.past_what_may_be_left_out)
                || (self.out_of_a_group_read_afresh && next.straight),
            out_of_the_group_entered: (self.some() && next.out_of_the_group_entered)
                || (self.out_of_the_group_entered && next.straight),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Reading {
    first: WrittenBehind,
    ways_through: WaysThrough,
    may_be_empty: bool,
}

impl Reading {
    const STRAIGHT_THROUGH: Self = Self {
        first: WrittenBehind::NOTHING,
        ways_through: WaysThrough {
            straight: true,
            ..WaysThrough::NONE
        },
        may_be_empty: true,
    };
    const LEFT_OUT: Self = Self {
        first: WrittenBehind::NOTHING,
        ways_through: WaysThrough {
            past_what_may_be_left_out: true,
            ..WaysThrough::NONE
        },
        may_be_empty: true,
    };

    const fn of(first: WrittenBehind, may_be_empty: bool) -> Self {
        Self {
            first,
            ways_through: WaysThrough::NONE,
            may_be_empty,
        }
    }

    const fn not_compared(may_be_empty: bool) -> Self {
        Self::of(WrittenBehind::NOTHING_TO_COMPARE_WITH, may_be_empty)
    }

    fn or(self, other: Self) -> Self {
        Self {
            first: self.first.or(other.first),
            ways_through: self.ways_through.or(other.ways_through),
            may_be_empty: self.may_be_empty || other.may_be_empty,
        }
    }

    fn before(self, behind: WrittenBehind) -> WrittenBehind {
        let ways = self.ways_through;
        let mut found = self.first;
        if ways.straight {
            found = found.or(behind);
        }
        if ways.past_what_may_be_left_out {
            found = found.or(behind.read_afresh());
        }
        if ways.out_of_a_group_read_afresh {
            found = found.or(behind.read_afresh().past_the_end_of_a_group());
        }
        if ways.out_of_the_group_entered {
            found = found.or(behind.read_from_within_a_group().past_the_end_of_a_group());
        }
        found
    }

    fn then(self, next: Self) -> Self {
        Self {
            first: self.before(next.first),
            ways_through: self.ways_through.then(next.ways_through),
            may_be_empty: self.may_be_empty && next.may_be_empty,
        }
    }

    const fn as_a_branch(self, is_the_last: bool) -> Self {
        let ways = self.ways_through;
        Self {
            ways_through: WaysThrough {
                straight: false,
                past_what_may_be_left_out: false,
                out_of_a_group_read_afresh: ways.past_what_may_be_left_out
                    || ways.out_of_a_group_read_afresh
                    || (ways.straight && !is_the_last),
                out_of_the_group_entered: ways.out_of_the_group_entered
                    || (ways.straight && is_the_last),
            },
            ..self
        }
    }

    fn with_an_end_not_read_past(self) -> Self {
        if self.ways_through.some() {
            Self::of(
                self.first.or(WrittenBehind::NOTHING_TO_COMPARE_WITH),
                self.may_be_empty,
            )
        } else {
            self
        }
    }

    fn as_an_atomic_group(self) -> Self {
        Self::of(
            self.before(WrittenBehind::END_OF_AN_ATOMIC_GROUP),
            self.may_be_empty,
        )
    }

    fn copies(self, copies: usize, last: Self) -> Self {
        (0..copies.min(COPIES_TOLD_APART)).fold(last, |behind, _| self.then(behind))
    }

    fn copies_that_may_be_left_out(self, copies: usize) -> Self {
        (0..copies.min(COPIES_TOLD_APART)).fold(Self::STRAIGHT_THROUGH, |behind, _| {
            Self::LEFT_OUT.or(self.then(behind))
        })
    }
}

pub(crate) struct WrittenAroundCopies {
    behind_one_that_must_match: [WrittenBehind; COPIES_TOLD_APART],
    behind_one_that_may_be_left_out: [WrittenBehind; COPIES_TOLD_APART],
}

impl WrittenAroundCopies {
    fn among(ends: &[WrittenBehind; COPIES_TOLD_APART], still_to_come: u32) -> WrittenBehind {
        let place = usize::try_from(still_to_come).unwrap_or(usize::MAX);
        ends.get(place)
            .or(ends.last())
            .copied()
            .unwrap_or(WrittenBehind::NOTHING_TO_COMPARE_WITH)
    }

    pub(crate) fn behind_one_that_must_match(&self, still_to_match: u32) -> WrittenBehind {
        Self::among(&self.behind_one_that_must_match, still_to_match)
    }

    pub(crate) fn behind_one_that_may_be_left_out(&self, still_allowed: u32) -> WrittenBehind {
        Self::among(&self.behind_one_that_may_be_left_out, still_allowed)
    }
}

pub(crate) struct WrittenExpression {
    has_a_call: bool,
    readings: BTreeMap<*const ExpressionTree, Reading>,
}

impl WrittenExpression {
    pub(crate) const fn new(has_a_call: bool) -> Self {
        Self {
            has_a_call,
            readings: BTreeMap::new(),
        }
    }

    pub(crate) fn before(&mut self, item: &ExpressionTree, behind: WrittenBehind) -> WrittenBehind {
        self.reading(item).before(behind)
    }

    pub(crate) const fn at_the_end_of_a_capture(&self, behind: WrittenBehind) -> WrittenBehind {
        if self.has_a_call {
            WrittenBehind::NOTHING_TO_COMPARE_WITH
        } else {
            behind.past_the_end_of_a_group()
        }
    }

    fn reading(&mut self, tree: &ExpressionTree) -> Reading {
        if let Some(one) = OneCharacter::of(tree) {
            return Reading::of(WrittenBehind::only(&one), false);
        }
        if let Some(known) = self.readings.get(&std::ptr::from_ref(tree)) {
            return *known;
        }
        let reading = self.read(tree);
        self.readings.insert(std::ptr::from_ref(tree), reading);
        reading
    }

    fn read(&mut self, tree: &ExpressionTree) -> Reading {
        match tree {
            ExpressionTree::Empty => Reading::STRAIGHT_THROUGH,
            ExpressionTree::Byte(_)
            | ExpressionTree::LineBreakOr(_)
            | ExpressionTree::Backreference { .. }
            | ExpressionTree::BackreferenceToTheFirstCaptured { .. }
            | ExpressionTree::Call { .. }
            | ExpressionTree::MatchStart
            | ExpressionTree::Lookaround { .. }
            | ExpressionTree::Defined(_)
            | ExpressionTree::Conditional(_) => Reading::not_compared(true),
            ExpressionTree::Assertion(assertion) => match assertion {
                Assertion::NotWhereTheMatchStarted | Assertion::NotWhereTheSearchStarted => {
                    Reading::STRAIGHT_THROUGH
                }
                Assertion::SubjectEnd => Reading::of(
                    WrittenBehind {
                        end_of_the_text: true,
                        ..WrittenBehind::NOTHING
                    },
                    true,
                ),
                Assertion::SubjectEndOrBeforeFinalNewline | Assertion::LineEnd => Reading::of(
                    WrittenBehind {
                        all: ByteSet::of(VERTICAL_SPACE),
                        end_of_a_line: true,
                        ..WrittenBehind::NOTHING
                    },
                    true,
                ),
                Assertion::SubjectStart
                | Assertion::LineStartNotAtSubjectEnd
                | Assertion::WordBoundary
                | Assertion::NotWordBoundary
                | Assertion::WhereTheSearchStarted => Reading::not_compared(true),
            },
            ExpressionTree::Concat(items) => items
                .iter()
                .fold(Reading::STRAIGHT_THROUGH, |reading, item| {
                    reading.then(self.reading(item))
                }),
            ExpressionTree::Written { form, item } => match form {
                WrittenForm::PlainGroup => self.group(item),
                WrittenForm::RunsThatGiveBack => self.reading(item),
                WrittenForm::ScriptRun
                | WrittenForm::Verb
                | WrittenForm::Shorthand(_)
                | WrittenForm::Property(_) => Reading::not_compared(true),
            },
            ExpressionTree::Alternation(_) => self.group(tree),
            ExpressionTree::Capture { item, .. } => {
                let group = self.group(item);
                if self.has_a_call {
                    group.with_an_end_not_read_past()
                } else {
                    group
                }
            }
            ExpressionTree::Atomic(item) => self.group(item).as_an_atomic_group(),
            ExpressionTree::Repetition(repetition) => self.repetition(repetition),
        }
    }

    fn group(&mut self, item: &ExpressionTree) -> Reading {
        let branches = match item {
            ExpressionTree::Alternation(branches) => branches.as_slice(),
            _ => std::slice::from_ref(item),
        };
        let Some((last, others)) = branches.split_last() else {
            return Reading::STRAIGHT_THROUGH.as_a_branch(true);
        };
        let last = self.reading(last).as_a_branch(true);
        others.iter().fold(last, |group, branch| {
            group.or(self.reading(branch).as_a_branch(false))
        })
    }

    fn repetition(&mut self, repetition: &TreeRepetition) -> Reading {
        let TreeRepetition {
            min,
            max,
            greed,
            item,
        } = repetition;
        let once = self.reading(item);
        if OneCharacter::of(item).is_some() {
            return if *min == 0 {
                Reading::STRAIGHT_THROUGH.or(once)
            } else {
                once
            };
        }
        let may_be_empty = *min == 0 || once.may_be_empty;
        if !is_a_group(item) || (max.is_none() && once.may_be_empty) {
            return Reading::not_compared(may_be_empty);
        }
        let must_match = usize::try_from(*min).unwrap_or(usize::MAX);
        let read = if let Some(max) = max {
            let left = usize::try_from(max.saturating_sub(*min)).unwrap_or(usize::MAX);
            once.copies(must_match, once.copies_that_may_be_left_out(left))
        } else {
            if *greed == Greed::Possessive && *min <= 1 {
                return Reading::not_compared(may_be_empty);
            }
            let turn = if *greed == Greed::Possessive {
                Reading::not_compared(false)
            } else {
                once.with_an_end_not_read_past()
            };
            if must_match == 0 {
                Reading::LEFT_OUT.or(turn)
            } else {
                once.copies(must_match.saturating_sub(1), turn)
            }
        };
        if *greed == Greed::Possessive {
            read.as_a_branch(true).as_an_atomic_group()
        } else {
            read
        }
    }

    pub(crate) fn around_copies(
        &mut self,
        repetition: &TreeRepetition,
        behind: WrittenBehind,
    ) -> WrittenAroundCopies {
        let TreeRepetition {
            min,
            max,
            greed,
            item,
        } = repetition;
        let once = self.reading(item);
        let is_possessive = *greed == Greed::Possessive;
        let mut behind_one_that_may_be_left_out =
            [WrittenBehind::NOTHING_TO_COMPARE_WITH; COPIES_TOLD_APART];
        let mut behind_one_that_must_match = behind_one_that_may_be_left_out;
        let Some(max) = max else {
            let turn_end = if is_possessive {
                behind.past_the_end_of_a_group()
            } else {
                WrittenBehind::NOTHING_TO_COMPARE_WITH
            };
            behind_one_that_may_be_left_out = [turn_end; COPIES_TOLD_APART];
            let mut next = if is_possessive {
                WrittenBehind::NOTHING_TO_COMPARE_WITH
            } else {
                once.with_an_end_not_read_past()
                    .before(WrittenBehind::NOTHING)
            };
            for (place, end) in behind_one_that_must_match.iter_mut().enumerate() {
                if place == 0 {
                    *end = turn_end;
                } else {
                    *end = next.past_the_end_of_a_group();
                    next = once.before(*end);
                }
            }
            return WrittenAroundCopies {
                behind_one_that_must_match,
                behind_one_that_may_be_left_out,
            };
        };
        for (left, end) in behind_one_that_may_be_left_out.iter_mut().enumerate() {
            *end = once
                .copies_that_may_be_left_out(left)
                .before(behind)
                .past_the_end_of_a_group();
        }
        let left = usize::try_from(max.saturating_sub(*min)).unwrap_or(usize::MAX);
        let past_all = once.copies_that_may_be_left_out(left);
        for (left, end) in behind_one_that_must_match.iter_mut().enumerate() {
            *end = once
                .copies(left, past_all)
                .before(behind)
                .past_the_end_of_a_group();
        }
        WrittenAroundCopies {
            behind_one_that_must_match,
            behind_one_that_may_be_left_out,
        }
    }
}

fn is_a_group(tree: &ExpressionTree) -> bool {
    match tree {
        ExpressionTree::Capture { .. } | ExpressionTree::Atomic(_) => true,
        ExpressionTree::Written { form, .. } => *form == WrittenForm::PlainGroup,
        ExpressionTree::Empty
        | ExpressionTree::Byte(_)
        | ExpressionTree::LineBreakOr(_)
        | ExpressionTree::Concat(_)
        | ExpressionTree::Alternation(_)
        | ExpressionTree::Repetition(_)
        | ExpressionTree::Backreference { .. }
        | ExpressionTree::BackreferenceToTheFirstCaptured { .. }
        | ExpressionTree::Call { .. }
        | ExpressionTree::MatchStart
        | ExpressionTree::Assertion(_)
        | ExpressionTree::Lookaround { .. }
        | ExpressionTree::Defined(_)
        | ExpressionTree::Conditional(_) => false,
    }
}
