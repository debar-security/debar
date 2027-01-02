use debar_image::{Assertion, ByteSet, ExpressionTree, LookDirection};

use crate::regular_expression_classes::{ByteClass, word_bytes};

const NEWLINE: u8 = b'\n';

pub struct ZeroWidth {
    pub newline: u8,
    pub multiline: bool,
    pub dollar_end_only: bool,
    pub words: ByteClass,
}

#[must_use]
pub fn byte_set(class: &ByteClass) -> ByteSet {
    ByteSet::of((0..=u8::MAX).filter(|byte| class.contains(*byte)))
}

fn look(direction: LookDirection, negated: bool, item: ExpressionTree) -> ExpressionTree {
    ExpressionTree::Lookaround {
        direction,
        negated,
        item: Box::new(item),
    }
}

const fn assertion(assertion: Assertion) -> ExpressionTree {
    ExpressionTree::Assertion(assertion)
}

#[must_use]
pub const fn subject_start() -> ExpressionTree {
    assertion(Assertion::SubjectStart)
}

#[must_use]
pub const fn subject_end() -> ExpressionTree {
    assertion(Assertion::SubjectEnd)
}

impl ZeroWidth {
    fn newline_byte(&self) -> ExpressionTree {
        ExpressionTree::literal(&[self.newline])
    }

    #[must_use]
    pub fn start_of_line(&self) -> ExpressionTree {
        if !self.multiline {
            return assertion(Assertion::SubjectStart);
        }
        if self.newline == NEWLINE {
            return assertion(Assertion::LineStartNotAtSubjectEnd);
        }
        look(
            LookDirection::Ahead,
            false,
            ExpressionTree::Alternation(vec![
                assertion(Assertion::SubjectStart),
                ExpressionTree::Concat(vec![
                    look(LookDirection::Behind, false, self.newline_byte()),
                    look(LookDirection::Ahead, true, assertion(Assertion::SubjectEnd)),
                ]),
            ]),
        )
    }

    #[must_use]
    pub fn end_of_line(&self) -> ExpressionTree {
        if self.multiline {
            if self.newline == NEWLINE {
                return assertion(Assertion::LineEnd);
            }
            return look(
                LookDirection::Ahead,
                false,
                ExpressionTree::Alternation(vec![
                    assertion(Assertion::SubjectEnd),
                    self.newline_byte(),
                ]),
            );
        }
        if self.dollar_end_only {
            return assertion(Assertion::SubjectEnd);
        }
        self.subject_end_or_before_final_newline()
    }

    #[must_use]
    pub fn subject_end_or_before_final_newline(&self) -> ExpressionTree {
        if self.newline == NEWLINE {
            return assertion(Assertion::SubjectEndOrBeforeFinalNewline);
        }
        look(
            LookDirection::Ahead,
            false,
            ExpressionTree::Alternation(vec![
                assertion(Assertion::SubjectEnd),
                ExpressionTree::Concat(vec![self.newline_byte(), assertion(Assertion::SubjectEnd)]),
            ]),
        )
    }

    fn word_byte(&self) -> ExpressionTree {
        ExpressionTree::Byte(byte_set(&self.words))
    }

    fn word_before(&self, negated: bool) -> ExpressionTree {
        look(LookDirection::Behind, negated, self.word_byte())
    }

    #[must_use]
    pub fn word_ahead(&self) -> ExpressionTree {
        look(LookDirection::Ahead, false, self.word_byte())
    }

    #[must_use]
    pub fn word_behind(&self) -> ExpressionTree {
        self.word_before(false)
    }

    #[must_use]
    pub fn word_boundary(&self, holds_between_words: bool) -> ExpressionTree {
        if self.words == word_bytes() {
            return assertion(if holds_between_words {
                Assertion::WordBoundary
            } else {
                Assertion::NotWordBoundary
            });
        }
        look(
            LookDirection::Ahead,
            false,
            ExpressionTree::Alternation(vec![
                ExpressionTree::Concat(vec![
                    self.word_before(false),
                    look(LookDirection::Ahead, holds_between_words, self.word_byte()),
                ]),
                ExpressionTree::Concat(vec![
                    self.word_before(true),
                    look(LookDirection::Ahead, !holds_between_words, self.word_byte()),
                ]),
            ]),
        )
    }
}
