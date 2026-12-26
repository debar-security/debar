use debar_image::{Assertion, ByteSet, ExpressionTree, LookDirection};

use crate::regular_expression_classes::{ByteClass, word_bytes};
use crate::regular_expression_options::Options;

#[must_use]
pub fn byte_set(class: &ByteClass) -> ByteSet {
    ByteSet::of((0..=u8::MAX).filter(|byte| class.contains(*byte)))
}

#[must_use]
pub const fn start_of_line(options: Options) -> Assertion {
    if options.multiline {
        Assertion::LineStartNotAtSubjectEnd
    } else {
        Assertion::SubjectStart
    }
}

#[must_use]
pub const fn end_of_line(options: Options, dollar_end_only: bool) -> Assertion {
    if options.multiline {
        Assertion::LineEnd
    } else if dollar_end_only {
        Assertion::SubjectEnd
    } else {
        Assertion::SubjectEndOrBeforeFinalNewline
    }
}

#[must_use]
pub fn word_byte(direction: LookDirection) -> ExpressionTree {
    ExpressionTree::Lookaround {
        direction,
        negated: false,
        item: Box::new(ExpressionTree::Byte(byte_set(&word_bytes()))),
    }
}
