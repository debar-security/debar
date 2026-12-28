use crate::expression_tree::{CaseFolding, ExpressionTree};
use crate::model::ByteSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrittenForm {
    PlainGroup,
    ScriptRun,
    Verb,
    Shorthand(Shorthand),
    Property(WrittenProperty),
    RunsThatGiveBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shorthand {
    Digit,
    NotDigit,
    Space,
    NotSpace,
    Word,
    NotWord,
    NotTheNewline,
    AnyByte,
    LineBreak,
    CharacterCluster,
    HorizontalSpace,
    NotHorizontalSpace,
    VerticalSpace,
    NotVerticalSpace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenProperty {
    pub family: PropertyFamily,
    pub value: u16,
    pub negated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyFamily {
    General,
    Particular,
    Script,
    CasedLetters,
    LettersAndNumbers,
    Spaces,
    Words,
    YesOrNo,
    ClassOfSeveral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Character {
    Literal,
    Class,
    Shorthand(Shorthand),
    Property(WrittenProperty),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OneCharacter {
    pub(crate) written: Character,
    pub(crate) bytes: ByteSet,
}

impl OneCharacter {
    pub(crate) fn of(tree: &ExpressionTree) -> Option<Self> {
        let of_bytes = |bytes: &ByteSet| Self {
            written: if is_one_letter_or_byte(bytes) {
                Character::Literal
            } else {
                Character::Class
            },
            bytes: *bytes,
        };
        match tree {
            ExpressionTree::Byte(bytes) => Some(of_bytes(bytes)),
            ExpressionTree::LineBreakOr(bytes) => Some(Self {
                written: Character::Shorthand(Shorthand::LineBreak),
                bytes: *bytes,
            }),
            ExpressionTree::Written { form, item } => {
                let one = Self::of(item)?;
                let written = match form {
                    WrittenForm::Shorthand(shorthand) => Character::Shorthand(*shorthand),
                    WrittenForm::Property(property) => Character::Property(*property),
                    WrittenForm::PlainGroup
                    | WrittenForm::ScriptRun
                    | WrittenForm::Verb
                    | WrittenForm::RunsThatGiveBack => return None,
                };
                Some(Self { written, ..one })
            }
            ExpressionTree::Empty
            | ExpressionTree::Concat(_)
            | ExpressionTree::Alternation(_)
            | ExpressionTree::Repetition(_)
            | ExpressionTree::Capture { .. }
            | ExpressionTree::Backreference { .. }
            | ExpressionTree::BackreferenceToTheFirstCaptured { .. }
            | ExpressionTree::Call { .. }
            | ExpressionTree::MatchStart
            | ExpressionTree::Assertion(_)
            | ExpressionTree::Lookaround { .. }
            | ExpressionTree::Atomic(_)
            | ExpressionTree::Defined(_)
            | ExpressionTree::Conditional(_) => None,
        }
    }
}

fn is_one_letter_or_byte(bytes: &ByteSet) -> bool {
    let mut members = (0..=u8::MAX).filter(|byte| bytes.contains(*byte));
    match (members.next(), members.next(), members.next()) {
        (Some(_), None, _) => true,
        (Some(byte), Some(other), None) => {
            CaseFolding::LatinOneLetters.other_case(byte) == Some(other)
        }
        _ => false,
    }
}
