use std::fmt;

use debar_image::{ExpressionForm, ExpressionMatches};

use crate::regular_expression_lookbehinds::{LONGEST_VARIABLE_LOOKBEHIND, check_lookbehinds};
use crate::regular_expression_numbers::{LARGEST_GROUP_NUMBER, LARGEST_REPETITION};
use crate::regular_expression_options::Options;
use crate::regular_expression_reader::{DEEPEST_NESTING, Reader};
use crate::regular_expression_settings::read_start;
use crate::regular_expression_translation::expression_tree;

#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExpressionFlags {
    pub caseless: bool,
    pub dot_all: bool,
    pub multiline: bool,
    pub extended: bool,
    pub ungreedy: bool,
    pub dollar_end_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedConstruct {
    Recursion,
    Conditional,
    MatchStartReset,
    ContinuationAnchor,
    ControlVerb,
    UnicodeText,
    NewlineOfSeveralBytes,
    NonAtomicAssertion,
    ScanOfCapturedText,
}

impl UnsupportedConstruct {
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Recursion => "a recursion or subroutine call",
            Self::Conditional => "a conditional group",
            Self::MatchStartReset => "a match start reset",
            Self::ContinuationAnchor => "a continuation anchor",
            Self::ControlVerb => "one of the control verbs COMMIT, PRUNE, SKIP, THEN and ACCEPT",
            Self::UnicodeText => "a reading of the text as Unicode characters, (*UTF)",
            Self::NewlineOfSeveralBytes => {
                "a newline of more than one byte, (*CRLF), (*ANYCRLF) or (*ANY)"
            }
            Self::NonAtomicAssertion => "a non-atomic assertion, (*napla:...) or (*naplb:...)",
            Self::ScanOfCapturedText => "a scan of captured text, (*scs:...)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedRegularExpression {
    UnmatchedOpeningParenthesis,
    UnmatchedClosingParenthesis,
    UnclosedComment,
    NothingToRepeat,
    RepetitionOutOfOrder,
    RepetitionTooLarge,
    UnterminatedClass,
    MalformedExtendedClass,
    RangeOutOfOrder,
    InvalidRange,
    PosixClassOutsideAClass,
    UnknownPosixClass,
    UnknownProperty,
    UnknownEscape(u8),
    MalformedEscape,
    CharacterTooLarge,
    MalformedGroupName,
    DuplicateGroupName,
    GroupWithTwoNames,
    UnknownGroupName,
    ReferenceToNoGroup,
    TooManyGroups,
    ReferencesTooManyGroups,
    UnboundedLookbehind,
    LookbehindTooLong,
    MatchStartResetInALookaround,
    MalformedCallout,
    MalformedCondition,
    TooManyConditionalBranches,
    MalformedStartOption,
    UnknownVerb,
    MalformedOption,
    TooDeep,
}

impl fmt::Display for MalformedRegularExpression {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnmatchedOpeningParenthesis => "a parenthesis is not closed",
            Self::UnmatchedClosingParenthesis => "a closing parenthesis has no opening one",
            Self::UnclosedComment => "a comment is not closed",
            Self::NothingToRepeat => "a quantifier follows nothing repeatable",
            Self::RepetitionOutOfOrder => "a repetition's bounds are out of order",
            Self::RepetitionTooLarge => {
                return write!(formatter, "a repetition bound exceeds {LARGEST_REPETITION}");
            }
            Self::UnterminatedClass => "a character class is not closed",
            Self::MalformedExtendedClass => "an extended character class is malformed",
            Self::RangeOutOfOrder => "a character class range is out of order",
            Self::InvalidRange => "a character class range is invalid",
            Self::PosixClassOutsideAClass => "a POSIX class stands outside a character class",
            Self::UnknownPosixClass => "a POSIX class name is unknown",
            Self::UnknownProperty => "a character property is unknown",
            Self::UnknownEscape(letter) => {
                return write!(formatter, "the escape \\{} is unknown", char::from(*letter));
            }
            Self::MalformedEscape => "an escape is malformed",
            Self::CharacterTooLarge => "a numbered character is larger than a byte",
            Self::MalformedGroupName => "a group name is malformed",
            Self::DuplicateGroupName => "two groups have the same name",
            Self::GroupWithTwoNames => "groups of one number have different names",
            Self::UnknownGroupName => "a backreference names a group that does not exist",
            Self::ReferenceToNoGroup => "a backreference numbers a group that does not exist",
            Self::TooManyGroups => {
                return write!(formatter, "groups are more than {LARGEST_GROUP_NUMBER}");
            }
            Self::ReferencesTooManyGroups => "references to names shared by groups are too many",
            Self::UnboundedLookbehind => "a lookbehind assertion has no longest match",
            Self::LookbehindTooLong => {
                return write!(
                    formatter,
                    "a lookbehind assertion of varying length reaches more than \
                     {LONGEST_VARIABLE_LOOKBEHIND} bytes back, or is too large to measure"
                );
            }
            Self::MatchStartResetInALookaround => "a match start is reset within an assertion",
            Self::MalformedCallout => "a callout is malformed",
            Self::MalformedCondition => {
                "a condition is neither an assertion nor a group, a name or a version"
            }
            Self::TooManyConditionalBranches => "a conditional group has too many branches",
            Self::MalformedStartOption => "an option at the start is malformed",
            Self::UnknownVerb => "a word after (* is unknown or malformed",
            Self::MalformedOption => "an inline option is malformed",
            Self::TooDeep => {
                return write!(
                    formatter,
                    "parentheses nest more than {DEEPEST_NESTING} deep"
                );
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Translation {
    Compiled(ExpressionForm),
    Unsupported(UnsupportedConstruct),
}

pub fn translate(
    pattern: &[u8],
    flags: ExpressionFlags,
    matches: ExpressionMatches,
) -> Result<Translation, MalformedRegularExpression> {
    let start = read_start(pattern, flags)?;
    if start.reads_unicode_text {
        return Ok(Translation::Unsupported(UnsupportedConstruct::UnicodeText));
    }
    let (read, unsupported) =
        Reader::new(pattern, start.length, start.settings).read(Options::from(flags))?;
    if let Some(construct) = start.unsupported.or(unsupported) {
        return Ok(Translation::Unsupported(construct));
    }
    check_lookbehinds(&read)?;
    let tree = expression_tree(&read, start.settings.empty_matches)?;
    Ok(Translation::Compiled(match tree.linear_form(matches) {
        Ok(hir) => ExpressionForm::Linear(hir),
        Err(_) => ExpressionForm::Backtracking(tree),
    }))
}
