use debar_image::CaseFolding;

use crate::regular_expression_classes::{
    ByteClass, horizontal_space, posix_class_named, space_bytes, vertical_space, word_bytes,
};
use crate::regular_expression_options::Options;
use crate::regular_expression_syntax::{
    ExpressionFlags, MalformedRegularExpression, UnsupportedConstruct,
};
use crate::unicode_properties;

const PRINTED_IN_LATIN_ONE: [(u8, u8); 2] = [(0x21, 0x7e), (0xa1, 0xff)];
const NEWLINE: u8 = b'\n';
const CARRIAGE_RETURN: u8 = b'\r';
const LARGEST_LIMIT_WITH_A_DIGIT_TO_COME: u32 = u32::MAX / 10 - 1;
const LIMITS: [&[u8]; 4] = [
    b"LIMIT_HEAP=",
    b"LIMIT_MATCH=",
    b"LIMIT_DEPTH=",
    b"LIMIT_RECURSION=",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyMatches {
    Allowed,
    RefusedWhereTheSearchStarts,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub unicode_properties: bool,
    pub newline: u8,
    pub line_breaks: ByteClass,
    pub dollar_end_only: bool,
    pub empty_matches: EmptyMatches,
}

impl Settings {
    fn with(flags: ExpressionFlags) -> Self {
        Self {
            unicode_properties: false,
            newline: NEWLINE,
            line_breaks: vertical_space(),
            dollar_end_only: flags.dollar_end_only,
            empty_matches: EmptyMatches::Allowed,
        }
    }

    #[must_use]
    pub const fn folding(&self, options: Options) -> CaseFolding {
        if !options.caseless {
            CaseFolding::None
        } else if self.unicode_properties {
            CaseFolding::LatinOneLetters
        } else {
            CaseFolding::AsciiLetters
        }
    }

    #[must_use]
    pub fn spaces(&self, options: Options) -> ByteClass {
        if self.unicode_properties && !options.ascii_spaces {
            ByteClass::of_ranges(unicode_properties::SPACES)
        } else {
            space_bytes()
        }
    }

    #[must_use]
    pub fn words(&self, options: Options) -> ByteClass {
        if self.unicode_properties && !options.ascii_words {
            ByteClass::of_ranges(unicode_properties::WORD_CHARACTERS)
        } else {
            word_bytes()
        }
    }

    #[must_use]
    pub fn posix_class(&self, name: &[u8], options: Options) -> Option<ByteClass> {
        let ascii = posix_class_named(name)?;
        if !self.unicode_properties || options.ascii_posix_classes {
            return match name {
                b"lower" | b"upper" if options.caseless => posix_class_named(b"alpha"),
                _ => Some(ascii),
            };
        }
        let of_ranges = ByteClass::of_ranges;
        Some(match name {
            b"alnum" => of_ranges(unicode_properties::LETTERS_AND_NUMBERS),
            b"alpha" => of_ranges(unicode_properties::LETTERS),
            b"blank" => horizontal_space(),
            b"cntrl" => of_ranges(unicode_properties::CONTROL_CHARACTERS),
            b"graph" => of_ranges(&PRINTED_IN_LATIN_ONE),
            b"lower" => of_ranges(unicode_properties::SMALL_LETTERS),
            b"print" => of_ranges(unicode_properties::SPACE_SEPARATORS)
                .joined_with(&of_ranges(&PRINTED_IN_LATIN_ONE)),
            b"punct" => ascii.joined_with(&of_ranges(unicode_properties::PUNCTUATION)),
            b"space" => of_ranges(unicode_properties::SPACES),
            b"upper" => of_ranges(unicode_properties::CAPITAL_LETTERS),
            b"word" => of_ranges(unicode_properties::WORD_CHARACTERS),
            _ => ascii,
        })
    }

    #[must_use]
    pub fn folded(&self, byte: u8, options: Options) -> ByteClass {
        let folding = self.folding(options);
        ByteClass::of([byte, folding.other_case(byte).unwrap_or(byte)])
    }
}

pub struct ReadStart {
    pub settings: Settings,
    pub length: usize,
    pub reads_unicode_text: bool,
    pub unsupported: Option<UnsupportedConstruct>,
}

pub fn read_start(
    pattern: &[u8],
    flags: ExpressionFlags,
) -> Result<ReadStart, MalformedRegularExpression> {
    let mut settings = Settings::with(flags);
    let mut rest = pattern;
    let mut text_mode = false;
    let mut newline_of_several_bytes = false;
    let mut turkish_casing = false;
    while let Some(after) = rest.strip_prefix(b"(*") {
        let Some(length) = after.iter().position(|byte| *byte == b')') else {
            break;
        };
        let word = after.get(..length).unwrap_or_default();
        match word {
            b"UTF" | b"UTF8" => text_mode = true,
            b"UCP" => settings.unicode_properties = true,
            b"NOTEMPTY" => settings.empty_matches = EmptyMatches::Refused,
            b"NOTEMPTY_ATSTART" => {
                if settings.empty_matches == EmptyMatches::Allowed {
                    settings.empty_matches = EmptyMatches::RefusedWhereTheSearchStarts;
                }
            }
            b"NO_AUTO_POSSESS" | b"NO_DOTSTAR_ANCHOR" | b"NO_JIT" | b"NO_START_OPT"
            | b"CASELESS_RESTRICT" => {}
            b"TURKISH_CASING" => turkish_casing = true,
            b"CR" | b"LF" | b"NUL" => {
                newline_of_several_bytes = false;
                settings.newline = match word {
                    b"CR" => CARRIAGE_RETURN,
                    b"NUL" => 0,
                    _ => NEWLINE,
                };
            }
            b"CRLF" | b"ANY" | b"ANYCRLF" => newline_of_several_bytes = true,
            b"BSR_ANYCRLF" => {
                settings.line_breaks = ByteClass::of([CARRIAGE_RETURN, NEWLINE]);
            }
            b"BSR_UNICODE" => settings.line_breaks = vertical_space(),
            _ => {
                let Some(limit) = LIMITS.iter().find_map(|name| word.strip_prefix(*name)) else {
                    break;
                };
                if !is_a_limit(limit) {
                    return Err(MalformedRegularExpression::MalformedStartOption);
                }
            }
        }
        rest = after.get(length.saturating_add(1)..).unwrap_or_default();
    }
    if turkish_casing && !text_mode {
        return Err(MalformedRegularExpression::MalformedStartOption);
    }
    Ok(ReadStart {
        settings,
        length: pattern.len().saturating_sub(rest.len()),
        reads_unicode_text: text_mode,
        unsupported: newline_of_several_bytes
            .then_some(UnsupportedConstruct::NewlineOfSeveralBytes),
    })
}

fn is_a_limit(digits: &[u8]) -> bool {
    !digits.is_empty()
        && digits
            .iter()
            .try_fold(0u32, |value, digit| {
                if value > LARGEST_LIMIT_WITH_A_DIGIT_TO_COME {
                    return None;
                }
                value
                    .checked_mul(10)?
                    .checked_add(char::from(*digit).to_digit(10)?)
            })
            .is_some()
}
