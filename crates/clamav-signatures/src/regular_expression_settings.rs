use debar_image::{CaseFolding, Shorthand, WrittenForm};

use crate::regular_expression_classes::{
    ByteClass, digit_bytes, horizontal_space, posix_class_named, space_bytes, vertical_space,
    word_bytes,
};
use crate::regular_expression_options::Options;
use crate::regular_expression_syntax::{
    ExpressionFlags, MalformedRegularExpression, UnsupportedConstruct,
};
use crate::regular_expression_written_bytes::WrittenBytes;
use crate::unicode_properties::property_of_one_name;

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
    pub runs_give_back: bool,
}

impl Settings {
    fn with(flags: ExpressionFlags) -> Self {
        Self {
            unicode_properties: false,
            newline: NEWLINE,
            line_breaks: vertical_space(),
            dollar_end_only: flags.dollar_end_only,
            empty_matches: EmptyMatches::Allowed,
            runs_give_back: false,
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
    pub fn digits(&self, options: Options, negated: bool) -> WrittenBytes {
        let by_property = self.unicode_properties && !options.ascii_digits;
        let shorthands = (Shorthand::Digit, Shorthand::NotDigit);
        property_or(by_property, b"nd", &digit_bytes(), shorthands, negated)
    }

    #[must_use]
    pub fn spaces(&self, options: Options, negated: bool) -> WrittenBytes {
        let by_property = self.unicode_properties && !options.ascii_spaces;
        let shorthands = (Shorthand::Space, Shorthand::NotSpace);
        property_or(by_property, b"xsp", &space_bytes(), shorthands, negated)
    }

    #[must_use]
    pub fn words(&self, options: Options, negated: bool) -> WrittenBytes {
        let by_property = self.unicode_properties && !options.ascii_words;
        let shorthands = (Shorthand::Word, Shorthand::NotWord);
        property_or(by_property, b"xwd", &word_bytes(), shorthands, negated)
    }

    #[must_use]
    pub fn not_the_newline(&self) -> WrittenBytes {
        WrittenBytes {
            bytes: ByteClass::of([self.newline]).complement(),
            form: Some(WrittenForm::Shorthand(Shorthand::NotTheNewline)),
        }
    }

    #[must_use]
    pub fn posix_class(&self, name: &[u8], options: Options) -> Option<WrittenBytes> {
        let ascii = posix_class_named(name)?;
        let stays_ascii = match name {
            b"ascii" => true,
            b"digit" | b"xdigit" => options.ascii_posix_digits,
            _ => options.ascii_posix_classes,
        };
        if !self.unicode_properties || stays_ascii {
            let bytes = match name {
                b"lower" | b"upper" if options.caseless => posix_class_named(b"alpha")?,
                _ => ascii,
            };
            return Some(bytes.into());
        }
        let property = |name| property_of_one_name(name).map(|property| property.bytes);
        let printed = ByteClass::of_ranges(&PRINTED_IN_LATIN_ONE);
        let bytes = match name {
            b"alnum" => property(b"xan")?,
            b"alpha" => property(b"l")?,
            b"blank" => horizontal_space(),
            b"cntrl" => property(b"cc")?,
            b"graph" => printed,
            b"lower" => property(b"ll")?,
            b"print" => printed.joined_with(&property(b"zs")?),
            b"punct" => ascii.joined_with(&property(b"p")?),
            b"space" => property(b"xsp")?,
            b"upper" => property(b"lu")?,
            b"word" => property(b"xwd")?,
            _ => ascii,
        };
        Some(WrittenBytes::class(bytes, true))
    }

    #[must_use]
    pub fn folded(&self, byte: u8, options: Options) -> ByteClass {
        let folding = self.folding(options);
        ByteClass::of([byte, folding.other_case(byte).unwrap_or(byte)])
    }
}

fn property_or(
    by_property: bool,
    name: &[u8],
    ascii: &ByteClass,
    (among, not_among): (Shorthand, Shorthand),
    negated: bool,
) -> WrittenBytes {
    match property_of_one_name(name) {
        Some(property) if by_property => property.written(negated),
        _ => shorthand(ascii, (among, not_among), negated),
    }
}

fn shorthand(
    bytes: &ByteClass,
    (among, not_among): (Shorthand, Shorthand),
    negated: bool,
) -> WrittenBytes {
    if negated {
        WrittenBytes {
            bytes: bytes.complement(),
            form: Some(WrittenForm::Shorthand(not_among)),
        }
    } else {
        WrittenBytes {
            bytes: *bytes,
            form: Some(WrittenForm::Shorthand(among)),
        }
    }
}

#[must_use]
pub fn horizontal_spaces(negated: bool) -> WrittenBytes {
    let shorthands = (Shorthand::HorizontalSpace, Shorthand::NotHorizontalSpace);
    shorthand(&horizontal_space(), shorthands, negated)
}

#[must_use]
pub fn vertical_spaces(negated: bool) -> WrittenBytes {
    let shorthands = (Shorthand::VerticalSpace, Shorthand::NotVerticalSpace);
    shorthand(&vertical_space(), shorthands, negated)
}

#[must_use]
pub fn any_byte() -> WrittenBytes {
    WrittenBytes {
        bytes: ByteClass::default().complement(),
        form: Some(WrittenForm::Shorthand(Shorthand::AnyByte)),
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
            b"NO_AUTO_POSSESS" => settings.runs_give_back = true,
            b"NO_DOTSTAR_ANCHOR" | b"NO_JIT" | b"NO_START_OPT" | b"CASELESS_RESTRICT" => {}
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
