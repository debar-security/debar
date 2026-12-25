use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::xml::characters::{Encoding, is_space};
use crate::xml::transcoded::CharactersToTranscode;
use crate::xml::transcoded::names::characters_named;

pub const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";
const DECLARATION_OPENS: &[u8] = b"<?xml";
pub const DECLARATION_ENDS: &[u8] = b"?>";
pub const READ_FIRST_OF_A_DECLARATION: usize = 1_024;
pub const DECLARATION_READ: usize = 8 * 1_024;
const NAMES_THE_ENCODING: &[u8] = b"encoding";
const UNITS_FOR_A_DECLARATION: u64 = 100;
const BYTES_SOUGHT_FOR_A_UNIT: usize = 32;
const BYTES_PASSED_FOR_A_UNIT: usize = 4;
const UNITS_FOR_A_WORD_THAT_MAY_NAME_THE_ENCODING: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredCharacters {
    ReadInPlace {
        encoding: Encoding,
        known_to_the_reference: bool,
    },
    ToTranscode {
        characters: CharactersToTranscode,
        known_to_the_reference: bool,
    },
    Utf16,
    Unknown,
}

impl DeclaredCharacters {
    pub const IN_UTF_8: Self = Self::ReadInPlace {
        encoding: Encoding::Utf8,
        known_to_the_reference: true,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declaration {
    pub characters: DeclaredCharacters,
    pub encoding_is_named_until: usize,
    pub ends_at: Option<usize>,
    pub names_an_encoding: bool,
    pub begins_as_it_should: bool,
    pub ends_as_it_should: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declared {
    Understood(Declaration),
    NotUnderstood,
}

#[derive(Debug, Clone, Copy)]
pub struct ReadAsItLies(());

impl ReadAsItLies {
    pub fn once_named(context: &mut ModuleContext) -> Self {
        context.reached_silently(Limit::DamagedStructure);
        Self(())
    }

    pub fn past_wide_characters_that_do_not_follow(after_the_name: &[u8]) -> Option<Self> {
        memchr::memmem::find(after_the_name, DECLARATION_ENDS)
            .and_then(|end| after_the_name.get(..end))
            .is_some_and(is_the_rest_of_a_declaration)
            .then_some(Self(()))
    }
}

impl Declaration {
    pub fn lets_the_document_be_read_as_it_lies(&self) -> Option<ReadAsItLies> {
        let lies_in_ascii = matches!(
            self.characters,
            DeclaredCharacters::ReadInPlace { .. } | DeclaredCharacters::Utf16
        );
        lies_in_ascii.then_some(ReadAsItLies(()))
    }
}

pub fn is_the_rest_of_a_declaration(text: &[u8]) -> bool {
    text.iter()
        .all(|byte| is_space(*byte) || byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>'))
}

pub fn opens_with_a_declaration(document: &[u8]) -> bool {
    document
        .strip_prefix(DECLARATION_OPENS)
        .and_then(<[u8]>::first)
        .is_some_and(|byte| is_space(*byte))
}

pub fn declaration_in(document_starts: &[u8], work: &WorkMeter) -> Result<Declared, InputError> {
    work.charge_within_the_budget(UNITS_FOR_A_DECLARATION)?;
    Ok(understood_in(document_starts, work)?.map_or(Declared::NotUnderstood, Declared::Understood))
}

fn charge_for(bytes: usize, bytes_for_a_unit: usize, work: &WorkMeter) -> Result<(), InputError> {
    let units = bytes.div_ceil(bytes_for_a_unit.max(1));
    work.charge_within_the_budget(u64::try_from(units).unwrap_or(u64::MAX))
}

fn understood_in(
    document_starts: &[u8],
    work: &WorkMeter,
) -> Result<Option<Declaration>, InputError> {
    let document_starts = document_starts
        .get(..DECLARATION_READ)
        .unwrap_or(document_starts);
    let mark = if document_starts.starts_with(BYTE_ORDER_MARK) {
        BYTE_ORDER_MARK.len()
    } else {
        0
    };
    let document = document_starts.get(mark..).unwrap_or_default();
    if !opens_with_a_declaration(document) {
        return Ok(Some(Declaration {
            characters: DeclaredCharacters::IN_UTF_8,
            encoding_is_named_until: mark,
            ends_at: Some(mark),
            names_an_encoding: false,
            begins_as_it_should: true,
            ends_as_it_should: true,
        }));
    }
    charge_for(document.len(), BYTES_SOUGHT_FOR_A_UNIT, work)?;
    let end = memchr::memmem::find(document, DECLARATION_ENDS);
    let declaration = document
        .get(..end.unwrap_or(document.len()))
        .unwrap_or_default();
    let value = value_of_the_encoding(declaration, document, work)?;
    let ends_at = end.map(|end| {
        mark.saturating_add(end)
            .saturating_add(DECLARATION_ENDS.len())
    });
    let names_an_encoding = matches!(value, ValueOfTheEncoding::Named { .. });
    let (characters, until) = match value {
        ValueOfTheEncoding::Named { from, to } => (
            characters_named(document.get(from..to).unwrap_or_default()),
            Some(to.saturating_add(1)),
        ),
        ValueOfTheEncoding::NotSaid => (DeclaredCharacters::IN_UTF_8, end),
        ValueOfTheEncoding::NotQuoted => (DeclaredCharacters::Unknown, end),
    };
    let understood_until = match characters {
        DeclaredCharacters::ToTranscode { .. } => until,
        DeclaredCharacters::ReadInPlace { .. }
        | DeclaredCharacters::Utf16
        | DeclaredCharacters::Unknown => end,
    };
    let passed = understood_until
        .and_then(|understood_until| document.get(DECLARATION_OPENS.len()..understood_until));
    let (Some(until), Some(passed)) = (until, passed) else {
        return Ok(None);
    };
    charge_for(passed.len(), BYTES_PASSED_FOR_A_UNIT, work)?;
    if !is_the_rest_of_a_declaration(passed) {
        return Ok(None);
    }
    Ok(Some(Declaration {
        characters,
        encoding_is_named_until: mark.saturating_add(until),
        ends_at,
        names_an_encoding,
        begins_as_it_should: names_a_version(
            document.get(..until).unwrap_or_default(),
            names_an_encoding,
        ),
        ends_as_it_should: end
            .is_some_and(|end| ends_as_it_should(document.get(until..end).unwrap_or_default())),
    }))
}

fn names_a_version(declaration: &[u8], an_encoding_follows: bool) -> bool {
    let version = declaration
        .strip_prefix(DECLARATION_OPENS)
        .map(<[u8]>::trim_ascii_start)
        .and_then(|rest| rest.strip_prefix(b"version"))
        .map(<[u8]>::trim_ascii_start)
        .and_then(|rest| rest.strip_prefix(b"="))
        .map(<[u8]>::trim_ascii_start);
    let Some((quote, rest)) = version.and_then(<[u8]>::split_first) else {
        return false;
    };
    let Some(number) = rest.strip_prefix(b"1.") else {
        return false;
    };
    let digits = number
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let Some(rest) = number
        .get(digits..)
        .and_then(|rest| rest.strip_prefix(&[*quote]))
    else {
        return false;
    };
    let is_parted = rest.first().is_none_or(u8::is_ascii_whitespace);
    is_parted
        && if an_encoding_follows {
            rest.trim_ascii_start()
                .strip_prefix(NAMES_THE_ENCODING)
                .is_some_and(|rest| rest.trim_ascii_start().starts_with(b"="))
        } else {
            ends_as_it_should(rest)
        }
}

pub fn ends_as_it_should(after_the_encoding: &[u8]) -> bool {
    let rest = after_the_encoding.trim_ascii();
    if rest.is_empty() {
        return true;
    }
    rest.strip_prefix(b"standalone")
        .map(<[u8]>::trim_ascii_start)
        .and_then(|rest| rest.strip_prefix(b"="))
        .map(<[u8]>::trim_ascii_start)
        .is_some_and(|value| matches!(value, b"'yes'" | b"'no'" | b"\"yes\"" | b"\"no\""))
}

enum ValueOfTheEncoding {
    NotSaid,
    NotQuoted,
    Named { from: usize, to: usize },
}

fn value_of_the_encoding(
    declaration: &[u8],
    document: &[u8],
    work: &WorkMeter,
) -> Result<ValueOfTheEncoding, InputError> {
    for from in memchr::memmem::find_iter(declaration, NAMES_THE_ENCODING) {
        work.charge_within_the_budget(UNITS_FOR_A_WORD_THAT_MAY_NAME_THE_ENCODING)?;
        let from = from.saturating_add(NAMES_THE_ENCODING.len());
        let mut at = after_spaces(document, from);
        charge_for(at.saturating_sub(from), BYTES_PASSED_FOR_A_UNIT, work)?;
        if document.get(at) != Some(&b'=') {
            continue;
        }
        let from = at.saturating_add(1);
        at = after_spaces(document, from);
        charge_for(at.saturating_sub(from), BYTES_PASSED_FOR_A_UNIT, work)?;
        let Some(quote) = document.get(at) else {
            return Ok(ValueOfTheEncoding::NotQuoted);
        };
        let from = at.saturating_add(1);
        let after_the_quote = document.get(from..).unwrap_or_default();
        let length = memchr::memchr(*quote, after_the_quote);
        return Ok(length.map_or(ValueOfTheEncoding::NotQuoted, |length| {
            ValueOfTheEncoding::Named {
                from,
                to: from.saturating_add(length),
            }
        }));
    }
    Ok(ValueOfTheEncoding::NotSaid)
}

fn after_spaces(document: &[u8], from: usize) -> usize {
    let spaces = document
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| is_space(**byte))
        .count();
    from.saturating_add(spaces)
}
