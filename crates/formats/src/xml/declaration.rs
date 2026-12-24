use crate::xml::characters::{Encoding, is_space};
use crate::xml::transcoded::CharactersToTranscode;
use crate::xml::transcoded::names::characters_named;

pub const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";
const DECLARATION_OPENS: &[u8] = b"<?xml";
pub const DECLARATION_ENDS: &[u8] = b"?>";
pub const DECLARATION_READ: usize = 1_024;
const NAMES_THE_ENCODING: &[u8] = b"encoding";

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
}

pub fn opens_with_a_declaration(document: &[u8]) -> bool {
    document
        .strip_prefix(DECLARATION_OPENS)
        .and_then(<[u8]>::first)
        .is_some_and(|byte| is_space(*byte))
}

pub fn declaration_in(document_starts: &[u8]) -> Option<Declaration> {
    let mark = if document_starts.starts_with(BYTE_ORDER_MARK) {
        BYTE_ORDER_MARK.len()
    } else {
        0
    };
    let document = document_starts.get(mark..).unwrap_or_default();
    if !opens_with_a_declaration(document) {
        return Some(Declaration {
            characters: DeclaredCharacters::IN_UTF_8,
            encoding_is_named_until: mark,
            ends_at: Some(mark),
        });
    }
    let end = memchr::memmem::find(document, DECLARATION_ENDS);
    let value = value_of_the_encoding(document.get(..end.unwrap_or(document.len()))?, document);
    let ends_at = end.map(|end| {
        mark.saturating_add(end)
            .saturating_add(DECLARATION_ENDS.len())
    });
    let (characters, until) = match value {
        ValueOfTheEncoding::Named { from, to } => (
            characters_named(document.get(from..to).unwrap_or_default()),
            to.saturating_add(1),
        ),
        ValueOfTheEncoding::NotSaid => (DeclaredCharacters::IN_UTF_8, end?),
        ValueOfTheEncoding::NotQuoted => (DeclaredCharacters::Unknown, end?),
    };
    Some(Declaration {
        characters,
        encoding_is_named_until: mark.saturating_add(until),
        ends_at,
    })
}

enum ValueOfTheEncoding {
    NotSaid,
    NotQuoted,
    Named { from: usize, to: usize },
}

fn value_of_the_encoding(declaration: &[u8], document: &[u8]) -> ValueOfTheEncoding {
    for from in memchr::memmem::find_iter(declaration, NAMES_THE_ENCODING) {
        let mut at = after_spaces(document, from.saturating_add(NAMES_THE_ENCODING.len()));
        if document.get(at) != Some(&b'=') {
            continue;
        }
        at = after_spaces(document, at.saturating_add(1));
        let Some(quote) = document.get(at) else {
            return ValueOfTheEncoding::NotQuoted;
        };
        let from = at.saturating_add(1);
        let length = document
            .get(from..)
            .unwrap_or_default()
            .iter()
            .position(|byte| byte == quote);
        return length.map_or(ValueOfTheEncoding::NotQuoted, |length| {
            ValueOfTheEncoding::Named {
                from,
                to: from.saturating_add(length),
            }
        });
    }
    ValueOfTheEncoding::NotSaid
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
