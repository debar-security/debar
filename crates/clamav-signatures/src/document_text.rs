use std::borrow::Cow;
use std::fmt;

use crate::ascii_extensions::ascii_extension_named;
use crate::xml_declaration::Declaration;

const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const EBCDIC_DECLARATION: &[u8] = b"\x4c\x6f\xa7\x94";

const UNICODE_ENCODINGS: [&str; 16] = [
    "utf-8",
    "utf8",
    "utf-16",
    "utf16",
    "utf-16le",
    "utf-16be",
    "utf-32",
    "utf32",
    "utf-32le",
    "utf-32be",
    "ucs-2",
    "ucs-4",
    "iso-10646-ucs-2",
    "iso-10646-ucs-4",
    "iso-ir-193",
    "osf05010001",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingNotRead;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextDamage {
    DeclarationNotWritten,
    NotInItsEncoding,
    CharacterNoDocumentHolds,
}

impl fmt::Display for TextDamage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DeclarationNotWritten => "a malformed XML declaration",
            Self::NotInItsEncoding => "bytes that are no text in the document's encoding",
            Self::CharacterNoDocumentHolds => "a control character no XML document may hold",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentText<'b> {
    pub text: Cow<'b, str>,
    pub damage: Option<(usize, TextDamage)>,
    pub is_standalone: bool,
}

pub fn text_of(document: &[u8]) -> Result<DocumentText<'_>, EncodingNotRead> {
    if document.starts_with(EBCDIC_DECLARATION) {
        return Err(EncodingNotRead);
    }
    let marked = document.strip_prefix(UTF_8_MARK);
    let bytes = marked.unwrap_or(document);
    let wide = match marked {
        Some(_) => None,
        None => in_wide_characters(document),
    };
    let declaration = Declaration::of(wide.as_ref().map_or(bytes, |wide| wide.text.as_bytes()));
    let Ok(declaration) = declaration else {
        return Ok(DocumentText {
            damage: Some((0, TextDamage::DeclarationNotWritten)),
            ..wide.unwrap_or_else(|| utf_8(bytes))
        });
    };
    let decoded = match wide {
        Some(wide) => wide,
        None => in_the_encoding_named(declaration.encoding.as_deref(), bytes)?,
    };
    let damaged_at = decoded.damage.map_or(decoded.text.len(), |(at, _)| at);
    let forbidden = decoded
        .text
        .get(..damaged_at)
        .and_then(|readable| readable.find(is_forbidden))
        .map(|at| (at, TextDamage::CharacterNoDocumentHolds));
    Ok(DocumentText {
        damage: forbidden.or(decoded.damage),
        is_standalone: declaration.is_standalone,
        ..decoded
    })
}

pub const fn is_forbidden(character: char) -> bool {
    matches!(
        character,
        '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}'
    )
}

fn in_wide_characters(document: &[u8]) -> Option<DocumentText<'static>> {
    match document {
        [0xff, 0xfe, 0, 0, units @ ..] => Some(utf_32(units, u32::from_le_bytes)),
        [0, 0, 0xfe, 0xff, units @ ..] => Some(utf_32(units, u32::from_be_bytes)),
        [b'<', 0, 0, 0, ..] => Some(utf_32(document, u32::from_le_bytes)),
        [0, 0, 0, b'<', ..] => Some(utf_32(document, u32::from_be_bytes)),
        [0xff, 0xfe, units @ ..] => Some(utf_16(units, u16::from_le_bytes)),
        [0xfe, 0xff, units @ ..] => Some(utf_16(units, u16::from_be_bytes)),
        [b'<', 0, ..] => Some(utf_16(document, u16::from_le_bytes)),
        [0, b'<', ..] => Some(utf_16(document, u16::from_be_bytes)),
        _ => None,
    }
}

fn in_the_encoding_named<'b>(
    name: Option<&str>,
    document: &'b [u8],
) -> Result<DocumentText<'b>, EncodingNotRead> {
    let Some(name) = name.filter(|name| !is_unicode(name)) else {
        return Ok(utf_8(document));
    };
    let encoding = ascii_extension_named(name).ok_or(EncodingNotRead)?;
    Ok(DocumentText {
        text: encoding.ascii_characters_of(document),
        damage: None,
        is_standalone: false,
    })
}

fn is_unicode(encoding: &str) -> bool {
    UNICODE_ENCODINGS
        .iter()
        .any(|unicode| unicode.eq_ignore_ascii_case(encoding))
}

fn utf_8(text: &[u8]) -> DocumentText<'_> {
    match std::str::from_utf8(text) {
        Ok(text) => DocumentText {
            text: Cow::Borrowed(text),
            damage: None,
            is_standalone: false,
        },
        Err(error) => DocumentText {
            text: String::from_utf8_lossy(text),
            damage: Some((error.valid_up_to(), TextDamage::NotInItsEncoding)),
            is_standalone: false,
        },
    }
}

fn utf_16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> DocumentText<'static> {
    let (units, rest) = bytes.as_chunks::<2>();
    let characters = char::decode_utf16(units.iter().map(|bytes| unit(*bytes))).map(Result::ok);
    collected(characters, !rest.is_empty())
}

fn utf_32(bytes: &[u8], unit: fn([u8; 4]) -> u32) -> DocumentText<'static> {
    let (units, rest) = bytes.as_chunks::<4>();
    let characters = units.iter().map(|bytes| char::from_u32(unit(*bytes)));
    collected(characters, !rest.is_empty())
}

fn collected(
    characters: impl Iterator<Item = Option<char>>,
    ends_within_a_character: bool,
) -> DocumentText<'static> {
    let mut text = String::new();
    let mut damaged_at = None;
    for character in characters {
        if character.is_none() {
            damaged_at = damaged_at.or(Some(text.len()));
        }
        text.push(character.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    if ends_within_a_character {
        damaged_at = damaged_at.or(Some(text.len()));
    }
    DocumentText {
        text: Cow::Owned(text),
        damage: damaged_at.map(|at| (at, TextDamage::NotInItsEncoding)),
        is_standalone: false,
    }
}
