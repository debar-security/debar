use std::borrow::Cow;
use std::fmt;

const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const EBCDIC_DECLARATION: &[u8] = b"\x4c\x6f\xa7\x94";
const DECLARATION: &str = "<?xml";
const DECLARATION_END: &str = "?>";
const DECLARED_ENCODING: &str = "encoding";
const LONGEST_DECLARATION: usize = 1024;

const UNICODE_ENCODINGS: [&str; 14] = [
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
];

const ENCODINGS_THAT_KEEP_ASCII: [&str; 31] = [
    "ascii",
    "us-ascii",
    "ansi_x3.4-1968",
    "iso646-us",
    "latin1",
    "latin2",
    "latin3",
    "latin4",
    "latin5",
    "latin6",
    "latin7",
    "latin8",
    "latin9",
    "latin10",
    "koi8-r",
    "koi8-u",
    "shift_jis",
    "shift-jis",
    "sjis",
    "euc-jp",
    "eucjp",
    "euc-kr",
    "euckr",
    "euc-cn",
    "gb2312",
    "gbk",
    "gb18030",
    "big5",
    "big5-hkscs",
    "macintosh",
    "tis-620",
];

const FAMILIES_THAT_KEEP_ASCII: [&str; 7] = [
    "iso-8859-",
    "iso8859-",
    "iso_8859-",
    "windows-125",
    "windows-874",
    "cp125",
    "cp874",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingNotRead;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextDamage {
    NotInItsEncoding,
    CharacterNoDocumentHolds,
}

impl fmt::Display for TextDamage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotInItsEncoding => "bytes that are no text in the document's encoding",
            Self::CharacterNoDocumentHolds => "a control character no XML document may hold",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentText<'b> {
    pub text: Cow<'b, str>,
    pub damage: Option<(usize, TextDamage)>,
}

pub fn text_of(document: &[u8]) -> Result<DocumentText<'_>, EncodingNotRead> {
    let decoded = decoded(document)?;
    let damaged_at = decoded.damage.map_or(decoded.text.len(), |(at, _)| at);
    let forbidden = decoded
        .text
        .get(..damaged_at)
        .and_then(|readable| readable.find(is_forbidden));
    Ok(match forbidden {
        Some(at) => DocumentText {
            damage: Some((at, TextDamage::CharacterNoDocumentHolds)),
            ..decoded
        },
        None => decoded,
    })
}

const fn is_forbidden(character: char) -> bool {
    matches!(
        character,
        '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}'
    )
}

fn decoded(document: &[u8]) -> Result<DocumentText<'_>, EncodingNotRead> {
    if let Some(text) = document.strip_prefix(UTF_8_MARK) {
        return Ok(utf_8(text));
    }
    if document.starts_with(EBCDIC_DECLARATION) {
        return Err(EncodingNotRead);
    }
    Ok(match document {
        [0xff, 0xfe, 0, 0, units @ ..] => utf_32(units, u32::from_le_bytes),
        [0, 0, 0xfe, 0xff, units @ ..] => utf_32(units, u32::from_be_bytes),
        [b'<', 0, 0, 0, ..] => utf_32(document, u32::from_le_bytes),
        [0, 0, 0, b'<', ..] => utf_32(document, u32::from_be_bytes),
        [0xff, 0xfe, units @ ..] => utf_16(units, u16::from_le_bytes),
        [0xfe, 0xff, units @ ..] => utf_16(units, u16::from_be_bytes),
        [b'<', 0, ..] => utf_16(document, u16::from_le_bytes),
        [0, b'<', ..] => utf_16(document, u16::from_be_bytes),
        _ => return in_its_declared_encoding(document),
    })
}

fn in_its_declared_encoding(document: &[u8]) -> Result<DocumentText<'_>, EncodingNotRead> {
    let Some(declared) = declared_encoding(document) else {
        return Ok(utf_8(document));
    };
    let declared = declared.to_ascii_lowercase();
    if UNICODE_ENCODINGS.contains(&declared.as_str()) {
        Ok(utf_8(document))
    } else if ENCODINGS_THAT_KEEP_ASCII.contains(&declared.as_str())
        || FAMILIES_THAT_KEEP_ASCII
            .iter()
            .any(|family| declared.starts_with(family))
    {
        Ok(ascii_and_others(document))
    } else {
        Err(EncodingNotRead)
    }
}

fn declared_encoding(document: &[u8]) -> Option<String> {
    let start = document.get(..LONGEST_DECLARATION).unwrap_or(document);
    let start = String::from_utf8_lossy(start);
    let declaration = start.trim_start().strip_prefix(DECLARATION)?;
    let (declaration, _) = declaration.split_once(DECLARATION_END)?;
    let (_, stated) = declaration.split_once(DECLARED_ENCODING)?;
    let stated = stated.trim_start().strip_prefix('=')?.trim_start();
    let quote = stated
        .chars()
        .next()
        .filter(|quote| matches!(quote, '"' | '\''))?;
    let (name, _) = stated.strip_prefix(quote)?.split_once(quote)?;
    Some(name.to_owned())
}

fn utf_8(text: &[u8]) -> DocumentText<'_> {
    match std::str::from_utf8(text) {
        Ok(text) => DocumentText {
            text: Cow::Borrowed(text),
            damage: None,
        },
        Err(error) => DocumentText {
            text: String::from_utf8_lossy(text),
            damage: Some((error.valid_up_to(), TextDamage::NotInItsEncoding)),
        },
    }
}

fn ascii_and_others(document: &[u8]) -> DocumentText<'_> {
    let text = match std::str::from_utf8(document) {
        Ok(text) if text.is_ascii() => Cow::Borrowed(text),
        _ => Cow::Owned(
            document
                .iter()
                .map(|byte| {
                    if byte.is_ascii() {
                        char::from(*byte)
                    } else {
                        char::REPLACEMENT_CHARACTER
                    }
                })
                .collect(),
        ),
    };
    DocumentText { text, damage: None }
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
    }
}
