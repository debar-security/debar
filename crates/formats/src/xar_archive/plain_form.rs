use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::xml::bytes::XmlBytes;
use crate::xml::characters::MOST_BYTES_IN_A_CHARACTER;

const DECLARATION: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const DECLARES_THE_NAMESPACE_OF_KEYS: &[u8] =
    b"KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"";
const DECLARES: &[u8] = b"xmlns";
const REFERENCES_IN_TEXT: [&[u8]; 5] = [b"&lt;", b"&gt;", b"&amp;", b"&quot;", b"&#13;"];
const LONGEST_REFERENCE_IN_TEXT: usize = 6;
const LONGEST_PLAIN_TAG: usize = 1024;
const LONGEST_PLAIN_NAME: usize = 64;
const MOST_PLAIN_ATTRIBUTES: usize = 8;
const DEEPEST_PLAIN_ELEMENT: usize = 200;
const MOST_DIGITS_OF_A_PLAIN_NUMBER: usize = 18;
const UNITS_FOR_A_TAG: u64 = 3;
const UNITS_FOR_A_STRETCH_OF_TEXT: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    ThePartsOfTheArchive,
    ElementsAndText,
    ADocumentAsText,
    ANumber { digits: usize },
}

struct Open {
    name_from: usize,
    holds: Holds,
}

#[derive(Default)]
struct Elements {
    open: Vec<Open>,
    names: Vec<u8>,
    the_archive_was_read: bool,
    the_table_was_read: bool,
}

struct Tag<'t> {
    name: &'t [u8],
    is_empty: bool,
}

pub fn is_in_plain_form(table: &Object<'_>) -> Result<bool, InputError> {
    let mut bytes = XmlBytes::new(table.clone(), 0, table.length());
    if !bytes.pass_if_next(DECLARATION)? {
        return Ok(false);
    }
    let mut elements = Elements::default();
    while let Some(next) = bytes.peek()? {
        let is_plain = if next == b'<' {
            a_tag(&mut bytes, &mut elements)?
        } else {
            some_text(&mut bytes, &mut elements)?
        };
        if !is_plain {
            return Ok(false);
        }
    }
    Ok(elements.open.is_empty() && elements.the_table_was_read)
}

fn a_tag(bytes: &mut XmlBytes<'_>, elements: &mut Elements) -> Result<bool, InputError> {
    bytes.charge(UNITS_FOR_A_TAG)?;
    let is_held = memchr::memchr(b'>', bytes.rest()?).is_some();
    let held = if is_held {
        bytes.rest()?
    } else {
        bytes.at_least(LONGEST_PLAIN_TAG)?
    };
    let starts = held.get(..LONGEST_PLAIN_TAG).unwrap_or(held);
    let Some(ends_at) = memchr::memchr(b'>', starts) else {
        return Ok(false);
    };
    let inside = starts.get(1..ends_at).unwrap_or_default();
    let is_plain = match inside.strip_prefix(b"/") {
        Some(name) => elements.ended(name),
        None => Tag::of(inside).is_some_and(|tag| elements.started(&tag)),
    };
    bytes.pass(ends_at.saturating_add(1));
    Ok(is_plain)
}

impl<'t> Tag<'t> {
    fn of(inside: &'t [u8]) -> Option<Self> {
        let (inside, is_empty) = match inside.strip_suffix(b"/") {
            Some(inside) => (inside, true),
            None => (inside, false),
        };
        let (name, attributes) = a_plain_name(inside)?;
        let keys_are_named = inside == DECLARES_THE_NAMESPACE_OF_KEYS;
        (keys_are_named || are_plain_attributes(attributes)).then_some(Self { name, is_empty })
    }
}

fn a_plain_name(from: &[u8]) -> Option<(&[u8], &[u8])> {
    let goes_on = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    let length = from
        .iter()
        .position(|byte| !goes_on(byte))
        .unwrap_or(from.len());
    let (name, after) = from.split_at_checked(length)?;
    let starts_well = name
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
    (starts_well && length <= LONGEST_PLAIN_NAME).then_some((name, after))
}

fn are_plain_attributes(mut attributes: &[u8]) -> bool {
    let mut names: [&[u8]; MOST_PLAIN_ATTRIBUTES] = [&[]; MOST_PLAIN_ATTRIBUTES];
    for at in 0..=MOST_PLAIN_ATTRIBUTES {
        if attributes.is_empty() {
            return true;
        }
        let Some((name, after)) = attributes.strip_prefix(b" ").and_then(a_plain_name) else {
            return false;
        };
        let Some(value) = after.strip_prefix(b"=\"") else {
            return false;
        };
        let Some((value, after)) =
            memchr::memchr(b'"', value).and_then(|length| value.split_at_checked(length))
        else {
            return false;
        };
        let Some(kept) = names.get_mut(at) else {
            return false;
        };
        *kept = name;
        let is_said_twice = names.iter().take(at).any(|said| *said == name);
        if is_said_twice || name == DECLARES || !is_a_plain_value(value) {
            return false;
        }
        attributes = after.get(1..).unwrap_or_default();
    }
    false
}

fn is_a_plain_value(mut value: &[u8]) -> bool {
    loop {
        let plain = memchr::memchr(b'&', value).unwrap_or(value.len());
        let Some((run, after)) = value.split_at_checked(plain) else {
            return false;
        };
        if !run
            .iter()
            .all(|byte| matches!(byte, b' '..=b'~') && *byte != b'<')
        {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        let Some(rest) = after_a_plain_reference_in_a_value(after) else {
            return false;
        };
        value = rest;
    }
}

fn after_a_plain_reference_in_a_value(from: &[u8]) -> Option<&[u8]> {
    if let Some(length) = plain_reference_in_text(from) {
        return from.get(length..);
    }
    for reference in [&b"&#9;"[..], b"&#10;"] {
        if let Some(after) = from.strip_prefix(reference) {
            return Some(after);
        }
    }
    let number = from.strip_prefix(b"&#x")?;
    let length = memchr::memchr(b';', number)?;
    let (digits, after) = number.split_at_checked(length)?;
    let digits = std::str::from_utf8(digits).ok()?;
    let character = u32::from_str_radix(digits, 16)
        .ok()
        .and_then(char::from_u32)?;
    let is_as_written = format!("{:X}", u32::from(character)) == digits;
    (is_as_written && !character.is_ascii() && !is_no_character_of_xml(character))
        .then(|| after.get(1..))
        .flatten()
}

fn plain_reference_in_text(from: &[u8]) -> Option<usize> {
    REFERENCES_IN_TEXT
        .iter()
        .find(|reference| from.starts_with(reference))
        .map(|reference| reference.len())
}

const fn is_no_character_of_xml(character: char) -> bool {
    matches!(character, '\u{fffe}' | '\u{ffff}')
}

fn some_text(bytes: &mut XmlBytes<'_>, elements: &mut Elements) -> Result<bool, InputError> {
    bytes.charge(UNITS_FOR_A_STRETCH_OF_TEXT)?;
    let passed = if bytes.peek()? == Some(b'&') {
        let next = bytes.at_least(LONGEST_REFERENCE_IN_TEXT)?;
        plain_reference_in_text(next).filter(|_| elements.may_hold_a_reference())
    } else {
        let next = bytes.rest()?;
        let next = if next.len() < MOST_BYTES_IN_A_CHARACTER {
            bytes.at_least(MOST_BYTES_IN_A_CHARACTER)?
        } else {
            next
        };
        let length = memchr::memchr2(b'<', b'&', next).unwrap_or(next.len());
        whole_characters_in(next.get(..length).unwrap_or_default())
            .filter(|text| elements.may_hold(text))
            .map(str::len)
    };
    bytes.pass(passed.unwrap_or_default());
    Ok(passed.is_some())
}

fn whole_characters_in(run: &[u8]) -> Option<&str> {
    match std::str::from_utf8(run) {
        Ok(text) => Some(text),
        Err(error) if error.error_len().is_none() && error.valid_up_to() > 0 => run
            .get(..error.valid_up_to())
            .and_then(|whole| std::str::from_utf8(whole).ok()),
        Err(_) => None,
    }
}

fn is_plain_text(text: &str) -> bool {
    let is_a_mark = |byte: u8| {
        byte == b'>' || (byte < b' ' && !matches!(byte, b'\t' | b'\n' | b'\r')) || byte == 0xef
    };
    !text.bytes().any(is_a_mark)
        || text.chars().all(|character| {
            !is_no_character_of_xml(character)
                && character != '>'
                && (character >= ' ' || matches!(character, '\t' | '\n' | '\r'))
        })
}

impl Elements {
    fn started(&mut self, tag: &Tag<'_>) -> bool {
        let is_of_the_archive = matches!(tag.name, b"xar" | b"toc" | b"subdoc");
        let holds = match self.open.last().map(|open| open.holds) {
            None if tag.name == b"xar" && !self.the_archive_was_read => {
                self.the_archive_was_read = true;
                Holds::ThePartsOfTheArchive
            }
            Some(Holds::ThePartsOfTheArchive) if !self.the_table_was_read => match tag.name {
                b"subdoc" => Holds::ADocumentAsText,
                b"toc" => {
                    self.the_table_was_read = true;
                    Holds::ElementsAndText
                }
                _ => return false,
            },
            Some(Holds::ElementsAndText) if !is_of_the_archive => match tag.name {
                b"offset" | b"length" | b"size" if tag.is_empty => return false,
                b"offset" | b"length" | b"size" => Holds::ANumber { digits: 0 },
                _ => Holds::ElementsAndText,
            },
            _ => return false,
        };
        if tag.is_empty {
            return true;
        }
        if self.open.len() >= DEEPEST_PLAIN_ELEMENT {
            return false;
        }
        self.open.push(Open {
            name_from: self.names.len(),
            holds,
        });
        self.names.extend_from_slice(tag.name);
        true
    }

    fn ended(&mut self, name: &[u8]) -> bool {
        let Some(open) = self.open.pop() else {
            return false;
        };
        let is_the_last_opened = self.names.get(open.name_from..) == Some(name);
        self.names.truncate(open.name_from);
        is_the_last_opened && open.holds != Holds::ANumber { digits: 0 }
    }

    fn may_hold_a_reference(&self) -> bool {
        self.open.last().is_some_and(|open| {
            matches!(open.holds, Holds::ElementsAndText | Holds::ADocumentAsText)
        })
    }

    fn may_hold(&mut self, text: &str) -> bool {
        match self.open.last_mut().map(|open| &mut open.holds) {
            None | Some(Holds::ThePartsOfTheArchive) => text
                .bytes()
                .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r')),
            Some(Holds::ElementsAndText) => is_plain_text(text),
            Some(Holds::ADocumentAsText) => is_plain_text(text) && !text.contains('\r'),
            Some(Holds::ANumber { digits }) => {
                *digits = digits.saturating_add(text.len());
                *digits <= MOST_DIGITS_OF_A_PLAIN_NUMBER
                    && text.bytes().all(|byte| byte.is_ascii_digit())
            }
        }
    }
}

#[cfg(test)]
mod tests;
