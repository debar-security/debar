use debar_platform::input::InputError;

use crate::xml::characters::{Broken, Encoding};
use crate::xml::strict::{Event, Place, StrictReader};

const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";
const DECLARATION_OPENS: &[u8] = b"<?xml";
const DECLARATION_READ: usize = 1_024;
const DOCUMENT_TYPE_OPENS: &[u8] = b"<!DOCTYPE";
const ENCODINGS_THAT_HOLD_ASCII: [&[u8]; 13] = [
    b"iso-8859-",
    b"iso8859-",
    b"latin",
    b"windows-125",
    b"windows-874",
    b"cp125",
    b"koi8-",
    b"shift_jis",
    b"shift-jis",
    b"euc-",
    b"gb",
    b"big5",
    b"utf-7",
];

impl StrictReader<'_> {
    pub(super) fn pass_the_declaration(&mut self) -> Result<bool, InputError> {
        self.bytes.pass_if_next(BYTE_ORDER_MARK)?;
        let ahead = self.bytes.at_least(DECLARATION_READ)?;
        let Some(declaration) = ahead.strip_prefix(DECLARATION_OPENS) else {
            return Ok(true);
        };
        if !declaration
            .first()
            .is_some_and(|byte| crate::xml::characters::is_space(*byte))
        {
            return Ok(true);
        }
        let Some(length) = declaration.windows(2).position(|ends| ends == b"?>") else {
            return Ok(false);
        };
        let Some(encoding) = encoding_of(declaration.get(..length).unwrap_or_default()) else {
            return Ok(false);
        };
        self.encoding = encoding;
        self.bytes.pass(
            DECLARATION_OPENS
                .len()
                .saturating_add(length)
                .saturating_add(2),
        );
        Ok(true)
    }

    pub(super) fn document_type(&mut self) -> Result<Event, Broken> {
        let first_of_its_kind = self.place
            == Place::Before {
                a_document_type_was_read: false,
            };
        if !first_of_its_kind || !self.bytes.pass_if_next(DOCUMENT_TYPE_OPENS)? {
            return Err(Broken::Malformed);
        }
        let mut inside_the_subset = false;
        let mut quote = None;
        loop {
            let Some(byte) = self.bytes.peek()? else {
                return Err(Broken::Malformed);
            };
            if quote.is_none() && byte == b'<' && self.bytes.pass_if_next(b"<!--")? {
                self.pass_until(b"-->")?;
                continue;
            }
            self.bytes.pass(1);
            match (quote, byte) {
                (Some(open), _) => {
                    if byte == open {
                        quote = None;
                    }
                }
                (None, b'"' | b'\'') => quote = Some(byte),
                (None, b'[') => {
                    inside_the_subset = true;
                    self.entities_may_be_declared = true;
                }
                (None, b']') => inside_the_subset = false,
                (None, b'>') if !inside_the_subset => break,
                (None, _) => {}
            }
        }
        self.entities_may_be_declared = true;
        self.place = Place::Before {
            a_document_type_was_read: true,
        };
        Ok(Event::TextBesideMarkup)
    }

    fn pass_until(&mut self, ends: &[u8]) -> Result<(), Broken> {
        while !self.bytes.pass_if_next(ends)? {
            if self.bytes.peek()?.is_none() {
                return Err(Broken::Malformed);
            }
            self.bytes.pass(1);
        }
        Ok(())
    }
}

fn encoding_of(declaration: &[u8]) -> Option<Encoding> {
    let mut rest = declaration;
    while let Some(from) = rest
        .windows(b"encoding".len())
        .position(|name| name == b"encoding")
    {
        rest = rest.get(from.saturating_add(b"encoding".len())..)?;
        let after = rest.trim_ascii_start();
        let Some(value) = after.strip_prefix(b"=") else {
            continue;
        };
        let (quote, value) = value.trim_ascii_start().split_first()?;
        let length = value.iter().position(|byte| byte == quote)?;
        return named(value.get(..length)?);
    }
    Some(Encoding::Utf8)
}

fn named(encoding: &[u8]) -> Option<Encoding> {
    let is = |name: &[u8]| encoding.eq_ignore_ascii_case(name);
    if is(b"utf-8") || is(b"utf8") {
        return Some(Encoding::Utf8);
    }
    if is(b"us-ascii") || is(b"ascii") {
        return Some(Encoding::Ascii);
    }
    ENCODINGS_THAT_HOLD_ASCII
        .iter()
        .any(|family| {
            encoding
                .get(..family.len())
                .is_some_and(|starts| starts.eq_ignore_ascii_case(family))
        })
        .then_some(Encoding::HoldsAscii)
}
