use debar_platform::input::InputError;

use crate::apple_disk_image::encoding_names::LONGEST_ENCODING_NAME;
use crate::apple_disk_image::list_characters::{ListCharacters, NOT_ASCII};
use crate::object::Object;

pub const LONGEST_NAME_KEPT: usize = 16;
const MOST_PREFIXES_KEPT: usize = 16;
const NAME_HASH_START: u64 = 0xcbf2_9ce4_8422_2325;
const NAME_HASH_FACTOR: u64 = 0x100_0000_01b3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortName {
    bytes: [u8; LONGEST_NAME_KEPT],
    length: usize,
}

impl ShortName {
    const EMPTY: Self = Self {
        bytes: [0; LONGEST_NAME_KEPT],
        length: 0,
    };

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.length) {
            *slot = byte;
        }
        self.length = self.length.saturating_add(1);
    }

    pub fn is(&self, name: &[u8]) -> bool {
        self.length == name.len() && self.bytes.starts_with(name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Start {
        name: ShortName,
        depth: u64,
        is_empty: bool,
        name_is_whole: bool,
    },
    End {
        depth: u64,
    },
    Text {
        value: ShortName,
    },
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prefix {
    hash: u64,
    declared_at: u64,
}

pub struct PropertyList<'o> {
    characters: ListCharacters<'o>,
    open: u64,
    prefixes: Vec<Prefix>,
    is_at_its_start: bool,
}

struct Tag {
    name: ShortName,
    hash: u64,
    prefix: Option<u64>,
}

impl<'o> PropertyList<'o> {
    pub fn read_from(list: Object<'o>) -> Result<Self, InputError> {
        Ok(Self {
            characters: ListCharacters::of(list)?,
            open: 0,
            prefixes: Vec::new(),
            is_at_its_start: true,
        })
    }

    pub const fn characters(&self) -> &ListCharacters<'o> {
        &self.characters
    }

    pub fn next(&mut self) -> Result<Option<Token>, InputError> {
        let is_the_first = std::mem::take(&mut self.is_at_its_start);
        let Some(first) = self.characters.peeked()? else {
            return Ok(None);
        };
        if first.ascii == b'<' {
            self.markup(is_the_first).map(Some)
        } else {
            self.text().map(Some)
        }
    }

    fn markup(&mut self, is_the_first: bool) -> Result<Token, InputError> {
        self.characters.next()?;
        match self.characters.peeked()?.map(|next| next.ascii) {
            Some(b'/') => {
                self.characters.next()?;
                self.end_tag()
            }
            Some(b'?') => {
                self.characters.next()?;
                self.instruction(is_the_first)
            }
            Some(b'!') => {
                self.characters.next()?;
                self.declaration()
            }
            Some(first) if starts_a_name(first) => self.start_tag(),
            None | Some(_) => Ok(Token::Other),
        }
    }

    fn name(&mut self) -> Result<Tag, InputError> {
        let mut tag = Tag {
            name: ShortName::EMPTY,
            hash: NAME_HASH_START,
            prefix: None,
        };
        while let Some(next) = self.characters.peeked()? {
            if !goes_on_a_name(next.ascii) {
                break;
            }
            self.characters.next()?;
            if next.ascii == b':' && tag.prefix.is_none() && tag.name.length > 0 {
                tag.prefix = Some(tag.hash);
                tag.name = ShortName::EMPTY;
            } else {
                tag.name.push(next.ascii);
            }
            tag.hash = hashed_on(tag.hash, next.ascii);
        }
        Ok(tag)
    }

    fn start_tag(&mut self) -> Result<Token, InputError> {
        let depth = self.open;
        while self
            .prefixes
            .last()
            .is_some_and(|prefix| prefix.declared_at >= depth)
        {
            self.prefixes.pop();
        }
        let tag = self.name()?;
        let is_empty = self.attributes(depth)?;
        if !is_empty {
            self.open = self.open.saturating_add(1);
        }
        let name_is_whole = self.prefixes.len() >= MOST_PREFIXES_KEPT
            || tag.prefix.is_none_or(|prefix| {
                prefix == hash_of(b"xml")
                    || self.prefixes.iter().any(|declared| declared.hash == prefix)
            });
        Ok(Token::Start {
            name: tag.name,
            depth,
            is_empty,
            name_is_whole,
        })
    }

    fn attributes(&mut self, depth: u64) -> Result<bool, InputError> {
        loop {
            self.skip_spaces()?;
            match self.characters.peeked()?.map(|next| next.ascii) {
                None | Some(b'<') => return Ok(false),
                Some(b'>') => {
                    self.characters.next()?;
                    return Ok(false);
                }
                Some(b'/') => {
                    self.characters.next()?;
                    if self.next_is(b'>')? {
                        return Ok(true);
                    }
                }
                Some(first) if starts_a_name(first) => {
                    let attribute = self.name()?;
                    self.attribute_value()?;
                    self.keep_a_prefix_declared_by(&attribute, depth);
                }
                Some(_) => {
                    self.characters.next()?;
                }
            }
        }
    }

    fn keep_a_prefix_declared_by(&mut self, attribute: &Tag, depth: u64) {
        let declares = attribute.prefix == Some(hash_of(b"xmlns"));
        if declares && self.prefixes.len() < MOST_PREFIXES_KEPT {
            let name = attribute
                .name
                .bytes
                .get(..attribute.name.length.min(LONGEST_NAME_KEPT))
                .unwrap_or_default();
            self.prefixes.push(Prefix {
                hash: hash_of(name),
                declared_at: depth,
            });
        }
    }

    fn attribute_value(&mut self) -> Result<(), InputError> {
        self.skip_spaces()?;
        if !self.next_is(b'=')? {
            return Ok(());
        }
        self.skip_spaces()?;
        if let Some(quote) = self.a_quote()? {
            self.skip_to_behind(quote)?;
        }
        Ok(())
    }

    fn end_tag(&mut self) -> Result<Token, InputError> {
        self.name()?;
        self.skip_spaces()?;
        while !self.next_is(b'>')? {
            match self.characters.peeked()? {
                Some(next) if next.ascii != b'<' => self.characters.pass_the_one_peeked(),
                None | Some(_) => break,
            }
        }
        self.open = self.open.saturating_sub(1);
        Ok(Token::End { depth: self.open })
    }

    fn instruction(&mut self, is_the_first: bool) -> Result<Token, InputError> {
        let target = self.name()?;
        if is_the_first && target.name.is(b"xml") && target.prefix.is_none() {
            self.name_of_the_encoding()?;
        }
        self.skip_past(b"?>")?;
        Ok(Token::Other)
    }

    fn name_of_the_encoding(&mut self) -> Result<(), InputError> {
        if !self.skip_spaces()? || !self.passes_word(b"version")? {
            return Ok(());
        }
        let is_said = self
            .quoted_after_equals(|byte| matches!(byte, b'0'..=b'9' | b'.'))?
            .is_some()
            && self.skip_spaces()?
            && self.passes_word(b"encoding")?;
        if is_said && let Some(mut encoding) = self.quoted_after_equals(is_in_an_encoding_name)? {
            encoding.make_ascii_uppercase();
            self.characters.are_said_to_be_in(&encoding);
        }
        Ok(())
    }

    fn passes_word(&mut self, word: &[u8]) -> Result<bool, InputError> {
        for byte in word {
            if !self.next_is(*byte)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn quoted_after_equals(
        &mut self,
        may_hold: impl Fn(u8) -> bool,
    ) -> Result<Option<Vec<u8>>, InputError> {
        self.skip_spaces()?;
        if !self.next_is(b'=')? {
            return Ok(None);
        }
        self.skip_spaces()?;
        let Some(quote) = self.a_quote()? else {
            return Ok(None);
        };
        let mut value = Vec::new();
        while !self.next_is(quote)? {
            let Some(next) = self.characters.peeked()? else {
                return Ok(None);
            };
            if !may_hold(next.ascii) || value.len() >= LONGEST_ENCODING_NAME {
                return Ok(None);
            }
            value.push(next.ascii);
            self.characters.next()?;
        }
        Ok(Some(value))
    }

    fn a_quote(&mut self) -> Result<Option<u8>, InputError> {
        for quote in *b"\"'" {
            if self.next_is(quote)? {
                return Ok(Some(quote));
            }
        }
        Ok(None)
    }

    fn declaration(&mut self) -> Result<Token, InputError> {
        if self.next_is(b'-')? {
            self.next_is(b'-')?;
            self.skip_past(b"-->")?;
        } else if self.next_is(b'[')? {
            self.skip_past(b"]]>")?;
        } else {
            self.document_type()?;
        }
        Ok(Token::Other)
    }

    fn document_type(&mut self) -> Result<(), InputError> {
        let mut is_among_its_declarations = false;
        while let Some(next) = self.characters.next()? {
            match next.ascii {
                b'>' if !is_among_its_declarations => return Ok(()),
                b'[' => is_among_its_declarations = true,
                b']' => is_among_its_declarations = false,
                quote @ (b'"' | b'\'') => self.skip_to_behind(quote)?,
                b'<' if self.next_is(b'?')? => self.skip_past(b"?>")?,
                b'<' if self.next_is(b'!')? && self.next_is(b'-')? && self.next_is(b'-')? => {
                    self.skip_past(b"-->")?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn skip_to_behind(&mut self, quote: u8) -> Result<(), InputError> {
        while self
            .characters
            .next()?
            .is_some_and(|next| next.ascii != quote)
        {}
        Ok(())
    }

    fn text(&mut self) -> Result<Token, InputError> {
        let mut value = ShortName::EMPTY;
        let mut is_empty = true;
        loop {
            if value.length >= LONGEST_NAME_KEPT {
                let passed = self.characters.pass_plain_text(is_plain_in_text);
                value.length = value.length.saturating_add(passed);
            }
            let Some(next) = self.characters.peeked()? else {
                break;
            };
            if next.ascii == b'<' {
                break;
            }
            let character = if next.ascii == b'&' {
                let Some(referred) = self.character_referred_to()? else {
                    if is_empty {
                        return self.reference_to_an_entity();
                    }
                    break;
                };
                referred
            } else {
                self.characters.pass_the_one_peeked();
                next.ascii
            };
            value.push(character);
            is_empty = false;
        }
        Ok(Token::Text { value })
    }

    fn reference_to_an_entity(&mut self) -> Result<Token, InputError> {
        self.characters.next()?;
        self.name()?;
        self.next_is(b';')?;
        Ok(Token::Other)
    }

    fn character_referred_to(&mut self) -> Result<Option<u8>, InputError> {
        let mut ahead = self.characters.clone();
        ahead.next()?;
        let mut name = ReferredTo::EMPTY;
        loop {
            match ahead.next()? {
                Some(next) if next.ascii == b';' => break,
                Some(next) if next.ascii == b'#' || goes_on_a_name(next.ascii) => {
                    name.push(next.ascii);
                }
                None | Some(_) => return Ok(None),
            }
        }
        let referred = name.character();
        if referred.is_some() {
            self.characters = ahead;
        }
        Ok(referred)
    }

    fn skip_spaces(&mut self) -> Result<bool, InputError> {
        let mut any = false;
        while self
            .characters
            .peeked()?
            .is_some_and(|next| is_space(next.ascii))
        {
            self.characters.next()?;
            any = true;
        }
        Ok(any)
    }

    fn next_is(&mut self, wanted: u8) -> Result<bool, InputError> {
        let is_next = self
            .characters
            .peeked()?
            .is_some_and(|next| next.ascii == wanted);
        if is_next {
            self.characters.pass_the_one_peeked();
        }
        Ok(is_next)
    }

    fn skip_past(&mut self, ending: &[u8]) -> Result<(), InputError> {
        let (Some(first), Some(last)) = (ending.first(), ending.last()) else {
            return Ok(());
        };
        let wanted = ending.len().saturating_sub(1);
        let mut matched = 0usize;
        while let Some(next) = self.characters.next()? {
            if matched >= wanted && next.ascii == *last {
                return Ok(());
            }
            matched = if next.ascii == *first {
                matched.saturating_add(1)
            } else {
                0
            };
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ReferredTo {
    name: ShortName,
    starts_with_zeros: bool,
}

impl ReferredTo {
    pub const EMPTY: Self = Self {
        name: ShortName::EMPTY,
        starts_with_zeros: false,
    };

    pub fn push(&mut self, byte: u8) {
        if byte == b'0' && (self.name.is(b"#") || self.name.is(b"#x")) {
            self.starts_with_zeros = true;
        } else if byte == b'x' && self.starts_with_zeros {
            self.name.length = LONGEST_NAME_KEPT.saturating_add(1);
        } else {
            self.name.push(byte);
        }
    }

    pub fn character(&self) -> Option<u8> {
        character_named(self.name.bytes.get(..self.name.length)?)
    }
}

fn character_named(name: &[u8]) -> Option<u8> {
    match name {
        b"amp" => Some(b'&'),
        b"lt" => Some(b'<'),
        b"gt" => Some(b'>'),
        b"quot" => Some(b'"'),
        b"apos" => Some(b'\''),
        [b'#', b'x', digits @ ..] => character_numbered(digits, 16),
        [b'#', digits @ ..] => character_numbered(digits, 10),
        _ => None,
    }
}

fn character_numbered(digits: &[u8], radix: u32) -> Option<u8> {
    let digits = std::str::from_utf8(digits).ok()?;
    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    let number = u32::from_str_radix(digits, radix).ok()?;
    let is_allowed =
        matches!(number, 0x9 | 0xa | 0xd | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x1_0000..=0x10_ffff);
    is_allowed.then(|| u8::try_from(number).unwrap_or(NOT_ASCII).min(NOT_ASCII))
}

const fn is_plain_in_text(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r') && !matches!(byte, b'<' | b'&')
}

pub const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_in_an_encoding_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

const fn starts_a_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b':' | NOT_ASCII)
}

pub const fn goes_on_a_name(byte: u8) -> bool {
    starts_a_name(byte) || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
}

fn hashed_on(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(NAME_HASH_FACTOR)
}

fn hash_of(name: &[u8]) -> u64 {
    name.iter()
        .fold(NAME_HASH_START, |hash, byte| hashed_on(hash, *byte))
}
