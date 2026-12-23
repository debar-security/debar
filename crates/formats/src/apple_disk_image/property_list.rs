mod document_type;

use debar_platform::input::InputError;

use crate::apple_disk_image::encoding_names::LONGEST_ENCODING_NAME;
use crate::apple_disk_image::list_characters::{Character, ListCharacters, NOT_ASCII};
use crate::object::Object;

pub const LONGEST_NAME_KEPT: usize = 16;
const DEEPEST_ELEMENT: usize = 256;
const MOST_ATTRIBUTES_COMPARED: usize = 16;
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

    fn is_in_any_case(&self, name: &[u8]) -> bool {
        self.length == name.len()
            && self
                .bytes
                .get(..self.length)
                .is_some_and(|held| held.eq_ignore_ascii_case(name))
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
pub struct Placed {
    pub token: Token,
    pub ends_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IllFormed {
    pub nothing_read_past: u64,
    pub shown_in_piece: u64,
}

impl IllFormed {
    pub const fn leaves_readable(&self, ends_at: u64, shown_with: u64) -> bool {
        ends_at <= self.nothing_read_past && shown_with < self.shown_in_piece
    }
}

const FIRST_PIECE_BYTES: u64 = 4;
const PIECE_BYTES: u64 = 512;
const TEXT_READ_WITHOUT_ITS_END: u64 = 300;

pub const fn piece_of(ends_at: u64) -> u64 {
    ends_at
        .saturating_sub(FIRST_PIECE_BYTES)
        .div_ceil(PIECE_BYTES)
}

const fn end_of_piece(piece: u64) -> u64 {
    piece
        .saturating_mul(PIECE_BYTES)
        .saturating_add(FIRST_PIECE_BYTES)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prefix {
    hash: u64,
    declared_at: u64,
}

pub struct PropertyList<'o> {
    characters: ListCharacters<'o>,
    open: Vec<u64>,
    prefixes: Vec<Prefix>,
    entities_may_be_declared: bool,
    a_root_was_read: bool,
    a_document_type_was_read: bool,
    is_described_elsewhere_too: bool,
    a_part_was_declared: bool,
    first_token_at: u64,
    fault_in_this_token: bool,
    ill_formed: Option<IllFormed>,
}

struct Tag {
    name: ShortName,
    hash: u64,
    prefix: Option<u64>,
}

impl<'o> PropertyList<'o> {
    pub fn read_from(list: Object<'o>) -> Result<Self, InputError> {
        let characters = ListCharacters::of(list)?;
        Ok(Self {
            first_token_at: characters.at(),
            characters,
            open: Vec::new(),
            prefixes: Vec::new(),
            entities_may_be_declared: false,
            a_root_was_read: false,
            a_document_type_was_read: false,
            is_described_elsewhere_too: false,
            a_part_was_declared: false,
            fault_in_this_token: false,
            ill_formed: None,
        })
    }

    pub fn first_fault_in(list: Object<'o>) -> Result<Option<IllFormed>, InputError> {
        let mut read = Self::read_from(list)?;
        while read.ill_formed.is_none() {
            if read.next()?.is_none() {
                break;
            }
        }
        Ok(read.ill_formed)
    }

    pub const fn characters(&self) -> &ListCharacters<'o> {
        &self.characters
    }

    pub fn next(&mut self) -> Result<Option<Placed>, InputError> {
        self.fault_in_this_token = false;
        let starts_at = self.characters.at();
        let Some(first) = self.characters.peeked()? else {
            if !self.open.is_empty() || !self.a_root_was_read {
                self.ended_early(starts_at);
            }
            return Ok(None);
        };
        let is_behind_the_root = self.open.is_empty() && self.a_root_was_read;
        let token = if first.ascii == b'<' {
            let token = self.markup(starts_at)?;
            if self.fault_in_this_token && self.ill_formed.is_none() {
                let markup = self.characters.read_again_from(starts_at);
                let shown = if is_behind_the_root {
                    piece_the_markup_starts_in(markup, self.characters.at())?
                } else {
                    piece_the_markup_ends_in(markup, self.characters.at())?
                };
                self.is_ill_formed(starts_at, shown);
            }
            token
        } else {
            self.text(starts_at)?
        };
        Ok(Some(Placed {
            token,
            ends_at: self.characters.at(),
        }))
    }

    fn is_ill_formed(&mut self, nothing_read_past: u64, shown_in_piece: u64) {
        self.ill_formed.get_or_insert(IllFormed {
            nothing_read_past,
            shown_in_piece,
        });
    }

    fn ended_early(&mut self, from: u64) {
        self.is_ill_formed(from, u64::MAX);
    }

    fn markup(&mut self, starts_at: u64) -> Result<Token, InputError> {
        self.characters.next()?;
        match self.characters.peeked()?.map(|next| next.ascii) {
            None => {
                self.ended_early(starts_at);
                Ok(Token::Other)
            }
            Some(b'/') => {
                self.characters.next()?;
                self.end_tag(starts_at)
            }
            Some(b'?') => {
                self.characters.next()?;
                self.instruction(starts_at)
            }
            Some(b'!') => {
                self.characters.next()?;
                self.declaration(starts_at)
            }
            Some(first) if starts_a_name(first) => self.start_tag(starts_at),
            Some(_) => {
                self.fault_in_this_token = true;
                Ok(Token::Other)
            }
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
            self.fault_in_this_token |= !next.is_allowed;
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

    fn start_tag(&mut self, starts_at: u64) -> Result<Token, InputError> {
        let depth = u64::try_from(self.open.len()).unwrap_or(u64::MAX);
        self.fault_in_this_token |= self.open.is_empty() && self.a_root_was_read;
        self.a_root_was_read = true;
        while self
            .prefixes
            .last()
            .is_some_and(|prefix| prefix.declared_at >= depth)
        {
            self.prefixes.pop();
        }
        let tag = self.name()?;
        let is_empty = self.attributes(starts_at, depth)?;
        if !is_empty {
            if self.open.len() < DEEPEST_ELEMENT {
                self.open.push(tag.hash);
            } else {
                self.fault_in_this_token = true;
            }
        }
        let name_is_whole = self.prefixes.len() >= MOST_PREFIXES_KEPT
            || tag
                .prefix
                .is_none_or(|prefix| self.prefixes.iter().any(|declared| declared.hash == prefix));
        Ok(Token::Start {
            name: tag.name,
            depth,
            is_empty,
            name_is_whole,
        })
    }

    fn attributes(&mut self, starts_at: u64, depth: u64) -> Result<bool, InputError> {
        let mut met = [0u64; MOST_ATTRIBUTES_COMPARED];
        let mut count = 0usize;
        loop {
            let spaced = self.skip_spaces()?;
            let Some(next) = self.characters.peeked()? else {
                self.ended_early(starts_at);
                return Ok(false);
            };
            match next.ascii {
                b'>' => {
                    self.characters.next()?;
                    return Ok(false);
                }
                b'/' => {
                    self.characters.next()?;
                    if self.next_is(b'>')? {
                        return Ok(true);
                    }
                    self.fault_in_this_token = true;
                }
                b'<' => {
                    self.fault_in_this_token = true;
                    return Ok(false);
                }
                first if starts_a_name(first) => {
                    self.fault_in_this_token |= !spaced;
                    let attribute = self.name()?;
                    let known = met.get(..count).unwrap_or(&met);
                    self.fault_in_this_token |= known.contains(&attribute.hash);
                    if let Some(slot) = met.get_mut(count) {
                        *slot = attribute.hash;
                        count = count.saturating_add(1);
                    }
                    self.attribute_value(starts_at)?;
                    self.keep_a_prefix_declared_by(&attribute, depth);
                }
                _ => {
                    self.fault_in_this_token = true;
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

    fn attribute_value(&mut self, starts_at: u64) -> Result<(), InputError> {
        self.skip_spaces()?;
        if !self.next_is(b'=')? {
            self.fault_in_this_token = true;
            return Ok(());
        }
        self.skip_spaces()?;
        let quote = match self.characters.peeked()? {
            Some(next) if matches!(next.ascii, b'"' | b'\'') => next.ascii,
            _ => {
                self.fault_in_this_token = true;
                return Ok(());
            }
        };
        self.characters.next()?;
        let mut reference = None;
        while let Some(next) = self.characters.next()? {
            self.fault_in_this_token |= !next.is_allowed;
            if next.ascii == quote {
                self.fault_in_this_token |= reference.is_some();
                return Ok(());
            }
            self.fault_in_this_token |= next.ascii == b'<';
            reference = match (reference, next.ascii) {
                (None, b'&') => Some(ReferredTo::EMPTY),
                (None, _) => None,
                (Some(name), b';') => {
                    self.fault_in_this_token |= !self.may_be_referred_to(&name);
                    None
                }
                (Some(mut name), ascii) => {
                    name.push(ascii);
                    Some(name)
                }
            };
        }
        self.ended_early(starts_at);
        Ok(())
    }

    fn end_tag(&mut self, starts_at: u64) -> Result<Token, InputError> {
        let tag = self.name()?;
        self.skip_spaces()?;
        while !self.next_is(b'>')? {
            self.fault_in_this_token = true;
            match self.characters.peeked()? {
                None => {
                    self.ended_early(starts_at);
                    break;
                }
                Some(next) if next.ascii == b'<' => break,
                Some(_) => {
                    self.characters.next()?;
                }
            }
        }
        self.fault_in_this_token |= self.open.last() != Some(&tag.hash);
        self.open.pop();
        Ok(Token::End {
            depth: u64::try_from(self.open.len()).unwrap_or(u64::MAX),
        })
    }

    fn instruction(&mut self, starts_at: u64) -> Result<Token, InputError> {
        let is_first = starts_at == self.first_token_at;
        let target = self.name()?;
        let goes_on_well = self
            .characters
            .peeked()?
            .is_some_and(|next| is_space(next.ascii))
            || self.closes_the_declaration()?;
        self.fault_in_this_token |= target.name.length == 0 || !goes_on_well;
        if target.name.is_in_any_case(b"xml") && target.prefix.is_none() {
            if is_first && target.name.is(b"xml") {
                self.list_declaration()?;
            } else {
                self.fault_in_this_token = true;
            }
        }
        self.skip_past(b"?>", starts_at)?;
        Ok(Token::Other)
    }

    fn list_declaration(&mut self) -> Result<(), InputError> {
        let is_whole = self.whole_declaration()?;
        self.fault_in_this_token |= !is_whole;
        Ok(())
    }

    fn whole_declaration(&mut self) -> Result<bool, InputError> {
        if !self.skip_spaces()? || !self.passes_word(b"version")? {
            return Ok(false);
        }
        let Some(version) = self.quoted_after_equals(|byte| matches!(byte, b'0'..=b'9' | b'.'))?
        else {
            return Ok(false);
        };
        let [b'1', b'.', minor @ ..] = version.as_slice() else {
            return Ok(false);
        };
        if minor.contains(&b'.') {
            return Ok(false);
        }
        let spaced = self.skip_spaces()?;
        if self.closes_the_declaration()? {
            return Ok(true);
        }
        if !spaced {
            return Ok(false);
        }
        if self.next_starts_a_word_with(b'e')? {
            if !self.passes_word(b"encoding")? {
                return Ok(false);
            }
            let Some(mut encoding) = self.quoted_after_equals(is_in_an_encoding_name)? else {
                return Ok(false);
            };
            encoding.make_ascii_uppercase();
            let is_known = self.characters.are_said_to_be_in(&encoding);
            if !is_known || !encoding.first().is_some_and(u8::is_ascii_alphabetic) {
                return Ok(false);
            }
            let spaced = self.skip_spaces()?;
            if self.closes_the_declaration()? {
                return Ok(true);
            }
            if !spaced {
                return Ok(false);
            }
        }
        if !self.passes_word(b"standalone")? {
            return Ok(false);
        }
        let answer = self.quoted_after_equals(|byte| byte.is_ascii_lowercase())?;
        if !matches!(answer.as_deref(), Some(b"yes" | b"no")) {
            return Ok(false);
        }
        self.skip_spaces()?;
        self.closes_the_declaration()
    }

    fn next_starts_a_word_with(&mut self, first: u8) -> Result<bool, InputError> {
        Ok(self
            .characters
            .peeked()?
            .is_some_and(|next| next.ascii == first))
    }

    fn closes_the_declaration(&mut self) -> Result<bool, InputError> {
        let mut ahead = self.characters.clone();
        let mark = [ahead.next()?, ahead.next()?].map(|next| next.map(|next| next.ascii));
        Ok(mark == [Some(b'?'), Some(b'>')])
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

    fn declaration(&mut self, starts_at: u64) -> Result<Token, InputError> {
        match self.characters.peeked()?.map(|next| next.ascii) {
            Some(b'-') => {
                self.characters.next()?;
                self.fault_in_this_token |= !self.next_is(b'-')?;
                let looks_ended_before_it_is = self.open.is_empty();
                self.comment(starts_at, looks_ended_before_it_is)?;
            }
            Some(b'[') => {
                self.characters.next()?;
                self.fault_in_this_token |= self.open.is_empty();
                self.skip_past(b"]]>", starts_at)?;
            }
            _ => self.document_type(starts_at)?,
        }
        Ok(Token::Other)
    }

    fn comment(
        &mut self,
        starts_at: u64,
        looks_ended_before_it_is: bool,
    ) -> Result<(), InputError> {
        let mut looks_ended_at = None;
        let mut passed = 0u32;
        let mut dashes = 0u32;
        while let Some(next) = self.characters.next()? {
            self.fault_in_this_token |= !next.is_allowed;
            if looks_ended_before_it_is && next.ascii == b'>' && passed == dashes && passed < 2 {
                looks_ended_at = Some(self.characters.at());
            }
            match next.ascii {
                b'-' => {
                    self.fault_in_this_token |= dashes >= 2;
                    dashes = dashes.saturating_add(1);
                }
                b'>' if dashes >= 2 => {
                    if let Some(end) = looks_ended_at
                        && piece_of(end) < piece_of(self.characters.at())
                    {
                        self.is_ill_formed(starts_at, piece_of(end));
                    }
                    return Ok(());
                }
                _ => {
                    self.fault_in_this_token |= dashes >= 2;
                    dashes = 0;
                }
            }
            passed = passed.saturating_add(1);
        }
        self.is_ill_formed(starts_at, looks_ended_at.map_or(u64::MAX, piece_of));
        Ok(())
    }

    fn passes_quoted(&mut self, may_hold: impl Fn(u8) -> bool) -> Result<bool, InputError> {
        let Some(quote) = self.a_quote()? else {
            return Ok(false);
        };
        while !self.next_is(quote)? {
            let Some(next) = self.characters.peeked()? else {
                return Ok(false);
            };
            self.fault_in_this_token |= !next.is_allowed;
            if !may_hold(next.ascii) {
                return Ok(false);
            }
            self.characters.next()?;
        }
        Ok(true)
    }

    fn text(&mut self, starts_at: u64) -> Result<Token, InputError> {
        let mut value = ShortName::EMPTY;
        let mut unread_from = starts_at;
        let starts_with_a_reference = !self.open.is_empty()
            && self
                .characters
                .peeked()?
                .is_some_and(|first| first.ascii == b'&');
        if starts_with_a_reference {
            let Some(referred) = self.character_referred_to(starts_at)? else {
                return self.reference_to_an_entity();
            };
            value.push(referred);
            unread_from = self.characters.at();
        }
        let mut fault_at = None;
        let mut brackets = 0u32;
        loop {
            if !self.open.is_empty() && value.length >= LONGEST_NAME_KEPT {
                let passed = self.characters.pass_plain_text(is_plain_in_text);
                if passed > 0 {
                    value.length = value.length.saturating_add(passed);
                    brackets = 0;
                }
            }
            let Some(next) = self.characters.peeked()? else {
                break;
            };
            match next.ascii {
                b'<' => {
                    if !next.is_allowed {
                        fault_at.get_or_insert(next.at);
                    }
                    break;
                }
                b'&' if !self.open.is_empty() => {
                    if !next.is_allowed {
                        fault_at.get_or_insert(next.at);
                    }
                    self.settle_a_fault_in_text(fault_at.take(), unread_from, Some(next.at));
                    let Some(referred) = self.character_referred_to(unread_from)? else {
                        return Ok(Token::Text { value });
                    };
                    value.push(referred);
                    unread_from = self.characters.at();
                    continue;
                }
                _ => {}
            }
            self.characters.pass_the_one_peeked();
            let ends_a_section = next.ascii == b'>' && brackets >= 2;
            brackets = if next.ascii == b']' {
                brackets.saturating_add(1)
            } else {
                0
            };
            if (!next.is_allowed || ends_a_section || self.lies_outside_the_root(next))
                && fault_at.is_none()
            {
                fault_at = Some(next.at);
            }
            value.push(next.ascii);
        }
        let markup_at = self.characters.peeked()?.map(|next| next.at);
        self.settle_a_fault_in_text(fault_at, unread_from, markup_at);
        Ok(Token::Text { value })
    }

    fn lies_outside_the_root(&self, character: Character) -> bool {
        self.open.is_empty() && !is_space(character.ascii)
    }

    fn settle_a_fault_in_text(
        &mut self,
        fault_at: Option<u64>,
        unread_from: u64,
        markup_at: Option<u64>,
    ) {
        let Some(fault_at) = fault_at else {
            return;
        };
        let piece = piece_of(fault_at.saturating_add(1));
        if self.open.is_empty() {
            let is_the_last_byte = self.characters.at() <= fault_at.saturating_add(1);
            let shown = if is_the_last_byte {
                u64::MAX
            } else {
                piece_of(fault_at.saturating_add(2))
            };
            self.is_ill_formed(unread_from, shown);
            return;
        }
        let markup_is_in_it =
            markup_at.is_some_and(|markup| piece_of(markup.saturating_add(1)) == piece);
        let waits = !markup_is_in_it
            && piece_of(unread_from.saturating_add(1)) == piece
            && end_of_piece(piece).saturating_sub(unread_from) < TEXT_READ_WITHOUT_ITS_END;
        self.is_ill_formed(unread_from, piece.saturating_add(u64::from(waits)));
    }

    fn reference_to_an_entity(&mut self) -> Result<Token, InputError> {
        self.characters.next()?;
        self.name()?;
        self.next_is(b';')?;
        Ok(Token::Other)
    }

    fn character_referred_to(&mut self, unread_from: u64) -> Result<Option<u8>, InputError> {
        let starts_at = self.characters.at();
        let mut ahead = self.characters.clone();
        ahead.next()?;
        let mut name = ReferredTo::EMPTY;
        let ended = loop {
            match ahead.next()? {
                Some(next) if next.ascii == b';' => break true,
                Some(next) if next.ascii == b'#' || goes_on_a_name(next.ascii) => {
                    name.push(next.ascii);
                }
                None | Some(_) => break false,
            }
        };
        let referred = if ended { name.character() } else { None };
        if ended && let Some(referred) = referred {
            let end = ahead.at();
            while self.characters.at() < end && self.characters.next()?.is_some() {}
            return Ok(Some(referred));
        }
        if !(ended && self.may_be_referred_to(&name)) && self.ill_formed.is_none() {
            let shown_in_piece = self
                .where_a_semicolon_follows()?
                .map_or(u64::MAX, |at| piece_of(at.saturating_add(1)));
            let text_shown_in_piece = if unread_from < starts_at {
                self.piece_showing_the_text_from(unread_from)?
            } else {
                0
            };
            self.is_ill_formed(starts_at, shown_in_piece.max(text_shown_in_piece));
        }
        Ok(None)
    }

    fn may_be_referred_to(&self, name: &ReferredTo) -> bool {
        name.character().is_some() || (name.is_a_name() && self.entities_may_be_declared)
    }

    fn piece_showing_the_text_from(&self, unread_from: u64) -> Result<u64, InputError> {
        let shown_unended = unread_from.saturating_add(TEXT_READ_WITHOUT_ITS_END);
        let mut ahead = self.characters.clone();
        while let Some(next) = ahead.next()? {
            if next.ascii == b'<' || next.at >= shown_unended {
                return Ok(piece_of(next.at.saturating_add(1).min(shown_unended)));
            }
        }
        Ok(u64::MAX)
    }

    fn where_a_semicolon_follows(&self) -> Result<Option<u64>, InputError> {
        let mut ahead = self.characters.clone();
        while let Some(next) = ahead.next()? {
            if next.ascii == b';' {
                return Ok(Some(next.at));
            }
        }
        Ok(None)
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
        let Some(next) = self
            .characters
            .peeked()?
            .filter(|next| next.ascii == wanted)
        else {
            return Ok(false);
        };
        self.fault_in_this_token |= !next.is_allowed;
        self.characters.next()?;
        Ok(true)
    }

    fn skip_past(&mut self, ending: &[u8], starts_at: u64) -> Result<(), InputError> {
        let (Some(first), Some(last)) = (ending.first(), ending.last()) else {
            return Ok(());
        };
        let wanted = ending.len().saturating_sub(1);
        let mut matched = 0usize;
        while let Some(next) = self.characters.next()? {
            self.fault_in_this_token |= !next.is_allowed;
            if matched >= wanted && next.ascii == *last {
                return Ok(());
            }
            matched = if next.ascii == *first {
                matched.saturating_add(1)
            } else {
                0
            };
        }
        self.ended_early(starts_at);
        Ok(())
    }
}

fn piece_the_markup_starts_in(
    mut markup: ListCharacters<'_>,
    read_to: u64,
) -> Result<u64, InputError> {
    markup.next()?;
    let is_waited_for = markup
        .next()?
        .is_some_and(|next| matches!(next.ascii, b'!' | b'?'));
    Ok(piece_of(if is_waited_for { read_to } else { markup.at() }))
}

fn piece_the_markup_ends_in(
    mut markup: ListCharacters<'_>,
    read_to: u64,
) -> Result<u64, InputError> {
    markup.next()?;
    let second = markup.peeked()?.map(|next| next.ascii);
    if matches!(second, Some(b'!' | b'?')) {
        return Ok(piece_of(read_to));
    }
    let mut keeps_quotes = second != Some(b'/');
    let mut quote = None;
    let mut an_end_was_met = false;
    while let Some(next) = markup.next()? {
        match (quote, next.ascii) {
            (_, b'<') if an_end_was_met => break,
            (_, b'<') => {
                keeps_quotes = true;
                quote = None;
            }
            (None, b'>') => return Ok(piece_of(markup.at())),
            (Some(_), b'>') => an_end_was_met = true,
            (Some(open), ascii) if ascii == open => quote = None,
            (None, b'"' | b'\'') if keeps_quotes => quote = Some(next.ascii),
            _ => {}
        }
    }
    Ok(if an_end_was_met {
        piece_of(markup.at())
    } else {
        u64::MAX
    })
}

pub fn piece_showing_the_next_start(mut following: ListCharacters<'_>) -> Result<u64, InputError> {
    loop {
        let markup = following.clone();
        let Some(next) = following.next()? else {
            return Ok(u64::MAX);
        };
        if next.ascii != b'<' {
            continue;
        }
        let passed_over: &[u8] = match following.peeked()?.map(|next| next.ascii) {
            Some(b'!') => b"-->",
            Some(b'?') => b"?>",
            Some(first) if starts_a_name(first) => {
                return piece_the_markup_ends_in(markup, following.at());
            }
            _ => continue,
        };
        let mut matched = 0usize;
        while matched < passed_over.len() {
            let Some(next) = following.next()? else {
                return Ok(u64::MAX);
            };
            matched = match passed_over.get(matched) {
                Some(wanted) if *wanted == next.ascii => matched.saturating_add(1),
                _ if passed_over.first() == Some(&next.ascii) => 1,
                _ => 0,
            };
        }
    }
}

pub fn piece_showing_the_next_node(mut following: ListCharacters<'_>) -> Result<u64, InputError> {
    let starts_at = following.at();
    let shown_unended = piece_of(starts_at.saturating_add(TEXT_READ_WITHOUT_ITS_END));
    match following.peeked()?.map(|next| next.ascii) {
        None => return Ok(u64::MAX),
        Some(b'<') => {
            let mut ahead = following.clone();
            while ahead.next()?.is_some_and(|next| next.ascii != b'>') {}
            return piece_the_markup_ends_in(following, ahead.at());
        }
        Some(_) => {}
    }
    while let Some(next) = following.peeked()? {
        let shown = piece_of(next.at.saturating_add(1));
        if next.ascii == b'<' || shown >= shown_unended {
            return Ok(shown.min(shown_unended));
        }
        following.next()?;
    }
    Ok(
        if following.at() >= starts_at.saturating_add(TEXT_READ_WITHOUT_ITS_END) {
            shown_unended
        } else {
            u64::MAX
        },
    )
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

    fn is_a_name(&self) -> bool {
        self.name.length > 0
            && self
                .name
                .bytes
                .first()
                .is_some_and(|first| starts_a_name(*first))
            && self
                .name
                .bytes
                .iter()
                .take(self.name.length)
                .all(|byte| goes_on_a_name(*byte))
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
    matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r')
        && !matches!(byte, b'<' | b'&' | b']' | b'>')
}

pub const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_in_an_encoding_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

const fn is_in_a_public_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b' ' | b'\r'
                | b'\n'
                | b'-'
                | b'\''
                | b'('
                | b')'
                | b'+'
                | b','
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b';'
                | b'!'
                | b'*'
                | b'#'
                | b'@'
                | b'$'
                | b'_'
                | b'%'
        )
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
