use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::utf_16::{NOT_ASCII, ascii_of_one};

mod decodable_lines;

use decodable_lines::DecodableLines;

const BYTES_READ_TOGETHER: u64 = 16 * 1024;
const BYTES_READ_BEFORE_WHAT_IS_WANTED: u64 = BYTES_READ_TOGETHER / 2;
const BYTES_COMPARED_TOGETHER: usize = 1024;
const CHARACTERS_CHARGED_TOGETHER: u64 = 256;
const CHARACTERS_A_CHARACTER_CHECKED_COSTS: u64 = 1;
const CHARACTERS_A_LINE_CHECKED_COSTS: u64 = 4;
const BYTES_OF_A_UTF_16_UNIT: u64 = 2;
const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex";
const BINHEX_ALPHABET: &[u8] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
const BINHEX_CHARACTERS_SHOWN: usize = 48;
const UUENCODED_LINE_START: &[u8] = b"begin";
const SCRIPT_START: &[u8] = b"#@~^";
const SCRIPT_LENGTH_CHARACTERS: usize = 6;
const SCRIPT_LENGTH_ENDS: &[u8] = b"==";
const STARTS_A_LINE_OF_A_SHELL_ARCHIVE: u8 = b'X';
const DIGITS_OF_A_FILE_MODE: std::ops::RangeInclusive<u64> = 3..=7;
const ENCODED_NAME: &[u8] = b"-encoded";
const DATA_IN_BASE64: &[u8] = b"-base64";
const FULL_LINE: u64 = 45;
const VALUES_OF_A_CHARACTER: u8 = 64;
const CHARACTERS_A_DECODER_READS_AS_A_LINE: u64 = 254;
const BASE64_CHARACTERS_DECODED_TOGETHER: u8 = 4;
pub(crate) const CHECKSUM_AND_PADDING_CHARACTERS: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodedText {
    BinHex,
    Uuencoded,
    UuencodedAnnouncedOtherwise,
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Characters {
    OneByte,
    Utf16LittleEndian,
    Utf16BigEndian,
}

impl Characters {
    const fn bytes_each(self) -> u64 {
        match self {
            Self::OneByte => 1,
            Self::Utf16LittleEndian | Self::Utf16BigEndian => BYTES_OF_A_UTF_16_UNIT,
        }
    }
}

pub struct EncodedDataInAText<'o> {
    text: Object<'o>,
    held: Vec<u8>,
    held_from: u64,
    quotes: fn(u8) -> bool,
}

impl<'o> EncodedDataInAText<'o> {
    #[must_use]
    pub const fn new(text: Object<'o>) -> Self {
        Self {
            text,
            held: Vec::new(),
            held_from: 0,
            quotes,
        }
    }

    #[must_use]
    pub fn in_a_shell_archive_too(self) -> Self {
        Self {
            quotes: quotes_or_is_of_a_shell_archive,
            ..self
        }
    }

    pub fn starts_at(&mut self, encoded: EncodedText, mark_at: u64) -> Result<bool, InputError> {
        let characters = match (self.byte(mark_at)?, self.byte(mark_at.saturating_add(1))?) {
            (Some(0), _) => Characters::Utf16BigEndian,
            (_, Some(0)) => Characters::Utf16LittleEndian,
            _ => Characters::OneByte,
        };
        let mut reading = Reading {
            text: self,
            characters,
            at: mark_at,
            uncharged: 0,
        };
        let shown = match encoded {
            EncodedText::BinHex => reading.binhex_data_starts()?,
            EncodedText::Script => reading.an_encoded_script_starts()?,
            EncodedText::Uuencoded => reading.uuencoded_lines_start()?,
            EncodedText::UuencodedAnnouncedOtherwise => {
                reading.uuencoded_lines_start_announced_otherwise()?
            }
        };
        reading.charge()?;
        Ok(shown)
    }

    #[inline]
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        match self.held_byte(at) {
            Some(byte) => Ok(Some(byte)),
            None => self.byte_read_from_the_text(at),
        }
    }

    #[inline]
    fn held_byte(&self, at: u64) -> Option<u8> {
        let within = usize::try_from(at.checked_sub(self.held_from)?).ok()?;
        self.held.get(within).copied()
    }

    #[cold]
    fn byte_read_from_the_text(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        if at >= self.text.length() {
            return Ok(None);
        }
        let from = at.saturating_sub(BYTES_READ_BEFORE_WHAT_IS_WANTED);
        let length = self
            .text
            .length()
            .saturating_sub(from)
            .min(BYTES_READ_TOGETHER);
        self.held.clear();
        self.held.resize(usize::try_from(length).unwrap_or(0), 0);
        self.held_from = from;
        self.text.read_at(from, &mut self.held)?;
        Ok(self.held_byte(at))
    }

    fn holds_the_same_bytes(
        &self,
        (first, second): (u64, u64),
        length: u64,
    ) -> Result<bool, InputError> {
        if second.saturating_add(length) > self.text.length() {
            return Ok(false);
        }
        let mut compared = 0;
        while compared < length {
            let left = usize::try_from(length.saturating_sub(compared)).unwrap_or(usize::MAX);
            let mut one = [0; BYTES_COMPARED_TOGETHER];
            let mut other = [0; BYTES_COMPARED_TOGETHER];
            let together = left.min(BYTES_COMPARED_TOGETHER);
            let (one, _) = one.split_at_mut(together);
            let (other, _) = other.split_at_mut(together);
            self.text.read_at(first.saturating_add(compared), one)?;
            self.text.read_at(second.saturating_add(compared), other)?;
            if one != other {
                return Ok(false);
            }
            compared = compared.saturating_add(ObjectBytes::length(&*one));
        }
        Ok(true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Uuencoding,
    Base64,
}

struct LinePrefix {
    start: u64,
    starts_the_text: bool,
}

struct Reading<'r, 'o> {
    text: &'r mut EncodedDataInAText<'o>,
    characters: Characters,
    at: u64,
    uncharged: u64,
}

impl Reading<'_, '_> {
    #[inline]
    fn character_at(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        self.also_worked_on(1)?;
        match self.characters {
            Characters::OneByte => self.text.byte(at),
            Characters::Utf16LittleEndian => self.unit_at(at, u16::from_le_bytes),
            Characters::Utf16BigEndian => self.unit_at(at, u16::from_be_bytes),
        }
    }

    #[inline]
    fn also_worked_on(&mut self, characters: u64) -> Result<(), InputError> {
        self.uncharged = self.uncharged.saturating_add(characters);
        if self.uncharged >= CHARACTERS_CHARGED_TOGETHER {
            self.charge()?;
        }
        Ok(())
    }

    fn unit_at(&mut self, at: u64, unit: fn([u8; 2]) -> u16) -> Result<Option<u8>, InputError> {
        let Some(first) = self.text.byte(at)? else {
            return Ok(None);
        };
        Ok(self
            .text
            .byte(at.saturating_add(1))?
            .map(|second| ascii_of_one(unit([first, second]))))
    }

    #[cold]
    fn charge(&mut self) -> Result<(), InputError> {
        let characters = std::mem::take(&mut self.uncharged);
        self.text
            .text
            .work()
            .charge_setup_within_the_budget(SetupWork::EncodedTextRead { characters })
    }

    #[inline]
    fn peek(&mut self) -> Result<Option<u8>, InputError> {
        self.character_at(self.at)
    }

    const fn step(&mut self) {
        self.at = self.at.saturating_add(self.characters.bytes_each());
    }

    fn takes(&mut self, wanted: &[u8]) -> Result<bool, InputError> {
        let from = self.at;
        for expected in wanted {
            if self.peek()? != Some(*expected) {
                self.at = from;
                return Ok(false);
            }
            self.step();
        }
        Ok(true)
    }

    fn pass_while(&mut self, allowed: impl Fn(u8) -> bool) -> Result<u64, InputError> {
        let mut characters = 0u64;
        while self.peek()?.is_some_and(&allowed) {
            self.step();
            characters = characters.saturating_add(1);
        }
        Ok(characters)
    }

    fn holds_next(
        &mut self,
        characters: usize,
        allowed: impl Fn(u8) -> bool,
    ) -> Result<bool, InputError> {
        for _ in 0..characters {
            if !self.peek()?.is_some_and(&allowed) {
                return Ok(false);
            }
            self.step();
        }
        Ok(true)
    }

    fn line_ends_here(&mut self) -> Result<bool, InputError> {
        Ok(self.peek()?.is_none_or(ends_a_line))
    }

    fn next_line(&mut self) -> Result<bool, InputError> {
        self.pass_while(|character| !ends_a_line(character))?;
        let returned = self.takes(b"\r")?;
        Ok(self.takes(b"\n")? || returned)
    }

    fn line_prefix(&mut self) -> Result<Option<LinePrefix>, InputError> {
        let quotes = self.text.quotes;
        let mut start = self.at;
        loop {
            let Some(before) = start.checked_sub(self.characters.bytes_each()) else {
                return Ok(Some(LinePrefix {
                    start,
                    starts_the_text: start == self.at,
                }));
            };
            match self.character_at(before)? {
                Some(character) if ends_a_line(character) => {
                    return Ok(Some(LinePrefix {
                        start,
                        starts_the_text: false,
                    }));
                }
                Some(character) if quotes(character) => start = before,
                _ if self.is_after_a_byte_order_mark(start)? => {
                    return Ok(Some(LinePrefix {
                        start,
                        starts_the_text: start == self.at,
                    }));
                }
                _ => return Ok(None),
            }
        }
    }

    fn is_after_a_byte_order_mark(&mut self, at: u64) -> Result<bool, InputError> {
        if self.characters != Characters::OneByte {
            return Ok(at == BYTES_OF_A_UTF_16_UNIT && self.character_at(0)? == Some(NOT_ASCII));
        }
        if at != ObjectBytes::length(UTF_8_MARK) {
            return Ok(false);
        }
        for (place, byte) in (0..).zip(UTF_8_MARK) {
            if self.character_at(place)? != Some(*byte) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn binhex_data_starts(&mut self) -> Result<bool, InputError> {
        if !self.takes(BINHEX_NOTICE)? {
            return Ok(false);
        }
        if !self.is_the_last_notice_of_its_line()? {
            return Ok(false);
        }
        self.pass_while(|character| character.is_ascii_whitespace())?;
        Ok(self.takes(b":")?
            && self.holds_next(BINHEX_CHARACTERS_SHOWN, |character| {
                BINHEX_ALPHABET.contains(&character)
            })?)
    }

    fn is_the_last_notice_of_its_line(&mut self) -> Result<bool, InputError> {
        loop {
            self.pass_while(|character| !ends_a_line(character) && character != b'(')?;
            if self.peek()? != Some(b'(') {
                return Ok(self.peek()?.is_some());
            }
            if self.takes(BINHEX_NOTICE)? {
                return Ok(false);
            }
            self.step();
        }
    }

    fn an_encoded_script_starts(&mut self) -> Result<bool, InputError> {
        Ok(self.takes(SCRIPT_START)?
            && self.holds_next(SCRIPT_LENGTH_CHARACTERS, is_base64)?
            && self.takes(SCRIPT_LENGTH_ENDS)?)
    }

    fn uuencoded_lines_start(&mut self) -> Result<bool, InputError> {
        let mark_at = self.at;
        let Some(prefix) = self.line_prefix()? else {
            return Ok(false);
        };
        let Some(encoding) = self.encoding_begun()? else {
            return Ok(false);
        };
        if prefix.starts_the_text {
            return self.a_decoder_finds_data(encoding, mark_at);
        }
        if !self.names_a_file()? || !self.next_line()? {
            return Ok(false);
        }
        let prefixed = mark_at.saturating_sub(prefix.start);
        if !self
            .text
            .holds_the_same_bytes((prefix.start, self.at), prefixed)?
        {
            return Ok(false);
        }
        self.at = self.at.saturating_add(prefixed);
        let encoded = match encoding {
            Encoding::Base64 => self.bytes_a_base64_line_holds()?,
            Encoding::Uuencoding => self.bytes_a_uuencoded_line_holds()?,
        };
        Ok(encoded.is_some_and(|bytes| bytes >= FULL_LINE))
    }

    fn uuencoded_lines_start_announced_otherwise(&mut self) -> Result<bool, InputError> {
        let mark_at = self.at;
        let Some(encoding) = self.encoding_begun_in_any_letters()? else {
            return Ok(false);
        };
        if !self.names_a_file_after(is_blank)? || !self.next_line()? {
            return Ok(false);
        }
        let data_at = self.at;
        self.at = mark_at;
        let Some(prefix) = self.line_prefix()? else {
            return Ok(false);
        };
        let prefixed = mark_at.saturating_sub(prefix.start);
        if !self
            .text
            .holds_the_same_bytes((prefix.start, data_at), prefixed)?
        {
            return Ok(false);
        }
        self.at = data_at.saturating_add(prefixed);
        let encoded = match encoding {
            Encoding::Base64 => self.bytes_a_base64_line_holds()?,
            Encoding::Uuencoding => self.bytes_a_uuencoded_line_holds()?,
        };
        self.at = mark_at;
        Ok(encoded.is_some_and(|bytes| bytes > 0) && !self.uuencoded_lines_start()?)
    }

    fn encoding_begun_in_any_letters(&mut self) -> Result<Option<Encoding>, InputError> {
        if !self.takes_in_any_letters(UUENCODED_LINE_START)? {
            return Ok(None);
        }
        let name_was_encoded = self.takes_in_any_letters(ENCODED_NAME)?;
        let in_base64 = self.takes_in_any_letters(DATA_IN_BASE64)?;
        if !name_was_encoded {
            self.takes_in_any_letters(ENCODED_NAME)?;
        }
        Ok(Some(if in_base64 {
            Encoding::Base64
        } else {
            Encoding::Uuencoding
        }))
    }

    fn takes_in_any_letters(&mut self, wanted: &[u8]) -> Result<bool, InputError> {
        let from = self.at;
        for expected in wanted {
            if !self
                .peek()?
                .is_some_and(|character| character.eq_ignore_ascii_case(expected))
            {
                self.at = from;
                return Ok(false);
            }
            self.step();
        }
        Ok(true)
    }

    fn encoding_begun(&mut self) -> Result<Option<Encoding>, InputError> {
        if !self.takes(UUENCODED_LINE_START)? {
            return Ok(None);
        }
        let name_was_encoded = self.takes(ENCODED_NAME)?;
        let in_base64 = self.takes(DATA_IN_BASE64)?;
        if !name_was_encoded {
            self.takes(ENCODED_NAME)?;
        }
        if self.peek()? != Some(b' ') {
            return Ok(None);
        }
        Ok(Some(if in_base64 {
            Encoding::Base64
        } else {
            Encoding::Uuencoding
        }))
    }

    fn a_decoder_finds_data(
        &mut self,
        encoding: Encoding,
        mark_at: u64,
    ) -> Result<bool, InputError> {
        let header_at = self.at;
        if encoding == Encoding::Base64 {
            return Ok(self.next_line()? && self.base64_characters_follow()?);
        }
        for ends_the_header in [ends_a_line, is_a_line_feed] {
            self.at = header_at;
            if self.has_a_mode_and_a_name(ends_the_header)?
                && self.a_line_holds_bytes_by_its_first_character(ends_the_header)?
            {
                return Ok(true);
            }
        }
        self.at = header_at;
        if !self.next_line()? {
            return Ok(false);
        }
        let read_with_the_mark =
            CHARACTERS_A_DECODER_READS_AS_A_LINE.saturating_mul(self.characters.bytes_each());
        self.at = self.at.min(mark_at.saturating_add(read_with_the_mark));
        self.decodable_lines_follow()
    }

    fn has_a_mode_and_a_name(
        &mut self,
        ends_the_header: fn(u8) -> bool,
    ) -> Result<bool, InputError> {
        let is_between = |character| is_white_space(character) && !ends_the_header(character);
        self.pass_while(is_between)?;
        if !self.takes(b"+")? {
            self.takes(b"-")?;
        }
        let digits = self.pass_while(|digit| (b'0'..=b'7').contains(&digit))?;
        self.pass_while(is_between)?;
        Ok(digits > 0 && !self.peek()?.is_none_or(ends_the_header))
    }

    fn a_line_holds_bytes_by_its_first_character(
        &mut self,
        ends_the_header: fn(u8) -> bool,
    ) -> Result<bool, InputError> {
        self.pass_while(|character| !ends_the_header(character))?;
        self.pass_while(ends_a_line)?;
        Ok(self
            .peek()?
            .is_some_and(|first| first.wrapping_sub(b' ') % VALUES_OF_A_CHARACTER != 0))
    }

    fn base64_characters_follow(&mut self) -> Result<bool, InputError> {
        self.pass_while(|character| !is_base64(character))?;
        for _ in 0..BASE64_CHARACTERS_DECODED_TOGETHER {
            self.pass_while(|character| !is_base64(character) && character != b'=')?;
            if self.peek()?.is_none() {
                return Ok(false);
            }
            self.step();
        }
        Ok(true)
    }

    fn decodable_lines_follow(&mut self) -> Result<bool, InputError> {
        let mut lines = DecodableLines::default();
        while let Some(character) = self.peek()? {
            if ends_a_line(character) {
                self.next_line()?;
                self.also_worked_on(CHARACTERS_A_LINE_CHECKED_COSTS)?;
                if lines.are_shown_once_the_line_ends() {
                    return Ok(true);
                }
            } else {
                if lines.characters_in_the_line() >= CHARACTERS_A_DECODER_READS_AS_A_LINE
                    && lines.are_shown_once_the_line_ends()
                {
                    return Ok(true);
                }
                lines.take(character);
                self.also_worked_on(CHARACTERS_A_CHARACTER_CHECKED_COSTS)?;
                self.step();
            }
        }
        Ok(lines.are_shown_once_the_line_ends())
    }

    fn names_a_file(&mut self) -> Result<bool, InputError> {
        self.names_a_file_after(|character| character == b' ')
    }

    fn names_a_file_after(&mut self, space: fn(u8) -> bool) -> Result<bool, InputError> {
        if self.pass_while(space)? == 0 {
            return Ok(false);
        }
        let digits = self.pass_while(|digit| (b'0'..=b'7').contains(&digit))?;
        Ok(DIGITS_OF_A_FILE_MODE.contains(&digits)
            && self.pass_while(space)? > 0
            && !self.line_ends_here()?)
    }

    fn bytes_a_uuencoded_line_holds(&mut self) -> Result<Option<u64>, InputError> {
        let Some(length) = self.peek()? else {
            return Ok(None);
        };
        self.step();
        let encoded = u64::from(length.wrapping_sub(b' '));
        if !(1..=FULL_LINE).contains(&encoded) {
            return Ok(None);
        }
        let needed = encoded.div_ceil(3).saturating_mul(4);
        let most = needed.saturating_add(CHECKSUM_AND_PADDING_CHARACTERS);
        let mut characters = 0u64;
        while characters <= most
            && self
                .peek()?
                .is_some_and(|character| (b' '..=b'`').contains(&character))
        {
            self.step();
            characters = characters.saturating_add(1);
        }
        let whole = (needed..=most).contains(&characters) && self.line_ends_here()?;
        Ok(whole.then_some(encoded))
    }

    fn bytes_a_base64_line_holds(&mut self) -> Result<Option<u64>, InputError> {
        let encoded = self.pass_while(is_base64)?;
        let padding = self.pass_while(|character| character == b'=')?;
        self.pass_while(is_blank)?;
        let whole = padding <= 2
            && encoded.saturating_add(padding).is_multiple_of(4)
            && self.line_ends_here()?;
        Ok(whole.then_some(encoded.saturating_mul(3) / 4))
    }
}

const fn ends_a_line(character: u8) -> bool {
    matches!(character, b'\n' | b'\r')
}

const fn is_a_line_feed(character: u8) -> bool {
    character == b'\n'
}

const fn is_white_space(character: u8) -> bool {
    is_blank(character) || ends_a_line(character)
}

const fn is_blank(character: u8) -> bool {
    matches!(character, b' ' | b'\t' | b'\x0b' | b'\x0c')
}

const fn quotes(character: u8) -> bool {
    matches!(character, b' ' | b'\t' | b'>' | b'|')
}

const fn quotes_or_is_of_a_shell_archive(character: u8) -> bool {
    quotes(character) || character == STARTS_A_LINE_OF_A_SHELL_ARCHIVE
}

pub(crate) fn characters_before_a_quoted_line(line: &[u8]) -> usize {
    line.iter()
        .take_while(|character| quotes_or_is_of_a_shell_archive(**character))
        .count()
}

const fn is_base64(character: u8) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, b'+' | b'/')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;
    use memchr::memmem;

    use super::*;

    const UUENCODED: &[u8] = b"begin 644 words.txt\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
    const BASE64: &[u8] = b"begin-base64 644 words.txt\nZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg\n====\n";
    const NAMED_IN_BASE64: &[u8] = b"begin-encoded 644 YSBuYW1l\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
    const SHORT: &[u8] = b"begin 644 words.txt\n%=V]R9',`\n`\nend\n";
    const BINHEX: &[u8] = b"(This file must be converted with BinHex 4.0)\r\r:#de39dPNEf`ZFfPd!&0*9#&6593K!*!%#aJ!N!3jU90*9#%!!`!!#aKb6'&e!I)\r";
    const SCRIPT: &[u8] = b"'**Start Encode**#@~^DgAAAA==\\ko$K6,JCJPAAA==^#~@";

    fn encoded_part_in(text: &[u8]) -> Option<EncodedText> {
        let object = Object::held(text.to_vec(), WorkMeter::unlimited());
        let mut data = EncodedDataInAText::new(object);
        [
            (EncodedText::BinHex, BINHEX_NOTICE),
            (EncodedText::Script, SCRIPT_START),
            (EncodedText::Uuencoded, UUENCODED_LINE_START),
        ]
        .into_iter()
        .find(|(encoded, mark)| {
            memmem::find_iter(text, mark).any(|at| {
                data.starts_at(*encoded, u64::try_from(at).unwrap())
                    .unwrap()
            })
        })
        .map(|(encoded, _)| encoded)
    }

    fn after(lead: &[u8], part: &[u8]) -> Vec<u8> {
        [lead, part].concat()
    }

    #[test]
    fn an_encoded_part_is_found_at_the_start_of_a_text_and_after_other_lines() {
        for (part, encoded) in [
            (UUENCODED, EncodedText::Uuencoded),
            (BASE64, EncodedText::Uuencoded),
            (NAMED_IN_BASE64, EncodedText::Uuencoded),
            (BINHEX, EncodedText::BinHex),
            (SCRIPT, EncodedText::Script),
        ] {
            let long = b"a line of a long text\n".repeat(5_000);
            for lead in [&b""[..], b"Here is the file.\n\n", b"Line\r\n", &long] {
                assert_eq!(encoded_part_in(&after(lead, part)), Some(encoded));
            }
        }
        let windows = String::from_utf8_lossy(UUENCODED).replace('\n', "\r\n");
        assert_eq!(
            encoded_part_in(windows.as_bytes()),
            Some(EncodedText::Uuencoded)
        );
    }

    #[test]
    fn an_example_too_short_for_a_full_line_is_an_encoded_part_only_at_the_start() {
        assert_eq!(encoded_part_in(SHORT), Some(EncodedText::Uuencoded));
        assert_eq!(encoded_part_in(&after(b"For example:\n", SHORT)), None);
    }

    #[test]
    fn an_encoded_part_starts_a_line_of_its_own() {
        assert_eq!(encoded_part_in(&after(b"we ", UUENCODED)), None);
    }

    #[test]
    fn text_that_only_begins_like_an_encoded_part_holds_none() {
        for text in [
            &b"begin transaction;\ncreate table zones (id int);\n"[..],
            b"begin work; INSERT INTO zones VALUES (1);\n",
            b"begin 644 words.txt\n`\nend\n",
            b"begin 644 words.txt\n",
            b"begin 644 words.txt\n\n",
            b"begin 999 words.txt\n%=V]R9',`\n",
            b"begin 644\n%=V]R9',`\n",
            b"they begin 644 words.txt\n%=V]R9',`\n",
            b"(This file must be converted with BinHex 4.0) is the first line.\nThen data.\n",
            b"a script starts with #@~^ and its length\n",
            b"a script starts with #@~^ABCDEF without its padding\n",
            b"(This file must be converted with BinHex 4.0)\n\n: what follows here is prose and holds no data in BinHex\n",
            b"begin 644 \n%=V]R9',`\n",
            b"begin-base64 644 words.txt\nZW5\n",
            b"begin-base64 644 words.txt\n====\n",
            b"begin-encoded 644 YQ==\n",
            b"begin644 words.txt\n%=V]R9',`\n`\nend\n",
            b"> begin 644 words.txt\n> this is not encoded\n",
            b"begin 644 \nthis is not encoded\n",
            b"begin 644\r\nnot encoded\n",
            b"begin-hex 644 words.txt\nZW5jb2RlZCB3b3Jkcywg\n====\n",
            b"begin with an easy program.\nyou should be able to write\na program\n",
            b"begin foo!; bar! end\n",
            b"begin\n  work\nend\n",
            b"begin work\n\n\n\n\n\nend\n",
            b"begin work\n%=V]R\x01',`\n`\nend\n",
            b"begin work\nM96YC\n`\nend\n",
            b"#@~^D!AAAA==\\ko$K6,JCJPAAA==^#~@",
            b"(This file must be converted with BinHex 4.0)\n\n:#de39 and then words that are longer than data is\n",
            b"",
        ] {
            assert_eq!(encoded_part_in(text), None, "{text:?}");
        }
    }

    #[test]
    fn within_a_text_only_whole_lines_after_a_whole_header_are_an_encoded_part() {
        let line = "M96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@";
        let base64 = "ZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg";
        for (shown, lines) in [
            (true, format!("begin 644 a\n{line}\n")),
            (true, format!("begin 644 a\n{line}#\n")),
            (true, format!("begin 644 a\n{line}##\n")),
            (true, format!("begin 0100644 a\n{line}\n")),
            (true, format!("begin 644 a\r\n{line}\r\n")),
            (true, format!("begin-base64 644 a\n{base64}\n")),
            (true, format!("begin-base64 644 a\n{base64} \t\n")),
            (true, format!("begin-base64 644 a\n{base64}ZQ==\n")),
            (true, format!("begin-encoded-base64 644 YQ==\n{base64}\n")),
            (false, format!("begin 644 a\n{line}###\n")),
            (false, format!("begin 644 a\n{}\n", line.replace('@', ""))),
            (false, "begin 644 a\nthis is not encoded\n".to_owned()),
            (false, format!("begin 00100644 a\n{line}\n")),
            (false, format!("begin 44 a\n{line}\n")),
            (false, format!("begin 644 \n{line}\n")),
            (false, format!("begin-base64 644 a\n{base64}Z===\n")),
            (false, format!("begin-base64 644 a\n{base64}Z\n")),
            (false, format!("begin-base64 644 a\n{base64} a\n")),
        ] {
            let text = after(b"A letter:\n", lines.as_bytes());
            let found = shown.then_some(EncodedText::Uuencoded);
            assert_eq!(encoded_part_in(&text), found, "{lines}");
        }
    }

    #[test]
    fn a_block_announced_otherwise_has_a_mode_a_name_and_a_line_of_data() {
        let announces = |text: &[u8]| {
            let object = Object::held(text.to_vec(), WorkMeter::unlimited());
            crate::uuencoded_files::announces_a_block_otherwise(&object).unwrap()
        };
        let base64 = "ZW5jb2RlZCB3b3Jkcywg";
        for lines in [
            "begin\t644 a\n#0V%T\n".to_owned(),
            "begin\t644\ta\r\n#0V%T\r\n".to_owned(),
            "BEGIN 644 a\n#0V%T\n".to_owned(),
            "Begin 644 a\n#0V%T\n".to_owned(),
            "begin 644 a\n#0V%T\n".to_owned(),
            "> BEGIN 644 a\n> #0V%T\n".to_owned(),
            format!("BEGIN-BASE64 644 a\n{base64}\n"),
            format!("begin-base64\t644 a\n{base64}\n"),
        ] {
            let text = format!("A letter:\n{lines}");
            assert!(announces(text.as_bytes()), "{text}");
            let wide = |unit: fn(u16) -> [u8; 2]| -> Vec<u8> {
                text.encode_utf16().flat_map(unit).collect()
            };
            assert!(announces(&wide(u16::to_le_bytes)), "{text}");
            assert!(announces(&wide(u16::to_be_bytes)), "{text}");
        }
        let full = "M96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@";
        for lines in [
            format!("begin 644 a\n{full}\n"),
            "BEGIN\n  work\nEND\n".to_owned(),
            "BEGIN 644 a\nthis is not encoded\n".to_owned(),
            "BEGIN 644 a\n`\nend\n".to_owned(),
            "BEGIN 644\n#0V%T\n".to_owned(),
            "BEGIN 44 a\n#0V%T\n".to_owned(),
            "WE BEGIN 644 a\n#0V%T\n".to_owned(),
            "> BEGIN 644 a\n#0V%T\n".to_owned(),
            "BEGIN TRANSACTION;\nINSERT INTO zones VALUES (1);\n".to_owned(),
            "-----BEGIN CERTIFICATE-----\nZW5jb2RlZCB3b3Jkcywg\n".to_owned(),
        ] {
            let text = format!("A letter:\n{lines}");
            assert!(!announces(text.as_bytes()), "{text}");
        }
    }

    const SHORT_LINE: &str = "%=V]R9',`";

    fn starts_uuencoded(text: &[u8]) -> bool {
        let object = Object::held(text.to_vec(), WorkMeter::unlimited());
        EncodedDataInAText::new(object)
            .starts_at(EncodedText::Uuencoded, 0)
            .unwrap()
    }

    #[test]
    fn a_file_that_starts_like_uuencoding_is_named_whenever_uudecode_writes_data_from_it() {
        for header in [
            "begin 644 a",
            "begin 0 a",
            "begin 44 a",
            "begin 00100644 a",
            "begin  644\t a",
            "begin 644a",
            "begin +644 a",
            "begin -644 a",
            "begin 644 a name with spaces",
            "begin-encoded 644 YQ==",
        ] {
            for line in [
                "M96YC;V1E9\"!W;W)D<RP@",
                "%=V]R9',",
                "%=V]R9',`     ",
                "this is not encoded",
                "\u{a9}96YC;V1E9",
                "P96YC;V1E9\"!W;W)D<RP@",
            ] {
                for between in ["\n", "\r\n", "\r\r\n", "\n\n"] {
                    let text = format!("{header}{between}{line}\n");
                    assert!(starts_uuencoded(text.as_bytes()), "{text:?}");
                }
            }
        }
        for text in [
            "begin-base64 644 a\nZW5j\n",
            "begin-base64 644 a\nZW5jb2RlZ\n",
            "begin-base64 644 a\nZQ==\n",
            "begin-base64 644 a\n\nZW5j\n",
            "begin-base64 644 a\nZW4=ZW4=\n",
            "begin-base64 a\nZW5j\n",
            "begin-base64 644\nZW5j\n",
            "begin-base64 644 a\n> ZW5j\n",
            "begin-base64 644 a\nZ W 5 j\n",
            "begin-base64 644 a\n> Z\n> W\n> 5\n> j\n",
            "begin-base64 644\ra\nZW5j\n",
            "begin 644\ra\n%=V]R9',` #1\n",
            "begin 644 a\r b\n%=V]R9',` #1\n",
            "begin-base64-encoded 644 YQ==\nZW5jb2Rl \n",
            "begin-encoded-base64 644 YQ==\nZW5jb2Rl\n",
        ] {
            assert!(starts_uuencoded(text.as_bytes()), "{text:?}");
        }
    }

    #[test]
    fn a_file_that_starts_like_uuencoding_is_named_whenever_uudeview_finds_lines_in_it() {
        let full = "M96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n";
        let xx = "hRqxmN5AURqxmN5AURqxmN5AURqxmN5AURqxmN5AURqxmN5AURqxmN5AURqxm\n";
        for lines in [
            "%=V]R9',`\n`\nend\n".to_owned(),
            "%=V]R9',`\nend\n".to_owned(),
            "%=V]R9',\n`\nend\n".to_owned(),
            "%=V]R9',`x\n`\nend\n".to_owned(),
            "%=V]R9',`tail\n`\nend\n".to_owned(),
            "%=V&lt;9',`\n`\nend\n".to_owned(),
            "%&AMP;V]R9&gt;,`\n`\nend\n".to_owned(),
            format!("%=V]r9',`{}\n`\nend\n", "t".repeat(52)),
            "%=V]R9',` a tail with spaces\n`\nend\n".to_owned(),
            "%=V]r9',` \n`\nend\n".to_owned(),
            "%=V]r9',`\0 and a tail of any length\n`\nend\n".to_owned(),
            full.replace('<', "&LT;").replace('Y', "y") + "`\nend\n",
            full.replace('\n', "<br>\n") + "`\nend\n",
            "%=V]R9',`\n  \n\x0b\n\x0c\nend\n".to_owned(),
            "%=V]R9',\x7f\nend\n".to_owned(),
            "ZW5jb2RlZCB3b3Jkcywg\n".repeat(4),
            "Here it is.\nZW5jb2Rl\nZCB3b3Jk\ncywg\nZW5jbw== \n".to_owned(),
            "A".repeat(763),
            "ZW4=\nend\n".to_owned(),
            format!("{xx}+\nend\n"),
            format!("{}`\nend\n", full.replace('<', "&lt;")),
            format!("{}`\nend\n", full.replace('<', "&LT;")),
            format!("{}{}", full.replace('<', "&lt;"), full.repeat(3)),
            "ZW5jb2Rl\n\n".repeat(4),
            "ZW5jb2Rl\n\nZQ==\nend\n".to_owned(),
            "%=V]R9'\n`\nend\n".to_owned(),
            "\"=V\n \nend\n".to_owned(),
            format!("{}\nend\n", "]".repeat(82)),
            "%=V]R9',`\0 and a tail of any length\n`\nend\n".to_owned(),
            "$=V]R9'\n`\nend\n".to_owned(),
            "~=V]R9\nend\n%=V]R9',`\nend\n".to_owned(),
            "3RqxgNG+\n+\nend\n".to_owned(),
            format!("{full}`\nend"),
            format!("Content follows\n\n{full}`\nend\n"),
            full.repeat(4),
            xx.repeat(4),
            format!("{}%=V]R9',`\n", full.repeat(3)),
            format!("~{}\nend\n", "A".repeat(84)),
            format!("{}x\n`\nend\n", full.trim_end()),
            format!("%=V]R9',`\n!80``\n$=V]R9```\n{full}\nno line\n`\nend\n"),
        ] {
            for header in [
                "begin a.exe",
                "begin 644",
                "begin rw- a.exe",
                "begin 999 a",
                "begin-encoded a.exe",
            ] {
                let text = format!("{header}\n{lines}");
                assert!(starts_uuencoded(text.as_bytes()), "{text:?}");
            }
        }
        for lines in [
            full.repeat(3),
            format!("%=V]R9',`\n{}", full.repeat(3)),
            format!("{full}%=V]R9',`\n{}", full.repeat(2)),
            format!("%=V]R9',`\n!80``\n$=V]R9```\n{full}"),
            "%=V]R9',`\nnot a line\nend\n".to_owned(),
            "`\nend\n".to_owned(),
            "%=V]r9',`a tail with spaces\n`\nend\n".to_owned(),
            "%=V]R9',`\n  not a line\nend\n".to_owned(),
            full.repeat(2) + &"%=V]R9',`\n".repeat(2),
            format!("%=V]r9',`{}\n`\nend\n", "t".repeat(53)),
            format!("m{}\nend\n", full.trim_end().repeat(2)),
            format!("h{}\n`\nend\n", "A".repeat(20)),
            "ZW5jb2Rl\n".repeat(3),
            "ZW5jb2Rl\nnot base64\n".repeat(4),
            "ZW5=b2Rl\n".repeat(4),
            "ZW5j===\n".repeat(4),
            "A".repeat(762),
            "`\n".repeat(4),
            full.replace('<', "&quot;").repeat(4),
            "#=V\n`\nend\n".to_owned(),
            "%=V]R9\n`\nend\n".to_owned(),
            format!("{}\nend\n", "]".repeat(81)),
            "ZW5jb2Rl\nend\n".to_owned(),
            "ZQ==\n\nnot base64\nend\n".to_owned(),
            "%=V]R9',`\nnot a line\n`\nend\n".to_owned(),
            format!("%=V]R9',`\n!80``\n$=V]R9```\n{full}not a line\nend\n"),
            format!("{}not a line\n`\nend\n", full.repeat(3)),
        ] {
            let text = format!("begin work\n{lines}");
            assert!(!starts_uuencoded(text.as_bytes()), "{text:?}");
        }
    }

    #[test]
    fn a_header_goes_on_as_a_line_where_uudeview_starts_another() {
        for (name, shown) in [(245, false), (246, true), (247, false)] {
            let text = format!("begin 9 {}{SHORT_LINE}\n`\nend\n", "n".repeat(name));
            assert_eq!(starts_uuencoded(text.as_bytes()), shown, "{name}");
        }
    }

    #[test]
    fn a_prefix_is_compared_whole_however_long_it_is() {
        for (quote, another) in [("> ", "| "), ("| ", "> "), (" \t", "\t ")] {
            for (times, last) in [(1, quote), (1, another), (600, quote), (600, another)] {
                let prefix = quote.repeat(times);
                let changed = format!("{}{last}", quote.repeat(times - 1));
                let lines =
                    String::from_utf8_lossy(UUENCODED).replace('\n', &format!("\n{changed}"));
                let text = format!("A letter:\n{prefix}{lines}");
                assert_eq!(
                    encoded_part_in(text.as_bytes()).is_some(),
                    prefix == changed,
                    "{quote:?} {times} times"
                );
            }
        }
    }

    #[test]
    fn a_line_is_after_a_byte_order_mark_only_at_the_mark() {
        let text = after(UTF_8_MARK, b"sobegin 644 words.txt\n");
        let text = after(&text, UUENCODED.get(20..).unwrap());
        assert_eq!(encoded_part_in(&text), None);
        let text = after(b"abc", UUENCODED);
        assert_eq!(encoded_part_in(&text), None);
    }

    #[test]
    fn a_notice_before_another_on_its_line_shows_nothing_itself() {
        let text = [
            BINHEX_NOTICE,
            BINHEX_NOTICE,
            BINHEX.get(BINHEX_NOTICE.len() + 5..).unwrap(),
        ]
        .concat();
        let mut data = EncodedDataInAText::new(Object::held(text, WorkMeter::unlimited()));
        assert!(!data.starts_at(EncodedText::BinHex, 0).unwrap());
        let last = u64::try_from(BINHEX_NOTICE.len()).unwrap();
        assert!(data.starts_at(EncodedText::BinHex, last).unwrap());
    }

    #[test]
    fn lines_after_a_byte_order_mark_or_behind_a_quote_are_an_encoded_part() {
        let quoted = |quote: &str| {
            let lines = String::from_utf8_lossy(UUENCODED).replace('\n', &format!("\n{quote}"));
            format!("A letter:\n{quote}{lines}").into_bytes()
        };
        let six_digits = String::from_utf8_lossy(UUENCODED).replace("644", "100644");
        for text in [
            after(UTF_8_MARK, SHORT),
            quoted("> "),
            quoted("\t"),
            after(b"A letter:\r", UUENCODED),
            after(b"A letter:\n", six_digits.as_bytes()),
        ] {
            assert_eq!(encoded_part_in(&text), Some(EncodedText::Uuencoded));
        }
        let quoted_once = after(b"A letter:\n> ", UUENCODED);
        assert_eq!(encoded_part_in(&quoted_once), None);
    }

    #[test]
    fn an_encoded_part_is_shown_in_characters_of_two_bytes_too() {
        let both_orders: [fn(u16) -> [u8; 2]; 2] = [u16::to_le_bytes, u16::to_be_bytes];
        for unit in both_orders {
            for (encoded, part) in [
                (EncodedText::Uuencoded, SHORT),
                (EncodedText::Script, SCRIPT.get(17..).unwrap()),
                (EncodedText::BinHex, BINHEX),
            ] {
                let units = std::iter::once(0xfeff)
                    .chain(part.iter().copied().map(u16::from))
                    .flat_map(unit)
                    .collect();
                let object = Object::held(units, WorkMeter::unlimited());
                let mut data = EncodedDataInAText::new(object);
                assert!(data.starts_at(encoded, 2).unwrap(), "{encoded:?}");
            }
        }
    }

    #[test]
    fn an_encoded_part_is_shown_however_long_its_lines_and_the_white_space_in_it() {
        let long_name = String::from_utf8_lossy(UUENCODED).replace("words", &"w".repeat(40_000));
        let quote = "> ".repeat(40_000);
        let quoted = String::from_utf8_lossy(UUENCODED).replace('\n', &format!("\n{quote}"));
        let far_data = |between: &str| {
            let notice = String::from_utf8_lossy(BINHEX).replace("\r\r", between);
            notice.into_bytes()
        };
        for (text, encoded) in [
            (long_name.into_bytes(), EncodedText::Uuencoded),
            (
                format!("{quote}{quoted}").into_bytes(),
                EncodedText::Uuencoded,
            ),
            (far_data(&"\r".repeat(40_000)), EncodedText::BinHex),
            (
                far_data(&format!("{}\r", " (or later)".repeat(4_000))),
                EncodedText::BinHex,
            ),
        ] {
            assert_eq!(encoded_part_in(&text), Some(encoded));
        }
    }

    #[test]
    fn marks_that_show_nothing_take_work_in_proportion_to_the_text() {
        let work_for = |text: &[u8], encoded: EncodedText, mark: &[u8]| {
            let work = WorkMeter::unlimited();
            let mut data = EncodedDataInAText::new(Object::held(text.to_vec(), work.clone()));
            for at in memmem::find_iter(text, mark) {
                assert!(!data.starts_at(encoded, u64::try_from(at).unwrap()).unwrap());
            }
            work.spent()
        };
        let notice = String::from_utf8_lossy(BINHEX_NOTICE);
        let uuencoded = (EncodedText::Uuencoded, UUENCODED_LINE_START);
        let binhex = (EncodedText::BinHex, BINHEX_NOTICE);
        for ((encoded, mark), first, repeated, last) in [
            (binhex, "A text.\n", &*notice, "\n"),
            (binhex, &format!("{notice}\n"), " ", "no data"),
            (binhex, &format!("{}\n", notice.repeat(200)), " ", "no data"),
            (binhex, &*notice, "(", "\n"),
            (uuencoded, "A text.\n", "begin 644 a", "\n"),
            (uuencoded, "A text.\n", ">", "begin 644 a\n>"),
            (uuencoded, "A text.\n", "begin 644 a\n", ""),
            (uuencoded, "begin work\n", "some words\n", ""),
        ] {
            let of = |times: usize| {
                let text = format!("{first}{}{last}", repeated.repeat(times));
                work_for(text.as_bytes(), encoded, mark)
            };
            let (once, twice) = (of(10_000), of(20_000));
            assert!(
                once >= 5_000 && twice <= once * 9 / 4,
                "{once} units, {twice} for twice the text"
            );
        }
    }

    #[test]
    fn what_shows_an_encoded_part_is_charged_at_every_mark() {
        let work = WorkMeter::unlimited();
        let text = after(BINHEX_NOTICE, &b" ".repeat(9000));
        let mut data = EncodedDataInAText::new(Object::held(text, work.clone()));
        assert!(!data.starts_at(EncodedText::BinHex, 0).unwrap());
        let first = work.spent();
        for _ in 0..1000 {
            assert!(!data.starts_at(EncodedText::BinHex, 0).unwrap());
        }
        assert!(work.spent() > first);
    }
}
