use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::utf_16::{NOT_ASCII, ascii_of};

const BYTES_READ_TOGETHER: u64 = 16 * 1024;
const BYTES_READ_BEFORE_WHAT_IS_WANTED: u64 = BYTES_READ_TOGETHER / 2;
const BYTES_COMPARED_TOGETHER: usize = 1024;
const CHARACTERS_CHARGED_TOGETHER: u64 = 256;
const BYTES_OF_A_UTF_16_UNIT: u64 = 2;
const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex";
const BINHEX_ALPHABET: &[u8] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
const BINHEX_CHARACTERS_SHOWN: usize = 48;
const UUENCODED_LINE_START: &[u8] = b"begin";
const SCRIPT_START: &[u8] = b"#@~^";
const SCRIPT_LENGTH_CHARACTERS: usize = 6;
const SCRIPT_LENGTH_ENDS: &[u8] = b"==";
const DIGITS_OF_A_FILE_MODE: std::ops::RangeInclusive<u64> = 3..=7;
const FULL_LINE: u64 = 45;
const CHECKSUM_AND_PADDING_CHARACTERS: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodedText {
    BinHex,
    Uuencoded,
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
}

impl<'o> EncodedDataInAText<'o> {
    #[must_use]
    pub const fn new(text: Object<'o>) -> Self {
        Self {
            text,
            held: Vec::new(),
            held_from: 0,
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
            EncodedText::BinHex => reading.binhex_data_starts(),
            EncodedText::Script => reading.an_encoded_script_starts(),
            EncodedText::Uuencoded => reading.uuencoded_lines_start(),
        }?;
        reading.charge()?;
        Ok(shown)
    }

    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        if at >= self.text.length() {
            return Ok(None);
        }
        let held = |held: &[u8], from: u64| {
            let within = usize::try_from(at.checked_sub(from)?).ok()?;
            held.get(within).copied()
        };
        if let Some(byte) = held(&self.held, self.held_from) {
            return Ok(Some(byte));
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
        Ok(held(&self.held, self.held_from))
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
    fn character_at(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        self.uncharged = self.uncharged.saturating_add(1);
        if self.uncharged >= CHARACTERS_CHARGED_TOGETHER {
            self.charge()?;
        }
        let Some(first) = self.text.byte(at)? else {
            return Ok(None);
        };
        let unit = match self.characters {
            Characters::OneByte => return Ok(Some(first)),
            Characters::Utf16LittleEndian => u16::from_le_bytes,
            Characters::Utf16BigEndian => u16::from_be_bytes,
        };
        Ok(self
            .text
            .byte(at.saturating_add(1))?
            .and_then(|second| ascii_of(&[first, second], unit).first().copied()))
    }

    fn charge(&mut self) -> Result<(), InputError> {
        let characters = std::mem::take(&mut self.uncharged);
        self.text.text.work().charge_bytes_within_the_budget(
            ByteWork::Searched,
            characters.saturating_mul(self.characters.bytes_each()),
        )
    }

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
        for (place, byte) in (0..).zip(UTF_8_MARK) {
            if self.text.byte(place)? != Some(*byte) {
                return Ok(false);
            }
        }
        Ok(at == ObjectBytes::length(UTF_8_MARK))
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
        if !self.takes(UUENCODED_LINE_START)? {
            return Ok(false);
        }
        let in_base64 = if self.takes(b"-base64")? {
            self.takes(b"-encoded")?;
            true
        } else {
            self.takes(b"-encoded")?;
            false
        };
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
        let encoded = if in_base64 {
            self.bytes_a_base64_line_holds()?
        } else {
            self.bytes_a_uuencoded_line_holds()?
        };
        let shortest_first_line = if prefix.starts_the_text { 1 } else { FULL_LINE };
        Ok(encoded.is_some_and(|bytes| bytes >= shortest_first_line))
    }

    fn names_a_file(&mut self) -> Result<bool, InputError> {
        let space = |character| character == b' ';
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
        self.pass_while(|character| character == b' ' || character == b'\t')?;
        let whole = padding <= 2
            && encoded.saturating_add(padding).is_multiple_of(4)
            && self.line_ends_here()?;
        Ok(whole.then_some(encoded.saturating_mul(3) / 4))
    }
}

const fn ends_a_line(character: u8) -> bool {
    matches!(character, b'\n' | b'\r')
}

const fn quotes(character: u8) -> bool {
    matches!(character, b' ' | b'\t' | b'>' | b'|')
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
            b"begin 644 words.txt\nthis is not encoded\n",
            b"begin 644 words.txt\n`\nend\n",
            b"begin 999 words.txt\n%=V]R9',`\n",
            b"begin 644\n%=V]R9',`\n",
            b"they begin 644 words.txt\n%=V]R9',`\n",
            b"begin-base64 644 words.txt\nnot base64 text\n",
            b"(This file must be converted with BinHex 4.0) is the first line.\nThen data.\n",
            b"a script starts with #@~^ and its length\n",
            b"a script starts with #@~^ABCDEF without its padding\n",
            b"(This file must be converted with BinHex 4.0)\n\n: what follows here is prose and holds no data in BinHex\n",
            b"begin 644 words.txt\nM96YC;V1E9\"!W;W)D<RP@\n",
            b"begin 644 \n%=V]R9',`\n",
            b"begin 644 words.txt\n%=V]R\x01',`\n",
            b"begin-base64 644 words.txt\nZW5jb2RlZCB3b3Jkcywg===\n",
            b"begin-base64 644 words.txt\nZW5jb2RlZ\n",
            b"#@~^D!AAAA==\\ko$K6,JCJPAAA==^#~@",
            b"(This file must be converted with BinHex 4.0)\n\n:#de39 and then words that are longer than data is\n",
            b"",
        ] {
            assert_eq!(encoded_part_in(text), None, "{text:?}");
        }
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
        for (repeated, last, encoded, mark) in [
            (
                BINHEX_NOTICE,
                &b"\n"[..],
                EncodedText::BinHex,
                BINHEX_NOTICE,
            ),
            (b" ", BINHEX_NOTICE, EncodedText::BinHex, BINHEX_NOTICE),
            (
                b"begin 644 a",
                b"\n",
                EncodedText::Uuencoded,
                UUENCODED_LINE_START,
            ),
            (
                b">",
                b"begin 644 a\n>",
                EncodedText::Uuencoded,
                UUENCODED_LINE_START,
            ),
            (
                b"begin 644 a\n",
                b"",
                EncodedText::Uuencoded,
                UUENCODED_LINE_START,
            ),
        ] {
            let of = |times: usize| {
                let text = after(&repeated.repeat(times), last);
                work_for(&text, encoded, mark)
            };
            let (once, twice) = (of(10_000), of(20_000));
            assert!(
                twice <= once * 9 / 4,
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
