use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::apple_disk_image::encoding_names::agrees_with_ascii;
use crate::object::Object;

const BYTES_READ_AT_ONCE: usize = 2048;
const UNITS_FOR_A_BYTE: u64 = 4;
const BYTES_SHOWING_THE_ENCODING: usize = 4;
pub const NOT_ASCII: u8 = 0x80;
const LAST_BYTE_OF_THE_LAST_CHARACTER: u8 = 0xbd;
const FIRST_OF_A_LIST_IN_EBCDIC: [u8; 4] = [0x4c, 0x6f, 0xa7, 0x94];
const NAMES_OF_EBCDIC: [&[u8]; 8] = [
    b"CP037",
    b"CP273",
    b"CP500",
    b"EBCDIC-US",
    b"IBM037",
    b"IBM1047",
    b"IBM424",
    b"IBM500",
];
const EBCDIC_SIGNS: [(u8, u8); 33] = [
    (0x40, b' '),
    (0x4b, b'.'),
    (0x4c, b'<'),
    (0x4d, b'('),
    (0x4e, b'+'),
    (0x4f, b'|'),
    (0x50, b'&'),
    (0x5a, b'!'),
    (0x5b, b'$'),
    (0x5c, b'*'),
    (0x5d, b')'),
    (0x5e, b';'),
    (0x60, b'-'),
    (0x61, b'/'),
    (0x6b, b','),
    (0x6c, b'%'),
    (0x6d, b'_'),
    (0x6e, b'>'),
    (0x6f, b'?'),
    (0x79, b'`'),
    (0x7a, b':'),
    (0x7b, b'#'),
    (0x7c, b'@'),
    (0x7d, b'\''),
    (0x7e, b'='),
    (0x7f, b'"'),
    (0xa1, b'~'),
    (0xb0, b'^'),
    (0xba, b'['),
    (0xbb, b']'),
    (0xc0, b'{'),
    (0xd0, b'}'),
    (0xe0, b'\\'),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    OneByteACharacter,
    Utf16LittleEndian,
    Utf16BigEndian,
    FourBytesBigEndian,
    Ebcdic,
}

impl Encoding {
    const fn bytes_in_a_unit(self) -> usize {
        match self {
            Self::Utf8 | Self::OneByteACharacter | Self::Ebcdic => 1,
            Self::Utf16LittleEndian | Self::Utf16BigEndian => 2,
            Self::FourBytesBigEndian => 4,
        }
    }

    fn may_be_called(self, name: &[u8]) -> bool {
        if matches!(name, b"UTF-8" | b"UTF8") {
            return true;
        }
        let is_called_utf16 = matches!(name, b"UTF-16" | b"UTF16");
        match self {
            Self::Utf8 | Self::OneByteACharacter => agrees_with_ascii(name),
            Self::Utf16LittleEndian => {
                is_called_utf16 || matches!(name, b"UTF-16LE" | b"UTF16LE" | b"UCS-2" | b"UCS-2LE")
            }
            Self::Utf16BigEndian => is_called_utf16 || matches!(name, b"UTF-16BE" | b"UTF16BE"),
            Self::FourBytesBigEndian => {
                is_called_utf16 || matches!(name, b"UCS-4" | b"UCS-4BE" | b"UTF-32BE" | b"UTF32BE")
            }
            Self::Ebcdic => is_called_utf16 || NAMES_OF_EBCDIC.contains(&name),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Character {
    pub ascii: u8,
    pub at: u64,
    pub is_allowed: bool,
}

#[derive(Clone)]
pub struct ListCharacters<'o> {
    list: Object<'o>,
    encoding: Encoding,
    held: Rc<Vec<u8>>,
    held_from: u64,
    taken: usize,
    following: FollowingBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FollowingBytes {
    wanted: u8,
    lowest: u8,
    highest: u8,
    may_be_no_character: bool,
}

impl FollowingBytes {
    const NONE: Self = Self {
        wanted: 0,
        lowest: 0x80,
        highest: 0xbf,
        may_be_no_character: false,
    };

    const fn after(wanted: u8, lowest: u8, highest: u8) -> Self {
        Self {
            wanted,
            lowest,
            highest,
            may_be_no_character: false,
        }
    }
}

impl<'o> ListCharacters<'o> {
    pub fn of(list: Object<'o>) -> Result<Self, InputError> {
        let mut first = [0u8; BYTES_SHOWING_THE_ENCODING];
        let present = usize::try_from(list.length())
            .unwrap_or(usize::MAX)
            .min(first.len());
        list.read_at(0, first.get_mut(..present).unwrap_or_default())?;
        let (encoding, mark) = match first {
            [0xef, 0xbb, 0xbf, _] => (Encoding::Utf8, 3),
            [0xff, 0xfe, ..] => (Encoding::Utf16LittleEndian, 2),
            [0xfe, 0xff, ..] => (Encoding::Utf16BigEndian, 2),
            [b'<', 0, _, 0] => (Encoding::Utf16LittleEndian, 0),
            [0, 0, 0, b'<'] => (Encoding::FourBytesBigEndian, 0),
            FIRST_OF_A_LIST_IN_EBCDIC => (Encoding::Ebcdic, 0),
            [0, b'<', 0, _] => (Encoding::Utf16BigEndian, 0),
            _ => (Encoding::Utf8, 0),
        };
        Ok(Self::from(list, encoding, mark))
    }

    pub fn from(list: Object<'o>, encoding: Encoding, at: u64) -> Self {
        Self {
            list,
            encoding,
            held: Rc::new(Vec::new()),
            held_from: at,
            taken: 0,
            following: FollowingBytes::NONE,
        }
    }

    pub fn are_said_to_be_in(&mut self, name: &[u8]) -> bool {
        let is_so = self.encoding.may_be_called(name);
        if self.encoding == Encoding::Utf8 && !matches!(name, b"UTF-8" | b"UTF8") {
            self.encoding = Encoding::OneByteACharacter;
        }
        is_so
    }

    pub fn at(&self) -> u64 {
        self.held_from
            .saturating_add(u64::try_from(self.taken).unwrap_or(u64::MAX))
    }

    pub fn read_again_from(&self, at: u64) -> Self {
        Self::from(self.list.clone(), self.encoding, at)
    }

    pub fn metered_by(&self, work: WorkMeter) -> Self {
        Self {
            list: self.list.clone().read_again_and_metered_by(work),
            ..self.clone()
        }
    }

    pub fn peeked(&mut self) -> Result<Option<Character>, InputError> {
        let unit = self.encoding.bytes_in_a_unit();
        if self.taken.saturating_add(unit) > self.held.len() && !self.holds_more(unit)? {
            return Ok(None);
        }
        let bytes = self
            .held
            .get(self.taken..self.taken.saturating_add(unit))
            .unwrap_or_default();
        let (ascii, is_allowed) = match (self.encoding, bytes) {
            (Encoding::Utf8, [byte]) => (*byte, self.continues_utf8(*byte)),
            (Encoding::Ebcdic, [byte]) => (ascii_of_ebcdic(*byte), true),
            (Encoding::OneByteACharacter, [byte])
            | (Encoding::Utf16LittleEndian, [byte, 0])
            | (Encoding::Utf16BigEndian, [0, byte])
            | (Encoding::FourBytesBigEndian, [0, 0, 0, byte]) => (*byte, true),
            (Encoding::Utf16LittleEndian, [0xfe | 0xff, 0xff])
            | (Encoding::Utf16BigEndian, [0xff, 0xfe | 0xff])
            | (Encoding::FourBytesBigEndian, [0, 0, 0xff, 0xfe | 0xff]) => (NOT_ASCII, false),
            _ => (NOT_ASCII, true),
        };
        Ok(Some(Character {
            ascii: ascii.min(NOT_ASCII),
            at: self.at(),
            is_allowed: is_allowed && (ascii >= b' ' || matches!(ascii, b'\t' | b'\n' | b'\r')),
        }))
    }

    pub fn next(&mut self) -> Result<Option<Character>, InputError> {
        let next = self.peeked()?;
        if next.is_some() {
            self.pass_the_one_peeked();
        }
        Ok(next)
    }

    pub fn pass_the_one_peeked(&mut self) {
        if self.encoding == Encoding::Utf8 {
            let byte = self.held.get(self.taken).copied().unwrap_or(0);
            if byte >= NOT_ASCII || self.following.wanted > 0 {
                self.following = following_bytes(byte, self.following);
            }
        }
        self.taken = self.taken.saturating_add(self.encoding.bytes_in_a_unit());
    }

    pub fn pass_plain_text(&mut self, is_plain: impl Fn(u8) -> bool) -> usize {
        let passed = self
            .held_a_byte_a_character()
            .iter()
            .take_while(|byte| is_plain(**byte))
            .count();
        self.pass_plain_bytes(passed);
        passed
    }

    pub fn plain_bytes<const COUNT: usize>(&self) -> Option<[u8; COUNT]> {
        self.held_a_byte_a_character().first_chunk().copied()
    }

    pub const fn pass_plain_bytes(&mut self, count: usize) {
        self.taken = self.taken.saturating_add(count);
    }

    fn held_a_byte_a_character(&self) -> &[u8] {
        let is_so = matches!(self.encoding, Encoding::Utf8 | Encoding::OneByteACharacter)
            && self.following.wanted == 0;
        self.held
            .get(self.taken..)
            .filter(|_| is_so)
            .unwrap_or_default()
    }

    fn continues_utf8(&self, byte: u8) -> bool {
        let following = self.following;
        if following.wanted > 0 {
            return (following.lowest..=following.highest).contains(&byte);
        }
        matches!(byte, 0..=0x7f | 0xc2..=0xf4)
    }

    fn holds_more(&mut self, unit: usize) -> Result<bool, InputError> {
        let from = self.at();
        let left = self.list.length().saturating_sub(from);
        let wanted = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(BYTES_READ_AT_ONCE);
        self.held_from = from;
        self.taken = 0;
        let held = Rc::make_mut(&mut self.held);
        held.clear();
        if wanted < unit {
            return Ok(false);
        }
        let units = u64::try_from(wanted)
            .unwrap_or(u64::MAX)
            .saturating_mul(UNITS_FOR_A_BYTE);
        self.list.work().charge_within_the_budget(units)?;
        held.resize(wanted, 0);
        self.list.read_at(from, held)?;
        Ok(true)
    }
}

fn ascii_of_ebcdic(byte: u8) -> u8 {
    match byte {
        0x05 => return b'\t',
        0x0d => return b'\r',
        0x15 | 0x25 => return b'\n',
        0x00..=0x3f => return 0,
        _ => {}
    }
    let letter = byte & 0x0f;
    let from = |first: u8| first.saturating_add(letter.saturating_sub(1));
    match byte {
        0x81..=0x89 => from(b'a'),
        0x91..=0x99 => from(b'j'),
        0xa2..=0xa9 => from(b'r'),
        0xc1..=0xc9 => from(b'A'),
        0xd1..=0xd9 => from(b'J'),
        0xe2..=0xe9 => from(b'R'),
        0xf0..=0xf9 => letter.saturating_add(b'0'),
        _ => EBCDIC_SIGNS
            .iter()
            .find(|(sign, _)| *sign == byte)
            .map_or(NOT_ASCII, |(_, ascii)| *ascii),
    }
}

const fn following_bytes(byte: u8, before: FollowingBytes) -> FollowingBytes {
    if before.wanted > 0 && matches!(byte, 0x80..=0xbf) {
        let highest = if before.may_be_no_character && byte == 0xbf {
            LAST_BYTE_OF_THE_LAST_CHARACTER
        } else {
            0xbf
        };
        return FollowingBytes::after(before.wanted.saturating_sub(1), 0x80, highest);
    }
    match byte {
        0xc2..=0xdf => FollowingBytes::after(1, 0x80, 0xbf),
        0xe0 => FollowingBytes::after(2, 0xa0, 0xbf),
        0xed => FollowingBytes::after(2, 0x80, 0x9f),
        0xef => FollowingBytes {
            may_be_no_character: true,
            ..FollowingBytes::after(2, 0x80, 0xbf)
        },
        0xe1..=0xee => FollowingBytes::after(2, 0x80, 0xbf),
        0xf0 => FollowingBytes::after(3, 0x90, 0xbf),
        0xf4 => FollowingBytes::after(3, 0x80, 0x8f),
        0xf1..=0xf3 => FollowingBytes::after(3, 0x80, 0xbf),
        _ => FollowingBytes::NONE,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    #[test]
    fn each_byte_of_a_list_is_charged() {
        let work = WorkMeter::unlimited();
        let list = Object::held(vec![b' '; 5000], work.clone());
        let mut characters = ListCharacters::of(list).unwrap();
        while characters.next().unwrap().is_some() {}
        assert!(work.spent() >= 5000 * UNITS_FOR_A_BYTE);
    }
}
