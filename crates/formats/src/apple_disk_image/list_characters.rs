use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BYTES_READ_AT_ONCE: usize = 2048;
const UNITS_FOR_A_BYTE: u64 = 4;
const BYTES_SHOWING_THE_ENCODING: usize = 4;
pub const NOT_ASCII: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    OneByteACharacter,
    Utf16LittleEndian,
    Utf16BigEndian,
}

impl Encoding {
    const fn bytes_in_a_unit(self) -> usize {
        match self {
            Self::Utf8 | Self::OneByteACharacter => 1,
            Self::Utf16LittleEndian | Self::Utf16BigEndian => 2,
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
}

impl FollowingBytes {
    const NONE: Self = Self {
        wanted: 0,
        lowest: 0x80,
        highest: 0xbf,
    };

    const fn after(wanted: u8, lowest: u8, highest: u8) -> Self {
        Self {
            wanted,
            lowest,
            highest,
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

    pub const fn read_one_byte_a_character(&mut self) {
        if matches!(self.encoding, Encoding::Utf8) {
            self.encoding = Encoding::OneByteACharacter;
        }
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
        let first = self.held.get(self.taken).copied().unwrap_or(0);
        let second = self
            .held
            .get(self.taken.saturating_add(1))
            .copied()
            .unwrap_or(0);
        let (ascii, is_allowed) = match self.encoding {
            Encoding::Utf8 => (first, self.continues_utf8(first)),
            Encoding::OneByteACharacter => (first, true),
            Encoding::Utf16LittleEndian if second == 0 => (first, true),
            Encoding::Utf16BigEndian if first == 0 => (second, true),
            Encoding::Utf16LittleEndian | Encoding::Utf16BigEndian => (NOT_ASCII, true),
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

const fn following_bytes(byte: u8, before: FollowingBytes) -> FollowingBytes {
    if before.wanted > 0 && matches!(byte, 0x80..=0xbf) {
        return FollowingBytes::after(before.wanted.saturating_sub(1), 0x80, 0xbf);
    }
    match byte {
        0xc2..=0xdf => FollowingBytes::after(1, 0x80, 0xbf),
        0xe0 => FollowingBytes::after(2, 0xa0, 0xbf),
        0xed => FollowingBytes::after(2, 0x80, 0x9f),
        0xe1..=0xef => FollowingBytes::after(2, 0x80, 0xbf),
        0xf0 => FollowingBytes::after(3, 0x90, 0xbf),
        0xf4 => FollowingBytes::after(3, 0x80, 0x8f),
        0xf1..=0xf3 => FollowingBytes::after(3, 0x80, 0xbf),
        _ => FollowingBytes::NONE,
    }
}
