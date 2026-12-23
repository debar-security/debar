use std::sync::OnceLock;

use crate::ole2::codepages::compositions::{hebrew_joined, vietnamese_joined};
use crate::ole2::codepages::encodings::{Encoding, Read};
use crate::ole2::codepages::switching::{CharacterSets, NotDefined};

const BYTES_OF_THE_LONGEST_CHARACTER: usize = 4;
const HEBREW_CODEPAGE: u16 = 1255;
const VIETNAMESE_CODEPAGE: u16 = 1258;
const STANDING_FOR_A_LONE_LOW_SURROGATE: char = '?';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marks {
    None,
    HebrewPoints,
    VietnameseTones,
}

impl Marks {
    fn are_taken_by(self, letter: char) -> bool {
        match self {
            Self::None => false,
            Self::HebrewPoints => {
                matches!(letter, '\u{5d0}'..='\u{5ea}' | '\u{5f0}'..='\u{5f2}')
            }
            Self::VietnameseTones => matches!(letter, '\u{41}'..='\u{1b0}'),
        }
    }

    fn joined(self, letter: char, mark: char) -> Option<char> {
        match self {
            Self::None => None,
            Self::HebrewPoints => hebrew_joined(letter, mark),
            Self::VietnameseTones => vietnamese_joined(letter, mark),
        }
    }

    const fn join_a_composed(self, letter: char) -> bool {
        matches!(
            (self, letter),
            (Self::HebrewPoints, '\u{fb2a}' | '\u{fb2b}' | '\u{fb49}')
        )
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct HeldBytes {
    bytes: [u8; BYTES_OF_THE_LONGEST_CHARACTER],
    count: usize,
}

impl HeldBytes {
    fn push(&mut self, byte: u8) {
        if let Some(place) = self.bytes.get_mut(self.count) {
            *place = byte;
            self.count = self.count.saturating_add(1);
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.count).unwrap_or(&[])
    }

    fn drop_first(&mut self, count: usize) {
        let count = count.min(BYTES_OF_THE_LONGEST_CHARACTER);
        self.bytes.rotate_left(count);
        self.count = self.count.saturating_sub(count);
    }

    const fn is_full(&self) -> bool {
        self.count == BYTES_OF_THE_LONGEST_CHARACTER
    }
}

pub trait Characters {
    fn ascii(&mut self, run: &[u8]);

    fn character(&mut self, character: char);
}

#[derive(Debug, Clone, Copy)]
pub struct Decoder {
    encoding: Encoding,
    marks: Marks,
    read_as_themselves: AsciiBytes,
    held: HeldBytes,
    waiting_for_a_mark: Option<char>,
    base_64: Option<Base64>,
    switching: Option<CharacterSets>,
    ascii_changes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AsciiBytes(u128);

impl AsciiBytes {
    const EVERY_ONE: Self = Self(u128::MAX);

    fn read_as_themselves_in(encoding: Encoding) -> Self {
        static OF_EACH_ENCODING: [OnceLock<AsciiBytes>; Encoding::COUNT] =
            [const { OnceLock::new() }; Encoding::COUNT];
        OF_EACH_ENCODING.get(encoding.number()).map_or_else(
            || Self::tried_in(encoding),
            |known| *known.get_or_init(|| Self::tried_in(encoding)),
        )
    }

    fn tried_in(encoding: Encoding) -> Self {
        let itself = |byte: u8| match encoding {
            Encoding::Utf7 => byte != b'+' && standing_for_itself(byte).is_ok(),
            Encoding::Switching(scheme) => CharacterSets::is_read_as_itself(scheme, byte),
            _ => encoding.character(&[byte]) == Read::Character(char::from(byte)),
        };
        Self((0..=0x7f).fold(0, |bytes, byte| {
            bytes | (u128::from(itself(byte)) << u32::from(byte))
        }))
    }

    fn count_in(self, bytes: &[u8]) -> usize {
        if self == Self::EVERY_ONE {
            return bytes.iter().filter(|byte| byte.is_ascii()).count();
        }
        bytes.iter().filter(|byte| self.holds(**byte)).count()
    }

    const fn holds(self, byte: u8) -> bool {
        byte.is_ascii() && (self.0 >> byte) & 1 == 1
    }

    fn leading_in(self, bytes: &[u8]) -> usize {
        if bytes.first().is_none_or(|first| !first.is_ascii()) {
            return 0;
        }
        if self == Self::EVERY_ONE {
            return leading_ascii(bytes);
        }
        bytes
            .iter()
            .position(|byte| !self.holds(*byte))
            .unwrap_or(bytes.len())
    }
}

pub fn leading_ascii(bytes: &[u8]) -> usize {
    const TESTED_AT_ONCE: usize = 32;
    let whole = bytes
        .as_chunks::<TESTED_AT_ONCE>()
        .0
        .iter()
        .take_while(|chunk| chunk.is_ascii())
        .count()
        .saturating_mul(TESTED_AT_ONCE);
    let rest = bytes.get(whole..).unwrap_or(&[]);
    whole.saturating_add(
        rest.iter()
            .position(|byte| !byte.is_ascii())
            .unwrap_or(rest.len()),
    )
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Base64 {
    has_begun: bool,
    bits: u32,
    bits_held: u32,
    high_surrogate: Option<u16>,
}

impl Decoder {
    pub fn of(codepage: u16) -> Option<Self> {
        let encoding = Encoding::of(codepage)?;
        Some(Self {
            encoding,
            marks: match codepage {
                HEBREW_CODEPAGE => Marks::HebrewPoints,
                VIETNAMESE_CODEPAGE => Marks::VietnameseTones,
                _ => Marks::None,
            },
            read_as_themselves: AsciiBytes::read_as_themselves_in(encoding),
            held: HeldBytes::default(),
            waiting_for_a_mark: None,
            base_64: None,
            switching: match encoding {
                Encoding::Switching(scheme) => Some(CharacterSets::of(scheme)),
                _ => None,
            },
            ascii_changes: 0,
        })
    }

    pub fn take(&mut self, bytes: &[u8], into: &mut impl Characters) -> Result<(), NotDefined> {
        let mut left = bytes;
        loop {
            if self.is_between_characters() {
                let run = self.read_as_themselves.leading_in(left);
                let (themselves, rest) = left.split_at_checked(run).unwrap_or((left, &[]));
                self.take_ascii(themselves, into);
                left = rest;
            }
            if let Some((character, rest)) = self.whole_character_in(left) {
                self.count_a_changed_ascii_byte(left, character);
                self.with_its_marks(character, into);
                left = rest;
                continue;
            }
            let Some((byte, rest)) = left.split_first() else {
                return Ok(());
            };
            self.take_byte(*byte, into)?;
            left = rest;
        }
    }

    fn whole_character_in<'b>(&self, bytes: &'b [u8]) -> Option<(char, &'b [u8])> {
        (self.held.count == 0)
            .then(|| self.encoding.whole_character(bytes))
            .flatten()
    }

    fn count_a_changed_ascii_byte(&mut self, bytes: &[u8], character: char) {
        if bytes
            .first()
            .is_some_and(|first| first.is_ascii() && character != char::from(*first))
        {
            self.ascii_changes = self.ascii_changes.saturating_add(1);
        }
    }

    pub fn ends_whole(&self) -> bool {
        self.held.count == 0
            && self.switching.is_none_or(|sets| sets.ends_whole())
            && self.base_64.is_none_or(|base_64| base_64.has_begun)
    }

    pub fn extends_ascii(&self) -> bool {
        self.encoding.extends_ascii()
    }

    pub fn ascii_kept_apart_in(&self, bytes: &[u8]) -> usize {
        if self.encoding.keeps_ascii_apart() {
            self.read_as_themselves.count_in(bytes)
        } else {
            0
        }
    }

    pub const fn withholds_a_letter(&self) -> bool {
        self.waiting_for_a_mark.is_some()
    }

    pub fn ascii_changes(&self) -> u64 {
        self.ascii_changes
            .saturating_add(self.switching.map_or(0, |sets| sets.switches()))
    }

    pub fn reads_on_as(&self, other: &Self) -> bool {
        self.encoding == other.encoding
            && self.marks == other.marks
            && self.held.as_slice() == other.held.as_slice()
            && self.waiting_for_a_mark == other.waiting_for_a_mark
            && self.base_64 == other.base_64
            && match (&self.switching, &other.switching) {
                (Some(sets), Some(others)) => sets.reads_on_as(others),
                (None, None) => true,
                _ => false,
            }
    }

    fn is_between_characters(&self) -> bool {
        self.held.count == 0
            && self.base_64.is_none()
            && self.switching.is_none_or(|sets| sets.gives_ascii_next())
    }

    fn take_ascii(&mut self, run: &[u8], into: &mut impl Characters) {
        let Some((last, before)) = run.split_last() else {
            return;
        };
        if let Some(letter) = self.waiting_for_a_mark.take() {
            into.character(letter);
        }
        if self.marks.are_taken_by(char::from(*last)) {
            into.ascii(before);
            self.waiting_for_a_mark = Some(char::from(*last));
        } else {
            into.ascii(run);
        }
    }

    fn take_byte(&mut self, byte: u8, into: &mut impl Characters) -> Result<(), NotDefined> {
        if self.encoding == Encoding::Utf7 {
            return self.take_utf_7(byte, |character| into.character(character));
        }
        if let Some(sets) = &mut self.switching {
            return sets.take(byte, &mut |character| into.character(character));
        }
        self.held.push(byte);
        match self.encoding.character(self.held.as_slice()) {
            Read::Character(character) => {
                let held = self.held;
                self.count_a_changed_ascii_byte(held.as_slice(), character);
                self.held.count = 0;
                self.with_its_marks(character, into);
                Ok(())
            }
            Read::NeedsAnotherByte if !self.held.is_full() => Ok(()),
            Read::NeedsAnotherByte | Read::NotDefined => Err(NotDefined),
        }
    }

    fn with_its_marks(&mut self, character: char, into: &mut impl Characters) {
        if let Some(letter) = self.waiting_for_a_mark.take() {
            if let Some(composed) = self.marks.joined(letter, character) {
                if letter.is_ascii() {
                    self.ascii_changes = self.ascii_changes.saturating_add(1);
                }
                if self.marks.join_a_composed(composed) {
                    self.waiting_for_a_mark = Some(composed);
                } else {
                    into.character(composed);
                }
                return;
            }
            into.character(letter);
        }
        if self.marks.are_taken_by(character) {
            self.waiting_for_a_mark = Some(character);
        } else {
            into.character(character);
        }
    }

    fn take_utf_7(&mut self, byte: u8, mut emit: impl FnMut(char)) -> Result<(), NotDefined> {
        let Some(mut base_64) = self.base_64.take() else {
            if byte == b'+' {
                self.ascii_changes = self.ascii_changes.saturating_add(1);
                self.base_64 = Some(Base64::default());
                return Ok(());
            }
            emit(standing_for_itself(byte)?);
            return Ok(());
        };
        if let Some(digit) = base_64_digit(byte) {
            if let Some(character) = base_64.take(digit)? {
                emit(character);
            }
            self.base_64 = Some(base_64);
            return Ok(());
        }
        if !base_64.ends_whole() {
            return Err(NotDefined);
        }
        match byte {
            b'-' if base_64.has_begun => {}
            b'-' => emit('+'),
            _ => emit(standing_for_itself(byte)?),
        }
        Ok(())
    }
}

impl Base64 {
    fn take(&mut self, digit: u32) -> Result<Option<char>, NotDefined> {
        self.has_begun = true;
        self.bits = (self.bits << 6) | digit;
        self.bits_held = self.bits_held.saturating_add(6);
        let Some(left) = self.bits_held.checked_sub(16) else {
            return Ok(None);
        };
        let unit = u16::try_from((self.bits >> left) & 0xffff).unwrap_or(0);
        self.bits_held = left;
        self.bits &= 1u32.checked_shl(left).unwrap_or(0).saturating_sub(1);
        let character = match (self.high_surrogate.take(), unit) {
            (None, 0xd800..=0xdbff) => {
                self.high_surrogate = Some(unit);
                return Ok(None);
            }
            (None, 0xdc00..=0xdfff) => Some(STANDING_FOR_A_LONE_LOW_SURROGATE),
            (None, _) => char::from_u32(u32::from(unit)),
            (Some(high), _) => char::decode_utf16([high, unit]).next().and_then(Result::ok),
        };
        character.map(Some).ok_or(NotDefined)
    }

    const fn ends_whole(&self) -> bool {
        self.bits == 0 && self.bits_held < 6 && self.high_surrogate.is_none()
    }
}

fn standing_for_itself(byte: u8) -> Result<char, NotDefined> {
    match byte {
        b'\\' => Err(NotDefined),
        b'\t' | b'\n' | b'\r' | b' '..=b'}' => Ok(char::from(byte)),
        _ => Err(NotDefined),
    }
}

fn base_64_digit(byte: u8) -> Option<u32> {
    let (first, value) = match byte {
        b'A'..=b'Z' => (b'A', 0),
        b'a'..=b'z' => (b'a', 26),
        b'0'..=b'9' => (b'0', 52),
        b'+' => (b'+', 62),
        b'/' => (b'/', 63),
        _ => return None,
    };
    Some(u32::from(byte.saturating_sub(first)).saturating_add(value))
}

#[derive(Debug, Clone, Copy)]
pub enum Kept {
    Character(char),
    Byte(u8),
}

#[derive(Debug, Clone, Copy)]
pub struct AsciiKeeper {
    encoding: Option<Encoding>,
    held: HeldBytes,
}

impl AsciiKeeper {
    pub fn of(codepage: u16) -> Self {
        Self {
            encoding: Encoding::of(codepage).filter(|encoding| encoding.extends_ascii()),
            held: HeldBytes::default(),
        }
    }

    pub fn take(&mut self, byte: u8, mut emit: impl FnMut(Kept)) {
        self.held.push(byte);
        while let Some((kept, bytes)) = self.first_kept() {
            emit(kept);
            self.held.drop_first(bytes);
        }
    }

    pub const fn holds_nothing(&self) -> bool {
        self.held.count == 0
    }

    pub fn finish(&mut self, mut emit: impl FnMut(Kept)) {
        while let Some(first) = self.held.as_slice().first().copied() {
            emit(Kept::Byte(first));
            self.held.drop_first(1);
            while let Some((kept, bytes)) = self.first_kept() {
                emit(kept);
                self.held.drop_first(bytes);
            }
        }
    }

    fn first_kept(&self) -> Option<(Kept, usize)> {
        let held = self.held.as_slice();
        let first = Kept::Byte(*held.first()?);
        let Some(encoding) = self
            .encoding
            .filter(|_| held.first().is_some_and(|byte| !byte.is_ascii()))
        else {
            return Some((first, 1));
        };
        for bytes in 1..=held.len() {
            match encoding.character(held.get(..bytes)?) {
                Read::Character(character) => return Some((Kept::Character(character), bytes)),
                Read::NotDefined => return Some((first, 1)),
                Read::NeedsAnotherByte => {}
            }
        }
        self.held.is_full().then_some((first, 1))
    }
}
