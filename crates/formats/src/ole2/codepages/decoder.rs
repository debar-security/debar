use crate::ole2::codepages::compositions::{Composition, HEBREW, VIETNAMESE};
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

#[derive(Debug, Clone, Copy)]
pub struct Decoder {
    encoding: Encoding,
    marks: Marks,
    held: HeldBytes,
    waiting_for_a_mark: Option<char>,
    base_64: Option<Base64>,
    switching: Option<CharacterSets>,
    changes_ascii: bool,
}

#[derive(Debug, Clone, Copy, Default)]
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
            held: HeldBytes::default(),
            waiting_for_a_mark: None,
            base_64: None,
            switching: match encoding {
                Encoding::Switching(scheme) => Some(CharacterSets::of(scheme)),
                _ => None,
            },
            changes_ascii: !encoding.extends_ascii(),
        })
    }

    pub fn take(&mut self, byte: u8, mut emit: impl FnMut(char)) -> Result<(), NotDefined> {
        if self.encoding == Encoding::Utf7 {
            return self.take_utf_7(byte, emit);
        }
        if let Some(sets) = &mut self.switching {
            return sets.take(byte, &mut emit);
        }
        self.held.push(byte);
        match self.encoding.character(self.held.as_slice()) {
            Read::Character(character) => {
                if self.held.count == 1 && byte.is_ascii() && character != char::from(byte) {
                    self.changes_ascii = true;
                }
                self.held.count = 0;
                self.with_its_marks(character, &mut emit);
                Ok(())
            }
            Read::NeedsAnotherByte if !self.held.is_full() => Ok(()),
            Read::NeedsAnotherByte | Read::NotDefined => Err(NotDefined),
        }
    }

    pub fn ends_whole(&self) -> bool {
        self.held.count == 0
            && self.switching.is_none_or(|sets| sets.ends_whole())
            && self.base_64.is_none_or(|base_64| base_64.has_begun)
    }

    pub fn gives_every_ascii_byte_as_itself(&self) -> bool {
        !self.changes_ascii
            && self.waiting_for_a_mark.is_none()
            && !self.switching.is_some_and(|sets| sets.has_switched())
    }

    fn with_its_marks(&mut self, character: char, emit: &mut impl FnMut(char)) {
        let (compositions, takes_a_mark): (&[Composition], bool) = match self.marks {
            Marks::None => return emit(character),
            Marks::HebrewPoints => (
                &HEBREW,
                matches!(character, '\u{5d0}'..='\u{5ea}' | '\u{5f0}'..='\u{5f2}'),
            ),
            Marks::VietnameseTones => (&VIETNAMESE, matches!(character, '\u{41}'..='\u{1b0}')),
        };
        if let Some(letter) = self.waiting_for_a_mark.take() {
            if let Some(composed) = composition(compositions, letter, character) {
                self.changes_ascii |= letter.is_ascii();
                if self.marks == Marks::HebrewPoints
                    && compositions
                        .iter()
                        .any(|(letter, _, _)| *letter == composed)
                {
                    self.waiting_for_a_mark = Some(composed);
                } else {
                    emit(composed);
                }
                return;
            }
            emit(letter);
        }
        if takes_a_mark {
            self.waiting_for_a_mark = Some(character);
        } else {
            emit(character);
        }
    }

    fn take_utf_7(&mut self, byte: u8, mut emit: impl FnMut(char)) -> Result<(), NotDefined> {
        let Some(mut base_64) = self.base_64.take() else {
            if byte == b'+' {
                self.changes_ascii = true;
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

fn composition(compositions: &[Composition], letter: char, mark: char) -> Option<char> {
    let found = compositions
        .binary_search_by_key(&(letter, mark), |(letter, mark, _)| (*letter, *mark))
        .ok()?;
    compositions.get(found).map(|(_, _, composed)| *composed)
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
