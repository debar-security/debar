use debar_platform::input::ObjectBytes;

use crate::byte_store::Production;
use crate::module::ModuleError;
use crate::object::Object;
use crate::xml::characters::Encoding;
use crate::xml::strict::prolog::DeclaredCharacters;

const READ_AT_ONCE: u64 = 8 * 1024;
const UNITS_FOR_A_BYTE: u64 = 1;
const BITS_OF_A_DIGIT: u32 = 6;
const BITS_OF_A_CODE_UNIT: u32 = 16;
const ESCAPE: u8 = 0x1b;
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;
const STANDS_FOR_A_CHARACTER_NOT_READ: u8 = b'?';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    InAscii,
    AfterAPlus,
    InDigits,
    AfterAnEscape,
    AfterADollar,
    AfterASet,
    AwayFromAscii,
}

struct Transcoder {
    step: Step,
    bits: u32,
    bits_held: u32,
    high_surrogate: Option<u16>,
    written: Vec<u8>,
    malformed: bool,
    shift_follows_the_set: bool,
}

pub struct Transcoded {
    pub encoding: Encoding,
    pub malformed: bool,
}

pub fn transcode(
    object: &Object<'_>,
    from: DeclaredCharacters,
    starts_at: u64,
    into: &mut dyn Production,
) -> Result<Transcoded, ModuleError> {
    let mut transcoder = Transcoder {
        step: Step::InAscii,
        bits: 0,
        bits_held: 0,
        high_surrogate: None,
        written: Vec::new(),
        malformed: false,
        shift_follows_the_set: false,
    };
    let mut at = starts_at;
    let mut piece = Vec::new();
    while at < object.length() {
        let length = object.length().saturating_sub(at).min(READ_AT_ONCE);
        object
            .work()
            .charge_within_the_budget(length.saturating_mul(UNITS_FOR_A_BYTE))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        transcoder.written.clear();
        for byte in &piece {
            match from {
                DeclaredCharacters::InUtf7 => transcoder.a_byte_of_utf_7(*byte),
                DeclaredCharacters::InLatin1 => transcoder.a_character(char::from(*byte)),
                DeclaredCharacters::SwitchingAwayFromAscii
                | DeclaredCharacters::ReadInPlace { .. }
                | DeclaredCharacters::Unknown => transcoder.a_byte_among_switches(*byte),
            }
        }
        into.write(&transcoder.written)?;
        at = at.saturating_add(length);
    }
    Ok(Transcoded {
        encoding: if from == DeclaredCharacters::SwitchingAwayFromAscii {
            Encoding::HoldsAscii
        } else {
            Encoding::Utf8
        },
        malformed: transcoder.malformed || transcoder.high_surrogate.is_some(),
    })
}

impl Transcoder {
    fn a_byte_of_utf_7(&mut self, byte: u8) {
        match (self.step, digit(byte)) {
            (Step::AfterAPlus, _) if byte == b'-' => {
                self.written.push(b'+');
                self.step = Step::InAscii;
            }
            (Step::AfterAPlus | Step::InDigits, Some(digit)) => {
                self.step = Step::InDigits;
                self.a_digit(digit);
            }
            (Step::AfterAPlus | Step::InDigits, None) => {
                self.malformed |= self.step == Step::AfterAPlus
                    || self.bits_held >= BITS_OF_A_DIGIT
                    || self.bits != 0
                    || self.high_surrogate.take().is_some();
                self.step = Step::InAscii;
                if byte != b'-' {
                    self.a_byte_of_utf_7(byte);
                }
            }
            _ if byte == b'+' => {
                self.step = Step::AfterAPlus;
                self.bits = 0;
                self.bits_held = 0;
            }
            _ => self.a_direct_byte(byte),
        }
    }

    fn a_direct_byte(&mut self, byte: u8) {
        if byte.is_ascii() {
            self.written.push(byte);
        } else {
            self.malformed = true;
            self.written.push(STANDS_FOR_A_CHARACTER_NOT_READ);
        }
    }

    fn a_digit(&mut self, digit: u8) {
        self.bits = (self.bits << BITS_OF_A_DIGIT) | u32::from(digit);
        self.bits_held = self.bits_held.saturating_add(BITS_OF_A_DIGIT);
        let Some(left) = self.bits_held.checked_sub(BITS_OF_A_CODE_UNIT) else {
            return;
        };
        let unit = u16::try_from((self.bits >> left) & u32::from(u16::MAX)).unwrap_or(0);
        self.bits_held = left;
        self.bits &= 1u32.wrapping_shl(left).wrapping_sub(1);
        self.a_code_unit(unit);
    }

    fn a_code_unit(&mut self, unit: u16) {
        let units: &[u16] = match (self.high_surrogate.take(), unit) {
            (high, 0xd800..=0xdbff) => {
                self.malformed |= high.is_some();
                self.high_surrogate = Some(unit);
                return;
            }
            (Some(high), _) => &[high, unit],
            (None, _) => &[unit],
        };
        for character in char::decode_utf16(units.iter().copied()) {
            self.malformed |= character.is_err();
            self.a_character(character.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
    }

    fn a_character(&mut self, character: char) {
        let mut encoded = [0u8; 4];
        self.written
            .extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
    }

    fn a_byte_among_switches(&mut self, byte: u8) {
        self.step = match (self.step, byte) {
            (_, ESCAPE) => {
                self.shift_follows_the_set = false;
                Step::AfterAnEscape
            }
            (Step::AfterAnEscape, b'$') | (Step::AfterADollar, b'(') => Step::AfterADollar,
            (Step::AfterAnEscape, _) => Step::AfterASet,
            (Step::AfterADollar, b')'..=b'+') => {
                self.shift_follows_the_set = true;
                Step::AfterADollar
            }

            (Step::AfterADollar, _) if self.shift_follows_the_set => Step::InAscii,
            (Step::AfterADollar, _) | (_, SHIFT_OUT) => Step::AwayFromAscii,
            (Step::AfterASet, _) | (_, SHIFT_IN) => Step::InAscii,
            (_, b'\r' | b'\n') => {
                self.written.push(byte);
                Step::InAscii
            }
            (Step::AwayFromAscii, _) => {
                self.written.push(STANDS_FOR_A_CHARACTER_NOT_READ);
                Step::AwayFromAscii
            }
            (step, _) => {
                self.written.push(byte);
                step
            }
        };
    }
}

const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(byte.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
