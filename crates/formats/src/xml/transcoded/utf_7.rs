use crate::xml::transcoded::Written;

const BITS_OF_A_DIGIT: u32 = 6;
const BITS_OF_A_CODE_UNIT: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    InAscii,
    AfterAPlus,
    InDigits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Utf7Family {
    OfText,
    OfMailboxes,
}

impl Utf7Family {
    const fn shifts_by(self) -> u8 {
        match self {
            Self::OfText => b'+',
            Self::OfMailboxes => b'&',
        }
    }

    const fn digit(self, byte: u8) -> Option<u8> {
        match (self, byte) {
            (_, b'A'..=b'Z') => Some(byte.wrapping_sub(b'A')),
            (_, b'a'..=b'z') => Some(byte.wrapping_sub(b'a').wrapping_add(26)),
            (_, b'0'..=b'9') => Some(byte.wrapping_sub(b'0').wrapping_add(52)),
            (_, b'+') => Some(62),
            (Self::OfText, b'/') | (Self::OfMailboxes, b',') => Some(63),
            _ => None,
        }
    }
}

pub struct Utf7 {
    family: Utf7Family,
    step: Step,
    bits: u32,
    bits_held: u32,
    high_surrogate: Option<u16>,
}

impl Utf7 {
    pub const fn of(family: Utf7Family) -> Self {
        Self {
            family,
            step: Step::InAscii,
            bits: 0,
            bits_held: 0,
            high_surrogate: None,
        }
    }

    pub fn is_between_characters(&self) -> bool {
        self.high_surrogate.is_none() && self.step != Step::AfterAPlus
    }

    pub fn read(&mut self, byte: u8, written: &mut Written) {
        if self.step == Step::InAscii && byte != self.family.shifts_by() && byte.is_ascii() {
            written.ascii(byte);
            return;
        }
        match (self.step, self.family.digit(byte)) {
            (Step::AfterAPlus, _) if byte == b'-' => {
                written.ascii(self.family.shifts_by());
                self.step = Step::InAscii;
            }
            (Step::AfterAPlus | Step::InDigits, Some(digit)) => {
                self.step = Step::InDigits;
                self.a_digit(digit, written);
            }
            (Step::AfterAPlus | Step::InDigits, None) => {
                let ends_a_character = self.bits_held < BITS_OF_A_DIGIT
                    && self.bits == 0
                    && self.high_surrogate.is_none();
                if !ends_a_character {
                    written.malformed();
                }
                self.high_surrogate = None;
                self.step = Step::InAscii;
                if byte != b'-' {
                    self.read(byte, written);
                }
            }
            (Step::InAscii, _) if byte == self.family.shifts_by() => {
                self.step = Step::AfterAPlus;
                self.bits = 0;
                self.bits_held = 0;
            }
            (Step::InAscii, _) => written.malformed(),
        }
    }

    fn a_digit(&mut self, digit: u8, written: &mut Written) {
        self.bits = (self.bits << BITS_OF_A_DIGIT) | u32::from(digit);
        self.bits_held = self.bits_held.saturating_add(BITS_OF_A_DIGIT);
        let Some(left) = self.bits_held.checked_sub(BITS_OF_A_CODE_UNIT) else {
            return;
        };
        let unit = u16::try_from((self.bits >> left) & u32::from(u16::MAX)).unwrap_or(0);
        self.bits_held = left;
        self.bits &= 1u32.wrapping_shl(left).wrapping_sub(1);
        self.a_code_unit(unit, written);
    }

    fn a_code_unit(&mut self, unit: u16, written: &mut Written) {
        let high = self.high_surrogate.take();
        if high.is_none()
            && let Some(character) = char::from_u32(u32::from(unit))
        {
            written.character(character);
            return;
        }
        if matches!(unit, 0xd800..=0xdbff) {
            if high.is_some() {
                written.malformed();
            }
            self.high_surrogate = Some(unit);
            return;
        }
        for character in char::decode_utf16(high.into_iter().chain([unit])) {
            match character {
                Ok(character) => written.character(character),
                Err(_) => written.malformed(),
            }
        }
    }
}
