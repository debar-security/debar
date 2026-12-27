use crate::xml::transcoded::Written;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoByteFamily {
    ShiftJis,
    ShiftJisOfWindows,
    ShiftJisOfIbm,
    Gbk,
    Gb18030,
    Big5,
    Uhc,
    Johab,
}

#[derive(Debug, Clone, Copy)]
enum Step {
    BetweenCharacters,
    AfterTheFirst,
    AfterADigit,
    AfterTheThird,
}

pub struct TwoBytes {
    family: TwoByteFamily,
    step: Step,
}

impl TwoByteFamily {
    const fn is_a_first(self, byte: u8) -> bool {
        match self {
            Self::ShiftJis | Self::ShiftJisOfWindows | Self::ShiftJisOfIbm => {
                matches!(byte, 0x81..=0x9f | 0xe0..=0xfc)
            }
            Self::Johab => matches!(byte, 0x84..=0xd3 | 0xd8..=0xde | 0xe0..=0xf9),
            Self::Gbk | Self::Gb18030 | Self::Big5 | Self::Uhc => matches!(byte, 0x81..=0xfe),
        }
    }

    const fn is_a_second(self, byte: u8) -> bool {
        match self {
            Self::ShiftJis | Self::ShiftJisOfWindows | Self::ShiftJisOfIbm => {
                matches!(byte, 0x40..=0x7e | 0x80..=0xfc)
            }
            Self::Gbk | Self::Gb18030 | Self::Big5 => matches!(byte, 0x40..=0x7e | 0x80..=0xfe),
            Self::Uhc => byte.is_ascii_alphabetic() || matches!(byte, 0x81..=0xfe),
            Self::Johab => matches!(byte, 0x31..=0x7e | 0x81..=0xfe),
        }
    }

    const fn is_alone(self, byte: u8) -> bool {
        match self {
            Self::ShiftJis | Self::ShiftJisOfWindows | Self::ShiftJisOfIbm => {
                matches!(byte, 0xa1..=0xdf)
            }
            Self::Gbk | Self::Big5 => byte == 0x80,
            Self::Gb18030 | Self::Uhc | Self::Johab => false,
        }
    }

    const fn control_character(self, ascii: u8) -> u8 {
        match (self, ascii) {
            (Self::ShiftJisOfIbm, 0x1a) => 0x1c,
            (Self::ShiftJisOfIbm, 0x1c) => 0x7f,
            (Self::ShiftJisOfIbm, 0x7f) => 0x1a,
            _ => ascii,
        }
    }

    const fn is_another_character(self, ascii: u8) -> bool {
        match self {
            Self::ShiftJis => matches!(ascii, b'\\' | b'~'),
            Self::Johab => ascii == b'\\',
            Self::ShiftJisOfWindows
            | Self::ShiftJisOfIbm
            | Self::Gbk
            | Self::Gb18030
            | Self::Big5
            | Self::Uhc => false,
        }
    }
}

impl TwoBytes {
    pub const fn of(family: TwoByteFamily) -> Self {
        Self {
            family,
            step: Step::BetweenCharacters,
        }
    }

    pub const fn is_between_characters(&self) -> bool {
        matches!(self.step, Step::BetweenCharacters)
    }

    pub fn read(&mut self, byte: u8, written: &mut Written) {
        self.step = match self.step {
            Step::BetweenCharacters => self.begun_by(byte, written),
            Step::AfterTheFirst if self.family.is_a_second(byte) => {
                written.a_character_not_known();
                Step::BetweenCharacters
            }
            Step::AfterTheFirst
                if self.family == TwoByteFamily::Gb18030 && byte.is_ascii_digit() =>
            {
                Step::AfterADigit
            }
            Step::AfterADigit if matches!(byte, 0x81..=0xfe) => Step::AfterTheThird,
            Step::AfterTheThird if byte.is_ascii_digit() => {
                written.a_character_not_known();
                Step::BetweenCharacters
            }
            Step::AfterTheFirst | Step::AfterADigit | Step::AfterTheThird => {
                written.malformed();
                self.begun_by(byte, written)
            }
        };
    }

    fn begun_by(&self, byte: u8, written: &mut Written) -> Step {
        if byte.is_ascii() && !self.family.is_another_character(byte) {
            written.ascii(self.family.control_character(byte));
        } else if byte.is_ascii() || self.family.is_alone(byte) {
            written.a_character_not_known();
        } else if self.family.is_a_first(byte) {
            return Step::AfterTheFirst;
        } else {
            written.malformed();
        }
        Step::BetweenCharacters
    }
}
