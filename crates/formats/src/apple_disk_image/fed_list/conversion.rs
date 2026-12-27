use crate::apple_disk_image::list_characters::Encoding;

const ANY_LETTER_THAT_IS_NOT_ASCII: u32 = 0xe9;
const LAST_NUMBER_OF_FOUR_BYTES: u32 = 0x7fff_ffff;
const BYTES_CONVERTED_BEFORE_THE_DECLARATION_IS_READ: usize = 180;

pub struct Conversion {
    encoding: Encoding,
    unconverted: Vec<u8>,
    converted: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Converted {
    AllThatIsWhole,
    NothingButAFault,
}

impl Conversion {
    pub const fn from(encoding: Encoding, unconverted: Vec<u8>, passed: usize) -> Self {
        Self {
            encoding,
            unconverted,
            converted: passed,
        }
    }

    pub const fn goes_on_in(&mut self, encoding: Encoding) {
        self.encoding = encoding;
    }

    pub const fn has_unconverted(&self) -> bool {
        !self.unconverted.is_empty()
    }

    pub fn takes_at_first(&self) -> usize {
        let most = match self.encoding {
            Encoding::Utf16LittleEndian | Encoding::Utf16BigEndian => 90,
            Encoding::FourBytesBigEndian => BYTES_CONVERTED_BEFORE_THE_DECLARATION_IS_READ,
            Encoding::Utf8 | Encoding::OneByteACharacter | Encoding::Ebcdic(_) => 45,
        };
        if self.converted < most {
            most.saturating_sub(self.converted)
        } else {
            most
        }
    }

    pub fn start_into(&mut self, into: &mut Vec<u8>) -> Converted {
        self.convert_into(into, BYTES_CONVERTED_BEFORE_THE_DECLARATION_IS_READ)
    }

    pub fn more_into(&mut self, more: &[u8], into: &mut Vec<u8>) -> Converted {
        self.unconverted.extend_from_slice(more);
        self.convert_into(into, usize::MAX)
    }

    fn convert_into(&mut self, into: &mut Vec<u8>, most: usize) -> Converted {
        let mut rest = self
            .unconverted
            .get(..self.unconverted.len().min(most))
            .unwrap_or_default();
        let mut passed = 0usize;
        let mut is_broken = false;
        while !rest.is_empty() {
            match first_character(self.encoding, rest) {
                First::Character(character, length) => {
                    add_as_utf8(character, into);
                    rest = rest.get(length..).unwrap_or_default();
                    passed = passed.saturating_add(length);
                }
                First::IsCut => break,
                First::IsNone => {
                    is_broken = true;
                    break;
                }
            }
        }
        self.unconverted.drain(..passed);
        self.converted = self.converted.saturating_add(passed);
        if is_broken && passed == 0 {
            Converted::NothingButAFault
        } else {
            Converted::AllThatIsWhole
        }
    }
}

enum First {
    Character(u32, usize),
    IsCut,
    IsNone,
}

fn first_character(encoding: Encoding, bytes: &[u8]) -> First {
    let number = match (encoding, bytes) {
        (Encoding::Utf16LittleEndian, [low, high, rest @ ..]) => {
            return one_of_utf16(u16::from_le_bytes([*low, *high]), rest, u16::from_le_bytes);
        }
        (Encoding::Utf16BigEndian, [high, low, rest @ ..]) => {
            return one_of_utf16(u16::from_be_bytes([*high, *low]), rest, u16::from_be_bytes);
        }
        (Encoding::FourBytesBigEndian, [first, second, third, fourth, ..]) => {
            let number = u32::from_be_bytes([*first, *second, *third, *fourth]);
            return if number > LAST_NUMBER_OF_FOUR_BYTES || matches!(number, 0xd800..=0xdfff) {
                First::IsNone
            } else {
                First::Character(number, 4)
            };
        }
        (Encoding::Ebcdic(page), [byte, ..]) => match page.ascii_of(*byte) {
            Some(ascii) => ascii,
            None => return First::IsNone,
        },
        (Encoding::Utf8 | Encoding::OneByteACharacter, [byte, ..]) => *byte,
        _ => return First::IsCut,
    };
    First::Character(
        if number.is_ascii() {
            u32::from(number)
        } else {
            ANY_LETTER_THAT_IS_NOT_ASCII
        },
        1,
    )
}

fn one_of_utf16(first: u16, rest: &[u8], read: impl Fn([u8; 2]) -> u16) -> First {
    if !matches!(first, 0xd800..=0xdbff) {
        return if matches!(first, 0xdc00..=0xdfff) {
            First::IsNone
        } else {
            First::Character(u32::from(first), 2)
        };
    }
    let Some(second) = rest.first_chunk::<2>() else {
        return First::IsCut;
    };
    match char::decode_utf16([first, read(*second)]).next() {
        Some(Ok(character)) => First::Character(u32::from(character), 4),
        _ => First::IsNone,
    }
}

fn add_as_utf8(number: u32, into: &mut Vec<u8>) {
    let (mark, following) = match number {
        0..=0x7f => (0, 0),
        0x80..=0x7ff => (0xc0, 1),
        0x800..=0xffff => (0xe0, 2),
        0x1_0000..=0x1f_ffff => (0xf0, 3),
        0x20_0000..=0x3ff_ffff => (0xf8, 4),
        _ => (0xfc, 5),
    };
    let [first, ..] = bits_from(number, following);
    into.push(mark | first);
    for left in (0..following).rev() {
        let [bits, ..] = bits_from(number, left);
        into.push(0x80 | (bits & 0x3f));
    }
}

const fn bits_from(number: u32, following: u32) -> [u8; 4] {
    (number >> following.saturating_mul(6)).to_le_bytes()
}
