use debar_platform::input::InputError;

use crate::xml::bytes::XmlBytes;

pub const IN_TEXT: u8 = 1 << 2;
pub const IN_DOUBLE_QUOTES: u8 = 1 << 3;
pub const IN_SINGLE_QUOTES: u8 = 1 << 4;
pub const IN_A_COMMENT: u8 = 1 << 5;
pub const IN_CHARACTER_DATA: u8 = 1 << 6;
pub const IN_AN_INSTRUCTION: u8 = 1 << 7;
const CONTROL: u8 = 1;
const PAST_ASCII: u8 = 1 << 1;
const MOST_BYTES_IN_A_CHARACTER: usize = 4;
const CLASSES: [u8; 256] = classes();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Ascii,
    HoldsAscii,
}

#[derive(Debug)]
pub enum Broken {
    Malformed,
    Input(InputError),
}

impl From<InputError> for Broken {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

const fn classes() -> [u8; 256] {
    let mut classes = [0u8; 256];
    let mut rest: &mut [u8] = &mut classes;
    let mut byte = 0u8;
    while let Some((class, others)) = rest.split_first_mut() {
        *class = class_of(byte);
        rest = others;
        byte = byte.wrapping_add(1);
    }
    classes
}

const fn class_of(byte: u8) -> u8 {
    match byte {
        b'\t' | b'\n' | b'\r' => 0,
        0..=0x1f => CONTROL,
        0x80..=0xff => PAST_ASCII,
        b'<' | b'&' => IN_TEXT | IN_DOUBLE_QUOTES | IN_SINGLE_QUOTES,
        b']' => IN_TEXT | IN_CHARACTER_DATA,
        b'"' => IN_DOUBLE_QUOTES,
        b'\'' => IN_SINGLE_QUOTES,
        b'-' => IN_A_COMMENT,
        b'?' => IN_AN_INSTRUCTION,
        _ => 0,
    }
}

fn class(byte: u8) -> u8 {
    CLASSES.get(usize::from(byte)).copied().unwrap_or(0)
}

pub const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

pub fn pass_characters(
    bytes: &mut XmlBytes<'_>,
    encoding: Encoding,
    stopping_at: u8,
) -> Result<Option<u8>, Broken> {
    let mask = match encoding {
        Encoding::Utf8 | Encoding::Ascii => stopping_at | CONTROL | PAST_ASCII,
        Encoding::HoldsAscii => stopping_at | CONTROL,
    };
    loop {
        let rest = bytes.rest()?;
        if rest.is_empty() {
            return Ok(None);
        }
        let Some(at) = rest.iter().position(|byte| class(*byte) & mask != 0) else {
            let passed = rest.len();
            bytes.pass(passed);
            continue;
        };
        let found = rest.get(at).copied().unwrap_or(0);
        bytes.pass(at);
        if class(found) & stopping_at != 0 {
            return Ok(Some(found));
        }
        if class(found) & CONTROL != 0 || encoding != Encoding::Utf8 {
            return Err(Broken::Malformed);
        }
        pass_a_character_past_ascii(bytes, found)?;
    }
}

pub fn pass_a_character_past_ascii(bytes: &mut XmlBytes<'_>, first: u8) -> Result<(), Broken> {
    let length = match first {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => MOST_BYTES_IN_A_CHARACTER,
        _ => return Err(Broken::Malformed),
    };
    let ahead = bytes.at_least(length)?;
    let character = ahead
        .get(..length)
        .and_then(|encoded| std::str::from_utf8(encoded).ok())
        .and_then(|character| character.chars().next());
    if matches!(character, None | Some('\u{fffe}' | '\u{ffff}')) {
        return Err(Broken::Malformed);
    }
    bytes.pass(length);
    Ok(())
}
