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
pub const MOST_BYTES_IN_A_CHARACTER: usize = 4;
const NO_CHARACTER: &[u8] = "\u{fffe}".as_bytes();
const NO_CHARACTER_EITHER: &[u8] = "\u{ffff}".as_bytes();
const BYTES_CHECKED_FOR_A_UNIT: u64 = 6;
const UNITS_FOR_ONE_CHARACTER: u64 = 10;
const UNITS_FOR_A_RUN: u64 = 3;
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

pub fn pass_spaces(bytes: &mut XmlBytes<'_>) -> Result<bool, InputError> {
    let from = bytes.position();
    loop {
        let rest = bytes.rest()?;
        let held = rest.len();
        let spaces = rest.iter().take_while(|byte| is_space(**byte)).count();
        bytes.pass(spaces);
        if spaces < held || held == 0 {
            return Ok(bytes.position() > from);
        }
    }
}

pub fn pass_characters(
    bytes: &mut XmlBytes<'_>,
    encoding: Encoding,
    stopping_at: u8,
) -> Result<Option<u8>, Broken> {
    let mask = match encoding {
        Encoding::Ascii => stopping_at | CONTROL | PAST_ASCII,
        Encoding::Utf8 | Encoding::HoldsAscii => stopping_at | CONTROL,
    };
    loop {
        let rest = bytes.rest()?;
        if rest.is_empty() {
            return Ok(None);
        }
        let stopped = rest.iter().position(|byte| class(*byte) & mask != 0);
        let run = rest
            .get(..stopped.unwrap_or(rest.len()))
            .unwrap_or_default();
        let found = stopped.and_then(|at| rest.get(at)).copied();
        if encoding == Encoding::Utf8 && !run.is_ascii() {
            let checked = checked_characters(run);
            if checked.whole < run.len() {
                bytes.charge(units_for(checked.whole))?;
                bytes.pass(checked.whole);
                if checked.malformed {
                    return Err(Broken::Malformed);
                }
                pass_a_character_past_ascii(bytes)?;
                continue;
            }
            let passed = run.len();
            bytes.charge(units_for(passed))?;
            bytes.pass(passed);
        } else {
            let passed = run.len();
            bytes.pass(passed);
        }
        match found {
            None => {}
            Some(found) if class(found) & stopping_at != 0 => return Ok(Some(found)),
            Some(_) => return Err(Broken::Malformed),
        }
    }
}

struct CheckedCharacters {
    whole: usize,
    malformed: bool,
}

fn checked_characters(run: &[u8]) -> CheckedCharacters {
    let (whole, malformed) = match std::str::from_utf8(run) {
        Ok(_) => (run.len(), false),
        Err(error) => (error.valid_up_to(), error.error_len().is_some()),
    };
    let not_a_character = memchr::memmem::find(run.get(..whole).unwrap_or_default(), NO_CHARACTER)
        .into_iter()
        .chain(memchr::memmem::find(
            run.get(..whole).unwrap_or_default(),
            NO_CHARACTER_EITHER,
        ))
        .min();
    CheckedCharacters {
        whole: not_a_character.unwrap_or(whole),
        malformed: malformed || not_a_character.is_some(),
    }
}

fn units_for(checked: usize) -> u64 {
    u64::try_from(checked)
        .unwrap_or(u64::MAX)
        .div_ceil(BYTES_CHECKED_FOR_A_UNIT)
        .saturating_add(UNITS_FOR_A_RUN)
}

pub fn pass_a_character_past_ascii(bytes: &mut XmlBytes<'_>) -> Result<(), Broken> {
    bytes.charge(UNITS_FOR_ONE_CHARACTER)?;
    let ahead = bytes.at_least(MOST_BYTES_IN_A_CHARACTER)?;
    let length = match ahead.first() {
        Some(0xc2..=0xdf) => 2,
        Some(0xe0..=0xef) => 3,
        Some(0xf0..=0xf4) => MOST_BYTES_IN_A_CHARACTER,
        Some(_) | None => return Err(Broken::Malformed),
    };
    let checked = ahead.get(..length).map(checked_characters);
    if checked.is_none_or(|checked| checked.whole < length) {
        return Err(Broken::Malformed);
    }
    bytes.pass(length);
    Ok(())
}
