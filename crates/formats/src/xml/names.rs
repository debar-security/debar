use crate::xml::bytes::XmlBytes;
use crate::xml::characters::{Broken, Encoding, pass_a_character_past_ascii};

const LONGEST_LOCAL_NAME_COMPARED: usize = 20;
pub const LONGEST_NAME: u64 = 50_000;
const HASH_START: u64 = 0xcbf2_9ce4_8422_2325;
const HASH_FACTOR: u64 = 0x0000_0100_0000_01b3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NameHash(u64);

impl Name {
    pub const NONE: Self = Self {
        whole: NameHash::START,
        prefix: None,
        local_hash: NameHash::START,
        local: LocalName::EMPTY,
    };
}

impl NameHash {
    const START: Self = Self(HASH_START);

    const fn and(self, byte: u8) -> Self {
        Self((self.0 ^ u64_of(byte)).wrapping_mul(HASH_FACTOR))
    }

    pub const fn of(name: &[u8]) -> Self {
        let mut hash = Self::START;
        let mut rest = name;
        while let Some((byte, others)) = rest.split_first() {
            hash = hash.and(*byte);
            rest = others;
        }
        hash
    }
}

const fn u64_of(byte: u8) -> u64 {
    u64::from_le_bytes([byte, 0, 0, 0, 0, 0, 0, 0])
}

#[derive(Debug, Clone, Copy)]
pub struct ShortText<const MOST: usize> {
    held: [u8; MOST],
    length: usize,
}

impl<const MOST: usize> ShortText<MOST> {
    pub const LONGEST: usize = MOST;

    pub const EMPTY: Self = Self {
        held: [0; MOST],
        length: 0,
    };

    pub fn push(&mut self, byte: u8) {
        if let Some(into) = self.held.get_mut(self.length) {
            *into = byte;
        }
        self.length = self.length.saturating_add(1);
    }

    pub fn is(&self, text: &[u8]) -> bool {
        self.held.get(..self.length) == Some(text)
    }

    pub fn is_in_any_case(&self, text: &[u8]) -> bool {
        self.held
            .get(..self.length)
            .is_some_and(|held| held.eq_ignore_ascii_case(text))
    }

    pub fn starts_with(&self, text: &[u8]) -> bool {
        self.held
            .get(..self.length.min(MOST))
            .is_some_and(|held| held.starts_with(text))
    }
}

pub type LocalName = ShortText<LONGEST_LOCAL_NAME_COMPARED>;

#[derive(Debug, Clone, Copy)]
pub struct Name {
    pub whole: NameHash,
    pub prefix: Option<NameHash>,
    pub local_hash: NameHash,
    pub local: LocalName,
}

pub const fn starts_a_name(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'_' | b':' | 0x80..=0xff)
}

const fn goes_on_in_a_name(byte: u8) -> bool {
    starts_a_name(byte) || matches!(byte, b'0'..=b'9' | b'-' | b'.')
}

const BYTES_NAMED_FOR_A_UNIT: u64 = 2;

pub fn pass_a_name(bytes: &mut XmlBytes<'_>, encoding: Encoding) -> Result<Name, Broken> {
    if !bytes.peek()?.is_some_and(starts_a_name) {
        return Err(Broken::Malformed);
    }
    let started = bytes.position();
    let mut name = Name::NONE;
    loop {
        let rest = bytes.rest()?;
        let held = rest.len();
        let mut passed = 0usize;
        let mut past_ascii = false;
        for byte in rest {
            if !goes_on_in_a_name(*byte) {
                break;
            }
            if *byte >= 0x80 && encoding != Encoding::HoldsAscii {
                past_ascii = true;
                break;
            }
            add_to(&mut name, *byte);
            passed = passed.saturating_add(1);
        }
        let went_on = passed > 0 && passed == held;
        bytes.charge(
            u64::try_from(passed)
                .unwrap_or(u64::MAX)
                .div_ceil(BYTES_NAMED_FOR_A_UNIT),
        )?;
        bytes.pass(passed);
        if past_ascii {
            if encoding == Encoding::Ascii {
                return Err(Broken::Malformed);
            }
            let before = bytes.position();
            let ahead = bytes.at_least(4)?;
            let mut character = [0u8; 4];
            for (into, byte) in character.iter_mut().zip(ahead) {
                *into = *byte;
            }
            pass_a_character_past_ascii(bytes)?;
            let length = bytes.position().saturating_sub(before);
            for byte in character.iter().take(usize::try_from(length).unwrap_or(0)) {
                add_to(&mut name, *byte);
            }
            continue;
        }
        if bytes.position().saturating_sub(started) > LONGEST_NAME {
            return Err(Broken::Malformed);
        }
        if !went_on {
            return Ok(name);
        }
    }
}

fn add_to(name: &mut Name, byte: u8) {
    if byte == b':' && name.prefix.is_none() {
        name.prefix = Some(name.whole);
        name.local_hash = NameHash::START;
        name.local = LocalName::EMPTY;
    } else {
        name.local_hash = name.local_hash.and(byte);
        name.local.push(byte);
    }
    name.whole = name.whole.and(byte);
}
