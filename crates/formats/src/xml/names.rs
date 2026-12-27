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
    let mut name = NameBeingRead::NOTHING;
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
            name.goes_on_with(*byte, starts_a_part_of_a_name(*byte));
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
            if pass_a_character_of_a_name(bytes, &mut name)? {
                continue;
            }
            return name.whole().ok_or(Broken::Malformed);
        }
        if bytes.position().saturating_sub(started) > LONGEST_NAME {
            return Err(Broken::Malformed);
        }
        if !went_on {
            return name.whole().ok_or(Broken::Malformed);
        }
    }
}

fn pass_a_character_of_a_name(
    bytes: &mut XmlBytes<'_>,
    name: &mut NameBeingRead,
) -> Result<bool, Broken> {
    let mut character = [0u8; 4];
    for (into, byte) in character.iter_mut().zip(bytes.at_least(4)?) {
        *into = *byte;
    }
    let before = bytes.position();
    let next = the_first_character_of(&character);
    let starts = next.is_some_and(starts_a_name_past_ascii);
    if next.is_some_and(|next| !starts && !goes_on_in_a_name_past_ascii(next)) {
        return Ok(false);
    }
    if !starts && name.is_empty() {
        return Err(Broken::Malformed);
    }
    pass_a_character_past_ascii(bytes)?;
    let length = bytes.position().saturating_sub(before);
    for byte in character.iter().take(usize::try_from(length).unwrap_or(0)) {
        name.goes_on_with(*byte, starts);
    }
    Ok(true)
}

fn the_first_character_of(bytes: &[u8]) -> Option<char> {
    let whole = match std::str::from_utf8(bytes) {
        Ok(whole) => whole,
        Err(error) => std::str::from_utf8(bytes.get(..error.valid_up_to())?).ok()?,
    };
    whole.chars().next()
}

const fn starts_a_name_past_ascii(character: char) -> bool {
    matches!(
        character,
        '\u{c0}'..='\u{d6}'
            | '\u{d8}'..='\u{f6}'
            | '\u{f8}'..='\u{2ff}'
            | '\u{370}'..='\u{37d}'
            | '\u{37f}'..='\u{1fff}'
            | '\u{200c}'..='\u{200d}'
            | '\u{2070}'..='\u{218f}'
            | '\u{2c00}'..='\u{2fef}'
            | '\u{3001}'..='\u{d7ff}'
            | '\u{f900}'..='\u{fdcf}'
            | '\u{fdf0}'..='\u{fffd}'
            | '\u{10000}'..='\u{effff}'
    )
}

const fn goes_on_in_a_name_past_ascii(character: char) -> bool {
    starts_a_name_past_ascii(character)
        || matches!(
            character,
            '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}'
        )
}

const fn starts_a_part_of_a_name(byte: u8) -> bool {
    starts_a_name(byte) && byte != b':'
}

#[derive(Clone, Copy)]
enum Prefix {
    NotRead,
    Ended { it: NameHash, held: LocalName },
    Read(NameHash),
    NoneInThisName,
}

struct NameBeingRead {
    whole: NameHash,
    prefix: Prefix,
    local_hash: NameHash,
    local: LocalName,
}

impl NameBeingRead {
    const NOTHING: Self = Self {
        whole: NameHash::START,
        prefix: Prefix::NotRead,
        local_hash: NameHash::START,
        local: LocalName::EMPTY,
    };

    const fn is_empty(&self) -> bool {
        matches!(self.prefix, Prefix::NotRead) && self.local.length == 0
    }

    fn goes_on_with(&mut self, byte: u8, may_start_a_part: bool) {
        if let Prefix::Ended { it, held } = self.prefix {
            if may_start_a_part {
                self.prefix = Prefix::Read(it);
            } else {
                self.the_colon_parts_nothing(held);
            }
        }
        if byte == b':' && matches!(self.prefix, Prefix::NotRead) {
            if self.is_empty() {
                self.prefix = Prefix::NoneInThisName;
            } else {
                self.prefix = Prefix::Ended {
                    it: self.whole,
                    held: self.local,
                };
                self.whole = self.whole.and(byte);
                self.local_hash = NameHash::START;
                self.local = LocalName::EMPTY;
                return;
            }
        }
        self.whole = self.whole.and(byte);
        self.local_hash = self.local_hash.and(byte);
        self.local.push(byte);
    }

    fn the_colon_parts_nothing(&mut self, before: LocalName) {
        self.prefix = Prefix::NoneInThisName;
        self.local_hash = self.whole;
        self.local = before;
        self.local.push(b':');
    }

    fn whole(mut self) -> Option<Name> {
        if self.is_empty() {
            return None;
        }
        if let Prefix::Ended { held, .. } = self.prefix {
            self.the_colon_parts_nothing(held);
        }
        Some(Name {
            whole: self.whole,
            prefix: match self.prefix {
                Prefix::Read(prefix) => Some(prefix),
                Prefix::NotRead | Prefix::Ended { .. } | Prefix::NoneInThisName => None,
            },
            local_hash: self.local_hash,
            local: self.local,
        })
    }
}
