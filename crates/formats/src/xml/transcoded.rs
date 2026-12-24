use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::module::ModuleError;
use crate::object::Object;
use crate::xml::characters::Encoding;
use crate::xml::strict::prolog::{DECLARATION_READ, DeclaredCharacters, declaration_in};
use crate::xml::transcoded::switches::{Switches, SwitchingFamily};
use crate::xml::transcoded::two_bytes::{TwoByteFamily, TwoBytes};
use crate::xml::transcoded::utf_7::Utf7;

pub mod switches;
pub mod two_bytes;
mod utf_7;

const READ_AT_ONCE: u64 = 8 * 1024;
const UNITS_FOR_A_BYTE: u64 = 1;
const UNITS_FOR_A_BYTE_AMONG_SWITCHES: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharactersToTranscode {
    Latin1,
    Utf7,
    OfTwoBytes(TwoByteFamily),
    AmongSwitches(SwitchingFamily),
}

impl CharactersToTranscode {
    const fn become_known(self) -> bool {
        matches!(self, Self::Latin1 | Self::Utf7)
    }

    const fn units_for_a_byte(self) -> u64 {
        match self {
            Self::Latin1 | Self::Utf7 | Self::OfTwoBytes(_) => UNITS_FOR_A_BYTE,
            Self::AmongSwitches(_) => UNITS_FOR_A_BYTE_AMONG_SWITCHES,
        }
    }
}

enum Reading {
    Latin1,
    Utf7(Utf7),
    TwoBytes(TwoBytes),
    Switches(Switches),
}

impl Reading {
    const fn of(characters: CharactersToTranscode) -> Self {
        match characters {
            CharactersToTranscode::Latin1 => Self::Latin1,
            CharactersToTranscode::Utf7 => Self::Utf7(Utf7::new()),
            CharactersToTranscode::OfTwoBytes(family) => Self::TwoBytes(TwoBytes::of(family)),
            CharactersToTranscode::AmongSwitches(family) => Self::Switches(Switches::of(family)),
        }
    }

    fn read(&mut self, piece: &[u8], written: &mut Written) {
        for byte in piece {
            match self {
                Self::Latin1 => written.character(char::from(*byte)),
                Self::Utf7(reading) => reading.read(*byte, written),
                Self::TwoBytes(reading) => reading.read(*byte, written),
                Self::Switches(reading) => reading.read(*byte, written),
            }
        }
    }

    fn is_between_characters(&self) -> bool {
        match self {
            Self::Latin1 => true,
            Self::Utf7(reading) => reading.is_between_characters(),
            Self::TwoBytes(reading) => reading.is_between_characters(),
            Self::Switches(reading) => reading.is_between_characters(),
        }
    }
}

pub struct Written {
    bytes: Vec<u8>,
    some_was_malformed: bool,
}

impl Written {
    fn ascii(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn character(&mut self, character: char) {
        let mut encoded = [0u8; 4];
        self.bytes
            .extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
    }

    fn a_character_not_known(&mut self) {
        self.character(char::REPLACEMENT_CHARACTER);
    }

    const fn name_what_follows_as_malformed(&mut self) {
        self.some_was_malformed = true;
    }

    fn malformed(&mut self) {
        self.name_what_follows_as_malformed();
        self.a_character_not_known();
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Transcoded {
    pub encoding: Encoding,
    pub known_to_the_reference: bool,
    pub malformed: bool,
}

pub enum Opening {
    ReadInPlace,
    ToTranscode {
        characters: CharactersToTranscode,
        known_to_the_reference: bool,
        starts_at: u64,
    },
    InUnknownCharacters,
}

pub fn opening_of(object: &Object<'_>) -> Result<Opening, InputError> {
    let read = object
        .length()
        .min(u64::try_from(DECLARATION_READ).unwrap_or(0));
    let mut starts = vec![0u8; usize::try_from(read).unwrap_or(0)];
    object.read_at(0, &mut starts)?;
    let Some(declaration) = declaration_in(&starts) else {
        return Ok(Opening::ReadInPlace);
    };
    Ok(match declaration.characters {
        DeclaredCharacters::ToTranscode {
            characters,
            known_to_the_reference,
        } => Opening::ToTranscode {
            characters,
            known_to_the_reference,
            starts_at: u64::try_from(declaration.ends_at).unwrap_or(0),
        },
        DeclaredCharacters::ReadInPlace { .. } => Opening::ReadInPlace,
        DeclaredCharacters::Unknown => Opening::InUnknownCharacters,
    })
}

pub fn transcode(
    object: &Object<'_>,
    from: CharactersToTranscode,
    known_to_the_reference: bool,
    starts_at: u64,
    into: &mut dyn Production,
) -> Result<Transcoded, ModuleError> {
    let mut reading = Reading::of(from);
    let mut written = Written {
        bytes: Vec::new(),
        some_was_malformed: false,
    };
    let mut at = starts_at;
    let mut piece = Vec::new();
    while at < object.length() {
        let length = object.length().saturating_sub(at).min(READ_AT_ONCE);
        object
            .work()
            .charge_within_the_budget(length.saturating_mul(from.units_for_a_byte()))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        written.bytes.clear();
        reading.read(&piece, &mut written);
        into.write(&written.bytes)?;
        at = at.saturating_add(length);
    }
    Ok(Transcoded {
        encoding: if from.become_known() {
            Encoding::Utf8
        } else {
            Encoding::HoldsAscii
        },
        known_to_the_reference,
        malformed: written.some_was_malformed || !reading.is_between_characters(),
    })
}

#[cfg(test)]
mod tests;
