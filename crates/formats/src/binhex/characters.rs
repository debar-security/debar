use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const CHARACTERS: &[u8; 64] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
const NO_CHARACTER: u8 = 0xff;
const SEXTETS: [u8; 256] = sextets();
const REPEATS_THE_LAST_BYTE: u8 = 0x90;
const HELD_AT_ONCE: u64 = 4096;
const CHARACTERS_DECODED_FOR_A_UNIT: u64 = 2;
const BYTES_LOOKED_AT_FOR_A_UNIT: u64 = 3;
const UNITS_FOR_A_BLOCK_DECODED: u64 = 4;
const BYTES_CHECKED_FOR_A_UNIT: usize = 4;
const UNITS_FOR_A_PIECE: u64 = 4;

#[expect(clippy::indexing_slicing)]
const fn sextets() -> [u8; 256] {
    let mut table = [NO_CHARACTER; 256];
    let mut at = 0usize;
    let mut character = 0u8;
    while at < table.len() {
        let mut place = 0usize;
        let mut sextet = 0u8;
        while place < CHARACTERS.len() {
            if CHARACTERS[place] == character {
                table[at] = sextet;
            }
            place = place.saturating_add(1);
            sextet = sextet.saturating_add(1);
        }
        at = at.saturating_add(1);
        character = character.saturating_add(1);
    }
    table
}

pub struct HeldText<'o> {
    object: Object<'o>,
    held: Vec<u8>,
    starts_at: u64,
}

impl<'o> HeldText<'o> {
    pub const fn of(object: Object<'o>) -> Self {
        Self {
            object,
            held: Vec::new(),
            starts_at: 0,
        }
    }

    fn some_from(&mut self, at: u64) -> Result<&[u8], InputError> {
        let is_held = at >= self.starts_at
            && at.saturating_sub(self.starts_at) < u64::try_from(self.held.len()).unwrap_or(0);
        if !is_held {
            let length = self.object.length().saturating_sub(at).min(HELD_AT_ONCE);
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_PIECE)?;
            self.held.resize(usize::try_from(length).unwrap_or(0), 0);
            self.starts_at = at;
            self.object.read_at(at, &mut self.held)?;
        }
        let skipped = usize::try_from(at.saturating_sub(self.starts_at)).unwrap_or(usize::MAX);
        Ok(self.held.get(skipped..).unwrap_or_default())
    }

    pub fn position_from(
        &mut self,
        at: u64,
        mut wanted: impl FnMut(u8) -> bool,
    ) -> Result<Option<u64>, InputError> {
        let mut at = at;
        loop {
            let piece = self.some_from(at)?;
            if piece.is_empty() {
                return Ok(None);
            }
            let found = piece.iter().position(|byte| wanted(*byte));
            let looked_at = u64::try_from(found.unwrap_or(piece.len())).unwrap_or(u64::MAX);
            self.object
                .work()
                .charge_within_the_budget(looked_at.div_ceil(BYTES_LOOKED_AT_FOR_A_UNIT))?;
            at = at.saturating_add(looked_at);
            if found.is_some() {
                return Ok(Some(at));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    AsTheReferenceReads,
    AsTheFormatDefines,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    EnoughDecoded,
    AtAColon,
    AtNoCharacter,
    AtTheEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colon {
    pub at: u64,
    pub decoded_before: u64,
}

pub struct Characters<'o> {
    text: HeldText<'o>,
    reading: Reading,
    at: u64,
    decoded: u64,
    first_colon: Option<Colon>,
    place_in_four: u8,
    bits_left_over: u8,
    a_count_follows: bool,
    last_byte: u8,
}

impl<'o> Characters<'o> {
    pub const fn from(text: HeldText<'o>, at: u64, reading: Reading) -> Self {
        Self {
            text,
            reading,
            at,
            decoded: 0,
            first_colon: None,
            place_in_four: 0,
            bits_left_over: 0,
            a_count_follows: false,
            last_byte: 0,
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub const fn decoded(&self) -> u64 {
        self.decoded
    }

    pub const fn first_colon(&self) -> Option<Colon> {
        self.first_colon
    }

    pub fn a_block_is_begun(&self) -> Result<(), InputError> {
        self.text
            .object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_BLOCK_DECODED)
    }

    pub fn checked(&self, bytes: &[u8]) -> Result<(), InputError> {
        self.text.object.work().charge_within_the_budget(
            u64::try_from(bytes.len().div_ceil(BYTES_CHECKED_FOR_A_UNIT)).unwrap_or(u64::MAX),
        )
    }

    pub const fn take_the_next_for_a_damaged_one(&mut self) {
        self.at = self.at.saturating_add(1);
        self.place_in_four = match self.place_in_four {
            place @ 0..=2 => place.saturating_add(1),
            _ => 0,
        };
    }

    pub fn into_text(self) -> HeldText<'o> {
        self.text
    }

    pub fn decode_until(
        &mut self,
        output: &mut Vec<u8>,
        at_least: usize,
    ) -> Result<Stop, InputError> {
        while output.len() < at_least {
            let already = output.len();
            let mut at = self.at;
            let piece = self.text.some_from(at)?;
            if piece.is_empty() {
                return Ok(Stop::AtTheEnd);
            }
            let mut stop = None;
            let mut read = 0u64;
            for character in piece {
                if output.len() >= at_least {
                    stop = Some(Stop::EnoughDecoded);
                    break;
                }
                let sextet = SEXTETS
                    .get(usize::from(*character))
                    .copied()
                    .unwrap_or(NO_CHARACTER);
                if sextet == NO_CHARACTER {
                    stop = match (character, self.reading) {
                        (b'\r' | b'\n', _) | (b' ' | b'\t', Reading::AsTheFormatDefines) => None,
                        (b':', Reading::AsTheFormatDefines) => Some(Stop::AtAColon),
                        (b':', Reading::AsTheReferenceReads) => {
                            let made = output.len().saturating_sub(already);
                            self.first_colon.get_or_insert(Colon {
                                at: at.saturating_add(read),
                                decoded_before: self
                                    .decoded
                                    .saturating_add(u64::try_from(made).unwrap_or(u64::MAX)),
                            });
                            None
                        }
                        _ => Some(Stop::AtNoCharacter),
                    };
                    if stop.is_some() {
                        break;
                    }
                    read = read.saturating_add(1);
                    continue;
                }
                read = read.saturating_add(1);
                let bits = self.bits_left_over;
                let byte = match self.place_in_four {
                    0 => {
                        self.place_in_four = 1;
                        self.bits_left_over = sextet << 2;
                        continue;
                    }
                    1 => {
                        self.place_in_four = 2;
                        self.bits_left_over = sextet << 4;
                        bits | (sextet >> 4)
                    }
                    2 => {
                        self.place_in_four = 3;
                        self.bits_left_over = sextet << 6;
                        bits | (sextet >> 2)
                    }
                    _ => {
                        self.place_in_four = 0;
                        bits | sextet
                    }
                };
                if self.a_count_follows {
                    self.a_count_follows = false;
                    if byte > 0 {
                        let repeated = usize::from(byte).saturating_sub(1);
                        output.resize(output.len().saturating_add(repeated), self.last_byte);
                        continue;
                    }
                    output.push(REPEATS_THE_LAST_BYTE);
                    self.last_byte = REPEATS_THE_LAST_BYTE;
                } else if byte == REPEATS_THE_LAST_BYTE {
                    self.a_count_follows = true;
                } else {
                    output.push(byte);
                    self.last_byte = byte;
                }
            }
            at = at.saturating_add(read);
            self.at = at;
            let made = output.len().saturating_sub(already);
            let bytes_made = u64::try_from(made).unwrap_or(u64::MAX);
            self.decoded = self.decoded.saturating_add(bytes_made);
            self.text
                .object
                .work()
                .charge_within_the_budget(read.div_ceil(CHARACTERS_DECODED_FOR_A_UNIT))?;
            self.text.object.charge_decoded(made)?;
            if let Some(stop) = stop {
                return Ok(stop);
            }
        }
        Ok(Stop::EnoughDecoded)
    }
}
