use debar_platform::input::InputError;

use crate::encoded_scripts::alphabet::escaped;
use crate::encoded_scripts::length_field::{LENGTH_CHARACTERS, base64_value, length_stated_in};
use crate::encoded_scripts::mark::MARK;
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::module::ObjectWindow;

const LENGTH_ENDS: &[u8] = b"==";
const BLOCK_ENDS: &[u8] = b"==^#~@";
const CHARACTERS_BEFORE_A_BLOCK: u64 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkFound {
    pub at: u64,
    pub characters: Characters,
}

impl MarkFound {
    pub fn with_the_length_stated(self) -> ObjectWindow {
        let characters = MARK
            .len()
            .saturating_add(LENGTH_CHARACTERS)
            .saturating_add(LENGTH_ENDS.len());
        ObjectWindow {
            offset: self.at,
            length: self.characters.place(0, characters),
        }
    }
}

pub fn block_starts_at(
    text: &mut EncodedDataInAText<'_>,
    MarkFound { at, characters }: MarkFound,
) -> Result<Option<Block>, InputError> {
    text.charge_reading(CHARACTERS_BEFORE_A_BLOCK)?;
    let mut field = [0; LENGTH_CHARACTERS];
    let length_at = characters.place(at, MARK.len());
    if !holds(text, characters, at, MARK)?
        || !holds(
            text,
            characters,
            characters.place(length_at, LENGTH_CHARACTERS),
            LENGTH_ENDS,
        )?
    {
        return Ok(None);
    }
    for (index, value) in field.iter_mut().enumerate() {
        match characters.unit_at(text, characters.place(length_at, index))? {
            Some(unit) if is_base64(unit) => *value = u8::try_from(unit).unwrap_or(0),
            _ => return Ok(None),
        }
    }
    Ok(Some(Block {
        characters,
        data_at: characters.place(
            length_at,
            LENGTH_CHARACTERS.saturating_add(LENGTH_ENDS.len()),
        ),
        length: u64::from(length_stated_in(&field)),
    }))
}

#[derive(Debug, Clone, Copy)]
pub struct Block {
    characters: Characters,
    data_at: u64,
    length: u64,
}

impl Block {
    pub const fn characters(&self) -> Characters {
        self.characters
    }

    pub const fn data_at(&self) -> u64 {
        self.data_at
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    pub fn end_at(
        &self,
        text: &mut EncodedDataInAText<'_>,
        ends_at: u64,
    ) -> Result<EndOfAWholeBlock, InputError> {
        let follows = self.characters.unit_at(text, ends_at)?;
        let mark = MarkFound {
            at: ends_at,
            characters: self.characters,
        };
        Ok(EndOfAWholeBlock {
            ends_at,
            an_escaped_character_follows: follows
                .and_then(|unit| u8::try_from(unit).ok())
                .is_some_and(|character| escaped(character).is_some())
                && block_starts_at(text, mark)?.is_none(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndOfAWholeBlock {
    pub ends_at: u64,
    pub an_escaped_character_follows: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEnd {
    WithItsChecksum,
    BehindItsChecksum,
}

impl BlockEnd {
    pub const CHARACTERS_CHARGED: u64 = 2;

    pub fn ends_at(
        self,
        text: &mut EncodedDataInAText<'_>,
        characters: Characters,
        at: u64,
    ) -> Result<Option<u64>, InputError> {
        let checksum = match self {
            Self::WithItsChecksum => LENGTH_CHARACTERS,
            Self::BehindItsChecksum => 0,
        };
        let checksum_ends_at = characters.place(at, checksum);
        if !holds(text, characters, checksum_ends_at, BLOCK_ENDS)? {
            return Ok(None);
        }
        for index in 0..checksum {
            if !characters
                .unit_at(text, characters.place(at, index))?
                .is_some_and(is_base64)
            {
                return Ok(None);
            }
        }
        Ok(Some(characters.place(checksum_ends_at, BLOCK_ENDS.len())))
    }
}

impl Characters {
    pub fn place(self, from: u64, characters: usize) -> u64 {
        u64::try_from(characters)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.bytes_each())
            .saturating_add(from)
    }

    pub fn unit_at(
        self,
        text: &mut EncodedDataInAText<'_>,
        at: u64,
    ) -> Result<Option<u16>, InputError> {
        let Some(first) = text.byte(at)? else {
            return Ok(None);
        };
        let unit = match self {
            Self::OneByte => return Ok(Some(u16::from(first))),
            Self::Utf16LittleEndian => u16::from_le_bytes,
            Self::Utf16BigEndian => u16::from_be_bytes,
        };
        Ok(text
            .byte(at.saturating_add(1))?
            .map(|second| unit([first, second])))
    }
}

fn is_base64(unit: u16) -> bool {
    u8::try_from(unit).is_ok_and(|character| base64_value(character).is_some())
}

pub fn holds(
    text: &mut EncodedDataInAText<'_>,
    characters: Characters,
    at: u64,
    wanted: &[u8],
) -> Result<bool, InputError> {
    for (index, character) in wanted.iter().enumerate() {
        if characters.unit_at(text, characters.place(at, index))? != Some(u16::from(*character)) {
            return Ok(false);
        }
    }
    Ok(true)
}
