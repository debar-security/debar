use debar_platform::input::InputError;

use crate::byte_store::{Production, StoreError};
use crate::encoded_scripts::alphabet::{ESCAPE, PlaceInTheAlphabet, escaped};
use crate::encoded_scripts::length_field::{LENGTH_CHARACTERS, base64_value, length_stated_in};
use crate::encoded_scripts::mark::MARK;
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::module::{ModuleError, ObjectWindow};

const LENGTH_ENDS: &[u8] = b"==";
pub const BLOCK_ENDS: &[u8] = b"==^#~@";
const FIRST_HIGH_CHARACTER: u16 = 0x80;
const BYTES_WRITTEN_TOGETHER: usize = 4096;
const CHARACTERS_CHARGED_TOGETHER: u64 = 256;
const CHARACTERS_BEFORE_A_BLOCK: u64 = 14;
const CHARACTERS_OF_A_CHECK: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HighBytes {
    StandAlone,
    LeadPairs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRead {
    pub ends_at: u64,
    pub is_whole: bool,
    pub held_a_high_byte: bool,
}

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
        match unit_at(text, characters, characters.place(length_at, index))? {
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
        cut_at: u64::MAX,
        length: u64::from(length_stated_in(&field)),
    }))
}

#[derive(Debug, Clone, Copy)]
pub struct Block {
    characters: Characters,
    data_at: u64,
    cut_at: u64,
    length: u64,
}

impl Block {
    pub const fn is_in_one_byte_characters(&self) -> bool {
        matches!(self.characters, Characters::OneByte)
    }

    pub const fn cut_at(self, at: u64) -> Self {
        Self { cut_at: at, ..self }
    }

    pub fn decode(
        &self,
        text: &mut EncodedDataInAText<'_>,
        high_bytes: HighBytes,
        into: Option<&mut dyn Production>,
    ) -> Result<BlockRead, ModuleError> {
        let mut decoding = Decoding {
            block: *self,
            text,
            high_bytes,
            into: DecodedText {
                production: into,
                waiting: Vec::with_capacity(BYTES_WRITTEN_TOGETHER),
                lead_surrogate: None,
            },
            at: self.data_at,
            counted: 0,
            place: PlaceInTheAlphabet::default(),
            uncharged: 0,
            held_a_high_byte: false,
            is_damaged: false,
        };
        let ended_as_stated = decoding.read_up_to_its_end()?;
        decoding.charge()?;
        decoding.into.finish()?;
        Ok(BlockRead {
            ends_at: decoding.at,
            is_whole: ended_as_stated && !decoding.is_damaged,
            held_a_high_byte: decoding.held_a_high_byte,
        })
    }
}

struct Decoding<'t, 'o, 'p> {
    block: Block,
    text: &'t mut EncodedDataInAText<'o>,
    high_bytes: HighBytes,
    into: DecodedText<'p>,
    at: u64,
    counted: u64,
    place: PlaceInTheAlphabet,
    uncharged: u64,
    held_a_high_byte: bool,
    is_damaged: bool,
}

impl Decoding<'_, '_, '_> {
    fn read_up_to_its_end(&mut self) -> Result<bool, ModuleError> {
        while let Some(unit) = self.unit()? {
            self.also_read_a_character()?;
            if unit == u16::from(b'\r') || unit == u16::from(b'\n') {
                self.step();
                continue;
            }
            if self.counted >= self.block.length && self.the_block_ends_here()? {
                return Ok(self.counted == self.block.length);
            }
            if unit == u16::from(b'#') && self.another_block_starts_here()? {
                return Ok(false);
            }
            if !self.a_character_is_decoded(unit)? && self.counted >= self.block.length {
                return Ok(false);
            }
        }
        Ok(false)
    }

    fn another_block_starts_here(&mut self) -> Result<bool, ModuleError> {
        let mark = MarkFound {
            at: self.at,
            characters: self.block.characters,
        };
        Ok(block_starts_at(self.text, mark)?.is_some())
    }

    fn a_character_is_decoded(&mut self, unit: u16) -> Result<bool, ModuleError> {
        self.step();
        self.counted = self.counted.saturating_add(1);
        if unit >= FIRST_HIGH_CHARACTER {
            self.held_a_high_byte = true;
            self.into.put(unit, self.block.characters)?;
            if self.high_bytes == HighBytes::LeadPairs
                && let Some(second) = self.unit()?
            {
                self.step();
                self.into.put(second, self.block.characters)?;
            }
            return Ok(true);
        }
        let written = u8::try_from(unit).unwrap_or(0);
        let (character, is_of_the_alphabet) = if written == ESCAPE {
            self.place.pass();
            self.counted = self.counted.saturating_add(1);
            let follows = self.unit()?.and_then(|unit| u8::try_from(unit).ok());
            match follows.and_then(escaped) {
                Some(character) => {
                    self.step();
                    (character, true)
                }
                None => (written, false),
            }
        } else {
            (self.place.read(written), !matches!(written, b'<' | b'>'))
        };
        self.is_damaged |= !is_of_the_alphabet;
        self.into.put(u16::from(character), self.block.characters)?;
        Ok(is_of_the_alphabet)
    }

    fn the_block_ends_here(&mut self) -> Result<bool, ModuleError> {
        let characters = self.block.characters;
        let checksum_ends_at = characters.place(self.at, LENGTH_CHARACTERS);
        self.uncharged = self.uncharged.saturating_add(CHARACTERS_OF_A_CHECK);
        if !holds(self.text, characters, checksum_ends_at, BLOCK_ENDS)? {
            return Ok(false);
        }
        for index in 0..LENGTH_CHARACTERS {
            if !unit_at(self.text, characters, characters.place(self.at, index))?
                .is_some_and(is_base64)
            {
                return Ok(false);
            }
        }
        self.at = characters.place(checksum_ends_at, BLOCK_ENDS.len());
        Ok(true)
    }

    fn unit(&mut self) -> Result<Option<u16>, ModuleError> {
        if self.at >= self.block.cut_at {
            return Ok(None);
        }
        Ok(unit_at(self.text, self.block.characters, self.at)?)
    }

    const fn step(&mut self) {
        self.at = self.at.saturating_add(self.block.characters.bytes_each());
    }

    fn also_read_a_character(&mut self) -> Result<(), ModuleError> {
        self.uncharged = self.uncharged.saturating_add(1);
        if self.uncharged >= CHARACTERS_CHARGED_TOGETHER {
            self.charge()?;
        }
        Ok(())
    }

    #[cold]
    fn charge(&mut self) -> Result<(), ModuleError> {
        let characters = std::mem::take(&mut self.uncharged);
        Ok(self.text.charge_reading(characters)?)
    }
}

struct DecodedText<'p> {
    production: Option<&'p mut dyn Production>,
    waiting: Vec<u8>,
    lead_surrogate: Option<u16>,
}

impl DecodedText<'_> {
    fn put(&mut self, unit: u16, characters: Characters) -> Result<(), StoreError> {
        match (characters, u8::try_from(unit)) {
            (Characters::OneByte, Ok(byte)) => self.waiting.push(byte),
            (_, Ok(byte)) if byte.is_ascii() && self.lead_surrogate.is_none() => {
                self.waiting.push(byte);
            }
            _ => self.put_in_utf_8(unit),
        }
        if self.waiting.len() >= BYTES_WRITTEN_TOGETHER {
            self.write_what_waits()?;
        }
        Ok(())
    }

    fn put_in_utf_8(&mut self, unit: u16) {
        let lead = self.lead_surrogate.take();
        if lead.is_none() && (0xd800..0xdc00).contains(&unit) {
            self.lead_surrogate = Some(unit);
            return;
        }
        for character in char::decode_utf16(lead.into_iter().chain([unit])) {
            let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
            self.waiting
                .extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }

    fn finish(&mut self) -> Result<(), StoreError> {
        if self.lead_surrogate.take().is_some() {
            self.waiting.extend_from_slice(
                char::REPLACEMENT_CHARACTER
                    .encode_utf8(&mut [0; 4])
                    .as_bytes(),
            );
        }
        self.write_what_waits()
    }

    fn write_what_waits(&mut self) -> Result<(), StoreError> {
        if let Some(production) = &mut self.production {
            production.write(&self.waiting)?;
        }
        self.waiting.clear();
        Ok(())
    }
}

impl Characters {
    fn place(self, from: u64, characters: usize) -> u64 {
        u64::try_from(characters)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.bytes_each())
            .saturating_add(from)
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
        if unit_at(text, characters, characters.place(at, index))? != Some(u16::from(*character)) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn unit_at(
    text: &mut EncodedDataInAText<'_>,
    characters: Characters,
    at: u64,
) -> Result<Option<u16>, InputError> {
    let Some(first) = text.byte(at)? else {
        return Ok(None);
    };
    let unit = match characters {
        Characters::OneByte => return Ok(Some(u16::from(first))),
        Characters::Utf16LittleEndian => u16::from_le_bytes,
        Characters::Utf16BigEndian => u16::from_be_bytes,
    };
    Ok(text
        .byte(at.saturating_add(1))?
        .map(|second| unit([first, second])))
}
