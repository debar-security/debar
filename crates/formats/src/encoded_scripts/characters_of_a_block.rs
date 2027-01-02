use crate::encoded_scripts::alphabet::{ESCAPE, escaped};
use crate::encoded_scripts::block_of_a_text::{
    Block, CHARACTERS_TO_LOOK_FOR_AN_END, MarkFound, block_ends_at, block_starts_at,
};
use crate::encoded_scripts::splitting_rule::{
    CharacterTaken, MOST_BYTES_OF_A_CHARACTER, SplittingRule,
};
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::module::ModuleError;

const FIRST_HIGH_CHARACTER: u16 = 0x80;
const FIRST_PRINTED_CHARACTER: u8 = b' ';
const LAST_ONE_BYTE_CHARACTER: u8 = 0x7f;
const CHARACTERS_CHARGED_TOGETHER: u64 = 256;
const CHARACTERS_TO_SPLIT_ONE_OFF: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Character {
    LineEnd,
    Written(u8),
    Escape(Option<u8>),
    Wide(u16),
    High(HighCharacter),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighCharacter {
    window: [u8; MOST_BYTES_OF_A_CHARACTER],
    bytes_there: usize,
    pub taken: CharacterTaken,
}

impl HighCharacter {
    pub fn bytes(&self) -> &[u8] {
        self.window.get(..self.taken.bytes).unwrap_or_default()
    }

    pub fn and_what_follows(&self) -> &[u8] {
        self.window.get(..self.bytes_there).unwrap_or_default()
    }
}

impl Character {
    pub const fn counted(self) -> u64 {
        match self {
            Self::LineEnd => 0,
            Self::Written(_) | Self::Wide(_) => 1,
            Self::Escape(_) => 2,
            Self::High(character) => character.taken.counted,
        }
    }

    pub const fn is_plain(self) -> bool {
        matches!(
            self,
            Self::Written(b'\t' | FIRST_PRINTED_CHARACTER..=LAST_ONE_BYTE_CHARACTER)
                | Self::Escape(Some(_))
        )
    }

    pub const fn is_one_the_encoder_writes(self) -> bool {
        !matches!(self, Self::Written(b'<' | b'>') | Self::Escape(None))
    }
}

pub struct CharactersOfABlock<'t, 'o> {
    block: Block,
    text: &'t mut EncodedDataInAText<'o>,
    rule: SplittingRule,
    at: u64,
    uncharged: u64,
}

impl<'t, 'o> CharactersOfABlock<'t, 'o> {
    pub const fn from(
        block: Block,
        text: &'t mut EncodedDataInAText<'o>,
        rule: SplittingRule,
    ) -> Self {
        Self {
            at: block.data_at(),
            block,
            text,
            rule,
            uncharged: 0,
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub fn unit(&mut self) -> Result<Option<u16>, ModuleError> {
        Ok(self.block.characters().unit_at(self.text, self.at)?)
    }

    pub fn next(&mut self, unit: u16) -> Result<Character, ModuleError> {
        self.also_read(1)?;
        if unit >= FIRST_HIGH_CHARACTER {
            return self.high_character(unit);
        }
        self.step();
        Ok(match u8::try_from(unit).unwrap_or_default() {
            b'\r' | b'\n' => Character::LineEnd,
            ESCAPE => {
                let follows = self.unit()?.and_then(|unit| u8::try_from(unit).ok());
                let character = follows.and_then(escaped);
                if character.is_some() {
                    self.step();
                }
                Character::Escape(character)
            }
            written => Character::Written(written),
        })
    }

    fn high_character(&mut self, unit: u16) -> Result<Character, ModuleError> {
        if self.block.characters() != Characters::OneByte {
            self.step();
            return Ok(Character::Wide(unit));
        }
        self.also_read(CHARACTERS_TO_SPLIT_ONE_OFF)?;
        let mut character = HighCharacter {
            window: [0; MOST_BYTES_OF_A_CHARACTER],
            bytes_there: 0,
            taken: CharacterTaken {
                bytes: 0,
                counted: 0,
            },
        };
        for (at, byte) in (self.at..).zip(&mut character.window) {
            let Some(there) = self.text.byte(at)? else {
                break;
            };
            *byte = there;
            character.bytes_there = character.bytes_there.saturating_add(1);
        }
        character.taken = self.rule.taken_from(character.and_what_follows());
        self.at = Characters::OneByte.place(self.at, character.taken.bytes);
        Ok(Character::High(character))
    }

    pub fn the_block_ends_here(&mut self) -> Result<Option<u64>, ModuleError> {
        self.also_read(CHARACTERS_TO_LOOK_FOR_AN_END)?;
        Ok(block_ends_at(self.text, self.block.characters(), self.at)?)
    }

    pub fn another_block_starts_at(&mut self, at: u64) -> Result<bool, ModuleError> {
        let mark = MarkFound {
            at,
            characters: self.block.characters(),
        };
        Ok(block_starts_at(self.text, mark)?.is_some())
    }

    const fn step(&mut self) {
        self.at = self.at.saturating_add(self.block.characters().bytes_each());
    }

    pub fn also_read(&mut self, characters: u64) -> Result<(), ModuleError> {
        self.uncharged = self.uncharged.saturating_add(characters);
        if self.uncharged >= CHARACTERS_CHARGED_TOGETHER {
            self.charge()?;
        }
        Ok(())
    }

    #[cold]
    pub fn charge(&mut self) -> Result<(), ModuleError> {
        let characters = std::mem::take(&mut self.uncharged);
        Ok(self.text.charge_reading(characters)?)
    }
}
