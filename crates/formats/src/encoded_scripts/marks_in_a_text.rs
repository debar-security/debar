use debar_platform::input::InputError;

use crate::encoded_scripts::block_of_a_text::{
    BLOCK_ENDS, Block, MarkFound, block_starts_at, holds,
};
use crate::encoded_scripts::mark::MARK;
use crate::encoded_text::{Characters, EncodedDataInAText};
use crate::object::Object;

const MARK_STARTS: u8 = b'#';
const CHARACTERS_OF_A_CHECK: u64 = 4;
const BYTES_OF_AN_END_BEFORE_ITS_NUMBER_SIGN: u64 = 3;

pub struct Stretch {
    pub ends_at: u64,
    pub holds_the_end_of_a_block: bool,
}

pub struct MarksInAText<'o> {
    characters: EncodedDataInAText<'o>,
    next_at: u64,
    passed_a_mark_no_block_follows: bool,
}

impl<'o> MarksInAText<'o> {
    pub const fn from(text: Object<'o>, at: u64) -> Self {
        Self {
            characters: EncodedDataInAText::new(text),
            next_at: at,
            passed_a_mark_no_block_follows: false,
        }
    }

    pub const fn text(&self) -> &Object<'o> {
        self.characters.text()
    }

    pub const fn characters(&mut self) -> &mut EncodedDataInAText<'o> {
        &mut self.characters
    }

    pub const fn go_on_from(&mut self, at: u64) {
        self.next_at = at;
    }

    pub const fn passed_a_mark_no_block_follows(&self) -> bool {
        self.passed_a_mark_no_block_follows
    }

    pub fn next_block(&mut self) -> Result<Option<(MarkFound, Block)>, InputError> {
        while let Some(at) = self.characters.next_of(MARK_STARTS, self.next_at)? {
            self.next_at = at.saturating_add(1);
            let Some(mark) = self.mark_at(at)? else {
                continue;
            };
            if let Some(block) = block_starts_at(&mut self.characters, mark)? {
                return Ok(Some((mark, block)));
            }
            self.passed_a_mark_no_block_follows = true;
        }
        Ok(None)
    }

    pub fn stretch_up_to_the_next_block(&mut self, from: u64) -> Result<Stretch, InputError> {
        let mut holds_the_end_of_a_block = false;
        let mut at = from;
        while let Some(found) = self.characters.next_of(MARK_STARTS, at)? {
            if let Some(mark) = self.mark_at(found)?
                && block_starts_at(&mut self.characters, mark)?.is_some()
            {
                return Ok(Stretch {
                    ends_at: found,
                    holds_the_end_of_a_block,
                });
            }
            let end_starts = found.saturating_sub(BYTES_OF_AN_END_BEFORE_ITS_NUMBER_SIGN);
            holds_the_end_of_a_block = holds_the_end_of_a_block
                || holds(
                    &mut self.characters,
                    Characters::OneByte,
                    end_starts,
                    BLOCK_ENDS,
                )?;
            at = found.saturating_add(1);
        }
        Ok(Stretch {
            ends_at: u64::MAX,
            holds_the_end_of_a_block,
        })
    }

    fn mark_at(&mut self, at: u64) -> Result<Option<MarkFound>, InputError> {
        self.characters.charge_reading(CHARACTERS_OF_A_CHECK)?;
        let before = at.saturating_sub(1);
        let is_the_second_byte_of_its_unit =
            !at.is_multiple_of(2) && self.characters.byte(before)? == Some(0);
        let wide = if is_the_second_byte_of_its_unit {
            MarkFound {
                at: before,
                characters: Characters::Utf16BigEndian,
            }
        } else {
            MarkFound {
                at,
                characters: Characters::Utf16LittleEndian,
            }
        };
        let in_one_byte = MarkFound {
            at,
            characters: Characters::OneByte,
        };
        for mark in [in_one_byte, wide] {
            if holds(&mut self.characters, mark.characters, mark.at, MARK)? {
                return Ok(Some(mark));
            }
        }
        Ok(None)
    }
}
