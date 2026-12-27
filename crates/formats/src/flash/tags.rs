use debar_platform::input::{InputError, ObjectBytes};

use crate::flash::header::{HEADER_BYTES, UNCOMPRESSED_MAGIC};
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::read_ahead::ReadAhead;

const FRAME_SIZE_AT: u64 = HEADER_BYTES;
const BITS_BEFORE_THE_FRAME_SIZE: u64 = 5;
const NUMBERS_IN_A_FRAME_SIZE: u64 = 4;
const FRAME_RATE_AND_COUNT_BYTES: u64 = 4;
const SHORT_HEADER_BYTES: u64 = 2;
const LONG_HEADER_BYTES: u64 = 6;
const LENGTH_STANDS_BEHIND: u16 = 0x3f;
const END: u16 = 0;
const DEFINE_SPRITE: u16 = 39;
const DEFINE_BINARY_DATA: u16 = 87;
const BYTES_BEFORE_THE_TAGS_OF_A_SPRITE: u64 = 4;
const BYTES_BEFORE_BINARY_DATA: u64 = 6;
const READ_AT_ONCE: u64 = 4 * 1024;
const UNITS_FOR_A_TAG: u64 = 3;
const MOST_OPEN_SPRITES: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct Carried {
    pub lies: ObjectWindow,
    pub names_damage: bool,
}

#[derive(Debug, Clone, Copy)]
struct Tag {
    code: u16,
    contents: ObjectWindow,
}

pub struct Tags<'o> {
    ahead: ReadAhead<'o>,
    file_length: u64,
    at: u64,
    ends_of_open_sprites: Vec<u64>,
    ended: bool,
}

impl<'o> Tags<'o> {
    pub fn of(file: &Object<'o>) -> Result<Option<Self>, InputError> {
        let start = read_within(file, 0, UNCOMPRESSED_MAGIC.as_slice().length())?;
        if start.is_none_or(|start| start != UNCOMPRESSED_MAGIC) {
            return Ok(None);
        }
        let Some(bits) = read_within(file, FRAME_SIZE_AT, 1)? else {
            return Ok(None);
        };
        let bits_a_number = bits.first().map_or(0, |first| u64::from(first >> 3));
        let frame_size_bytes = bits_a_number
            .saturating_mul(NUMBERS_IN_A_FRAME_SIZE)
            .saturating_add(BITS_BEFORE_THE_FRAME_SIZE)
            .div_ceil(8);
        Ok(Some(Self {
            ahead: ReadAhead::of(file.clone(), READ_AT_ONCE),
            file_length: file.length(),
            at: FRAME_SIZE_AT
                .saturating_add(frame_size_bytes)
                .saturating_add(FRAME_RATE_AND_COUNT_BYTES),
            ends_of_open_sprites: Vec::new(),
            ended: false,
        }))
    }

    pub fn next_carried(&mut self) -> Result<Option<Carried>, InputError> {
        while !self.ended {
            let sprite_ends_at = self.ends_of_open_sprites.last().copied();
            if sprite_ends_at.is_some_and(|end| self.at >= end) {
                self.leave_a_sprite_or_end();
                continue;
            }
            let Some(tag) = self.tag()? else {
                self.leave_a_sprite_or_end();
                continue;
            };
            self.at = tag.contents.end();
            match tag.code {
                END => self.leave_a_sprite_or_end(),
                DEFINE_BINARY_DATA => {
                    return Ok(Some(Carried {
                        lies: tag
                            .contents
                            .up_to(self.file_length)
                            .behind(BYTES_BEFORE_BINARY_DATA),
                        names_damage: tag.contents.end() > self.file_length,
                    }));
                }
                DEFINE_SPRITE if self.ends_of_open_sprites.len() < MOST_OPEN_SPRITES => {
                    let end = sprite_ends_at.map_or(self.at, |outer| outer.min(self.at));
                    self.ends_of_open_sprites.push(end);
                    self.at = tag
                        .contents
                        .offset
                        .saturating_add(BYTES_BEFORE_THE_TAGS_OF_A_SPRITE);
                }
                DEFINE_SPRITE => {
                    return Ok(Some(Carried {
                        lies: tag.contents.up_to(self.file_length),
                        names_damage: true,
                    }));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn leave_a_sprite_or_end(&mut self) {
        match self.ends_of_open_sprites.pop() {
            Some(end) => self.at = end,
            None => self.ended = true,
        }
    }

    fn tag(&mut self) -> Result<Option<Tag>, InputError> {
        self.ahead.charge(UNITS_FOR_A_TAG)?;
        let left = self.file_length.saturating_sub(self.at);
        if left < SHORT_HEADER_BYTES {
            return Ok(None);
        }
        if self.ahead.as_much_as_is_held(self.at).length() < left.min(LONG_HEADER_BYTES) {
            self.ahead.refill(self.at)?;
        }
        let fields = Fields::of(self.ahead.as_much_as_is_held(self.at));
        let code_and_length = fields.u16_at(0);
        let short_length = code_and_length & LENGTH_STANDS_BEHIND;
        let (header_bytes, length) = if short_length == LENGTH_STANDS_BEHIND {
            (LONG_HEADER_BYTES, u64::from(fields.u32_at(2)))
        } else {
            (SHORT_HEADER_BYTES, u64::from(short_length))
        };
        Ok(Some(Tag {
            code: code_and_length >> 6,
            contents: ObjectWindow {
                offset: self.at.saturating_add(header_bytes),
                length,
            },
        }))
    }
}
