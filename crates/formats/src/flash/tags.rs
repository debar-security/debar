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

#[derive(Debug, Clone, Copy)]
pub struct Carried {
    pub lies: ObjectWindow,
    pub is_cut_short: bool,
}

#[derive(Debug, Clone, Copy)]
struct Tag {
    code: u16,
    contents: ObjectWindow,
}

#[derive(Debug, Clone, Copy)]
struct OpenSprites {
    count: u64,
    end_of_the_first: u64,
}

pub struct Tags<'o> {
    ahead: ReadAhead<'o>,
    file_length: u64,
    at: u64,
    sprites: Option<OpenSprites>,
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
            sprites: None,
            ended: false,
        }))
    }

    pub fn next_carried(&mut self) -> Result<Option<Carried>, InputError> {
        while !self.ended {
            if self
                .sprites
                .is_some_and(|sprites| self.at >= sprites.end_of_the_first)
            {
                self.leave_every_sprite_or_end();
            }
            let Some(tag) = self.tag()? else {
                self.leave_every_sprite_or_end();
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
                        is_cut_short: tag.contents.end() > self.file_length,
                    }));
                }
                DEFINE_SPRITE => {
                    self.at = tag
                        .contents
                        .offset
                        .saturating_add(BYTES_BEFORE_THE_TAGS_OF_A_SPRITE);
                    self.sprites = Some(self.sprites.map_or(
                        OpenSprites {
                            count: 1,
                            end_of_the_first: tag.contents.end(),
                        },
                        |outer| OpenSprites {
                            count: outer.count.saturating_add(1),
                            ..outer
                        },
                    ));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    const fn leave_a_sprite_or_end(&mut self) {
        match &mut self.sprites {
            Some(sprites) if sprites.count > 1 => {
                sprites.count = sprites.count.saturating_sub(1);
            }
            _ => self.leave_every_sprite_or_end(),
        }
    }

    const fn leave_every_sprite_or_end(&mut self) {
        match self.sprites.take() {
            Some(sprites) => self.at = sprites.end_of_the_first,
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
