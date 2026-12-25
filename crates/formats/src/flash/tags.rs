use debar_platform::input::{InputError, ObjectBytes};

use crate::flash::header::{HEADER_BYTES, UNCOMPRESSED_MAGIC};
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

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

pub struct Tags {
    at: u64,
    end_of_the_sprite: Option<u64>,
    ended: bool,
}

impl Tags {
    pub fn of(file: &Object<'_>) -> Result<Option<Self>, InputError> {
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
            at: FRAME_SIZE_AT
                .saturating_add(frame_size_bytes)
                .saturating_add(FRAME_RATE_AND_COUNT_BYTES),
            end_of_the_sprite: None,
            ended: false,
        }))
    }

    pub fn next_carried(&mut self, file: &Object<'_>) -> Result<Option<Carried>, InputError> {
        while !self.ended {
            if self.end_of_the_sprite.is_some_and(|end| self.at >= end) {
                self.leave_the_sprite_or_end();
            }
            let Some(tag) = tag_at(self.at, file)? else {
                self.leave_the_sprite_or_end();
                continue;
            };
            match tag.code {
                END => self.leave_the_sprite_or_end(),
                DEFINE_BINARY_DATA => {
                    self.at = tag.contents.end();
                    return Ok(Some(Carried {
                        lies: tag
                            .contents
                            .up_to(file.length())
                            .behind(BYTES_BEFORE_BINARY_DATA),
                        is_cut_short: tag.contents.end() > file.length(),
                    }));
                }
                DEFINE_SPRITE if self.end_of_the_sprite.is_none() => {
                    self.at = tag
                        .contents
                        .offset
                        .saturating_add(BYTES_BEFORE_THE_TAGS_OF_A_SPRITE);
                    self.end_of_the_sprite = Some(tag.contents.end());
                }
                _ => self.at = tag.contents.end(),
            }
        }
        Ok(None)
    }

    const fn leave_the_sprite_or_end(&mut self) {
        match self.end_of_the_sprite.take() {
            Some(end) => self.at = end,
            None => self.ended = true,
        }
    }
}

fn tag_at(at: u64, file: &Object<'_>) -> Result<Option<Tag>, InputError> {
    let left = file.length().saturating_sub(at);
    let Some(header) = read_within(file, at, left.min(LONG_HEADER_BYTES))? else {
        return Ok(None);
    };
    if left < SHORT_HEADER_BYTES {
        return Ok(None);
    }
    let fields = Fields::of(&header);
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
            offset: at.saturating_add(header_bytes),
            length,
        },
    }))
}
