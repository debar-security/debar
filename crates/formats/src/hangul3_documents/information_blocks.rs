use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::hangul3_documents::reading_ahead::ReadingAhead;
use crate::module::ObjectWindow;

const END: u32 = 0;
const PICTURE: u32 = 1;
const LINKS: u32 = 3;
const PRESENTATION: u32 = 4;
const BOOKING: u32 = 5;
const BACKGROUND_PICTURE: u32 = 6;
const TABLE_EXTENSION: u32 = 0x100;
const PRESS_FRAME_FIELD_NAMES: u32 = 0x101;
const PICTURE_STARTS_AT: u64 = 32;
const BACKGROUND_PICTURE_STARTS_AT: u64 = 324;
const LINK_BYTES: u64 = 617;
const LINKS_MACRO_AT: u64 = 288;
const LINKS_MACRO_BYTES: u64 = 325;
const NUMBER_BYTES: u64 = 4;
const UNITS_FOR_A_BLOCK: u64 = 8;
const BEHIND_THE_TEXT: u32 = 0x8000_0000;

pub enum Block {
    Data(ObjectWindow, FoundBy),
    Links(Links),
    TheEnd { at: u64 },
    NotAsTheFormatSays,
}

pub struct InformationBlocks {
    pub at: u64,
}

impl InformationBlocks {
    pub fn next_found(&mut self, body: &mut ReadingAhead<'_>) -> Result<Block, InputError> {
        loop {
            body.work_on_a_step(UNITS_FOR_A_BLOCK)?;
            let Some(id) = body.u32_at(self.at)? else {
                return Ok(Block::NotAsTheFormatSays);
            };
            self.at = self.at.saturating_add(NUMBER_BYTES);
            if id == BOOKING {
                continue;
            }
            let Some(block) = block_of_a_stated_length(self.at, body)? else {
                return Ok(Block::NotAsTheFormatSays);
            };
            self.at = block.end();
            if id == END {
                return Ok(if block.length == 0 {
                    Block::TheEnd { at: self.at }
                } else {
                    Block::NotAsTheFormatSays
                });
            }
            if id == LINKS && !block.length.is_multiple_of(LINK_BYTES) {
                return Ok(Block::NotAsTheFormatSays);
            }
            if block.length == 0 {
                continue;
            }
            let behind = |header| behind_the_header(block, header, body.length());
            let (data, found_by) = match id {
                PICTURE => (behind(PICTURE_STARTS_AT), FoundBy::TheReference),
                BACKGROUND_PICTURE => (behind(BACKGROUND_PICTURE_STARTS_AT), FoundBy::TheReference),
                LINKS => return Ok(Block::Links(Links { left: block })),
                PRESENTATION | TABLE_EXTENSION | PRESS_FRAME_FIELD_NAMES => {
                    (Some(block), FoundBy::DebarAlone)
                }
                _ => (Some(block), FoundBy::TheReference),
            };
            if let Some(data) = data {
                return Ok(Block::Data(data, found_by));
            }
        }
    }
}

fn behind_the_header(block: ObjectWindow, header: u64, body_end: u64) -> Option<ObjectWindow> {
    let offset = block.offset.saturating_add(header);
    let end = if block.length > header {
        block.end()
    } else {
        body_end
    };
    end.checked_sub(offset)
        .filter(|length| *length > 0)
        .map(|length| ObjectWindow { offset, length })
}

fn block_of_a_stated_length(
    at: u64,
    from: &mut ReadingAhead<'_>,
) -> Result<Option<ObjectWindow>, InputError> {
    Ok(from
        .u32_at(at)?
        .map(|length| ObjectWindow {
            offset: at.saturating_add(NUMBER_BYTES),
            length: u64::from(length),
        })
        .filter(|block| block.end() <= from.length()))
}

pub struct Links {
    left: ObjectWindow,
}

impl Iterator for Links {
    type Item = ObjectWindow;

    fn next(&mut self) -> Option<ObjectWindow> {
        let length = self.left.length.checked_sub(LINK_BYTES)?;
        let offset = self.left.offset;
        self.left = ObjectWindow {
            offset: offset.saturating_add(LINK_BYTES),
            length,
        };
        Some(ObjectWindow {
            offset: offset.saturating_add(LINKS_MACRO_AT),
            length: LINKS_MACRO_BYTES,
        })
    }
}

pub struct BlocksBehindTheText {
    pub at: u64,
}

impl BlocksBehindTheText {
    pub fn next_found(
        &mut self,
        from: &mut ReadingAhead<'_>,
    ) -> Result<Option<ObjectWindow>, InputError> {
        loop {
            from.work_on_a_step(UNITS_FOR_A_BLOCK)?;
            let id = from.u32_at(self.at)?;
            if id.is_none_or(|id| id <= BEHIND_THE_TEXT) {
                return Ok(None);
            }
            let Some(block) = block_of_a_stated_length(self.at.saturating_add(NUMBER_BYTES), from)?
            else {
                return Ok(None);
            };
            self.at = block.end();
            if block.length > 0 {
                return Ok(Some(block));
            }
        }
    }
}
