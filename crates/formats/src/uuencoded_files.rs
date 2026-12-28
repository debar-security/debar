mod blocks_announced_otherwise;
mod data_a_line_shows;
mod end;
mod every_block;
mod first_block;
mod one_byte_a_character;
mod other_content_a_line_holds;
mod prefixed_blocks;
mod start_of_a_block;
mod what_was_left;

pub use start_of_a_block::{HeldByABlock, LinesReadBy, what_a_block_holds};

use std::rc::Rc;

use debar_image::ObjectKind;
use debar_platform::input::ObjectBytes;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;
#[cfg(test)]
pub(crate) use crate::uuencoded_files::blocks_announced_otherwise::announces_a_block_otherwise;
use crate::uuencoded_files::every_block::EveryBlock;
use crate::uuencoded_files::first_block::{ReadAlready, first_block};
use crate::where_it_ends::WhereItEnds;

pub struct UuencodedFiles;

pub static UUENCODED_FILES: UuencodedFiles = UuencodedFiles;

pub const FORMAT: Format = Format {
    name: "uuencoded_files",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::UuencodedDataInAText],
    opened_by: &[&UUENCODED_FILES],
    ends: WhereItEnds::WhereItsStructureEndsWithinAText {
        ends_of: end::end_of_the_blocks,
        holds_more_than_text: other_content_a_line_holds::holds_other_content,
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Uuencoded];

impl FormatModule for UuencodedFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        text: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Blocks {
            next: if context.current_kind() == ObjectKind::Uuencoded {
                Next::TheFirst(text)
            } else {
                Next::Every(text, ReadAlready::Nothing, None)
            },
        }))
    }
}

enum Next<'o> {
    TheFirst(Object<'o>),
    Every(Object<'o>, ReadAlready, Option<Rc<dyn ObjectBytes>>),
    OfEvery(Object<'o>, Box<EveryBlock<'o>>),
    OfEveryInCharactersOfTwoBytes(Box<EveryBlock<'o>>),
    Nothing,
}

struct Blocks<'o> {
    next: Next<'o>,
}

impl<'o> PartSource<'o> for Blocks<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(&mut self.next, Next::Nothing) {
                Next::Nothing => return Ok(None),
                Next::TheFirst(text) => {
                    let first = first_block(&text, context)?;
                    if !context.is_read_by_the_message_around_it() {
                        self.next = Next::Every(text, first.read, first.decoded);
                    }
                    if first.handed_on.is_some() {
                        return Ok(first.handed_on);
                    }
                }
                Next::Every(text, read, decoded) => {
                    if let Some(blocks) = EveryBlock::of_one_byte_a_character(&text, read, context)?
                    {
                        let blocks = blocks.after_one_decoded_to(decoded);
                        self.next = Next::OfEvery(text, Box::new(blocks));
                    }
                }
                Next::OfEvery(text, mut blocks) => {
                    let found = blocks.next(context)?;
                    if found.is_some() {
                        self.next = Next::OfEvery(text, blocks);
                        return Ok(found);
                    }
                    let left = blocks.what_was_left();
                    if let Some(blocks) =
                        EveryBlock::of_two_bytes_a_character(&text, left, context)?
                    {
                        self.next = Next::OfEveryInCharactersOfTwoBytes(Box::new(blocks));
                    }
                }
                Next::OfEveryInCharactersOfTwoBytes(mut blocks) => {
                    let found = blocks.next(context)?;
                    if found.is_some() {
                        self.next = Next::OfEveryInCharactersOfTwoBytes(blocks);
                    }
                    return Ok(found);
                }
            }
        }
    }
}
