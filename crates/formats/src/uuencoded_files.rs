mod end;
mod every_block;
mod first_block;
mod one_byte_a_character;
mod one_plain_block;
mod prefixed_blocks;

pub use one_plain_block::is_one_plain_uuencoded_block;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::{ContentBeingScanned, ModuleContext};
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;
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
    ends: WhereItEnds::WhereItsStructureEnds(end::end_of_the_blocks),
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
        let was_read_with_its_message = context.is_read_by_the_message_around_it()
            && context.content_being_scanned() == ContentBeingScanned::Extra;
        Ok(Box::new(Blocks {
            next: if was_read_with_its_message {
                Next::Nothing
            } else if context.current_kind() == ObjectKind::Uuencoded {
                Next::TheFirst(text)
            } else {
                Next::Every(text, ReadAlready::Nothing)
            },
        }))
    }
}

enum Next<'o> {
    TheFirst(Object<'o>),
    Every(Object<'o>, ReadAlready),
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
                        self.next = Next::Every(text, first.read);
                    }
                    if first.handed_on.is_some() {
                        return Ok(first.handed_on);
                    }
                }
                Next::Every(text, read) => {
                    if let Some(blocks) = EveryBlock::of_one_byte_a_character(&text, read, context)?
                    {
                        self.next = Next::OfEvery(text, Box::new(blocks));
                    }
                }
                Next::OfEvery(text, mut blocks) => {
                    let found = blocks.next(context)?;
                    if found.is_some() {
                        self.next = Next::OfEvery(text, blocks);
                        return Ok(found);
                    }
                    if let Some(blocks) = EveryBlock::of_two_bytes_a_character(&text, context)? {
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
