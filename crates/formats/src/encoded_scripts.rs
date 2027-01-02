mod alphabet;
mod as_the_reference_reads;
pub(crate) mod block_in_chunks;
mod block_of_a_text;
mod blocks_of_a_text;
mod characters_of_a_block;
mod decoded_text;
mod end;
mod length_field;
pub(crate) mod mark;
mod marks_in_a_text;
mod readings_of_a_block;
mod script_of_a_block;
mod splitting_rule;
mod walk_of_a_block;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::encoded_scripts::as_the_reference_reads::first_block_as_a_page;
use crate::encoded_scripts::blocks_of_a_text::{BlocksOfAText, MarkNoBlockFollows};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::formats::Format;
use crate::limits::Limit;
use crate::module::{FormatModule, ModuleError, ModuleOutput, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct EncodedScripts;

pub static ENCODED_SCRIPTS: EncodedScripts = EncodedScripts;

pub const FORMAT: Format = Format {
    name: "encoded_scripts",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&ENCODED_SCRIPTS],
    ends: WhereItEnds::WhereItsStructureEnds(end::end_of_a_file),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 2] =
    [ObjectKind::ScriptEncoded, ObjectKind::EncodedScriptInAText];

pub fn first_encoded_script_in(text: &Object<'_>) -> Result<Option<u64>, InputError> {
    let mut marks = MarksInAText::from(text.clone(), 0);
    Ok(marks.next_block()?.map(|(mark, _)| mark.at))
}

impl FormatModule for EncodedScripts {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Scripts {
            next: match object.recognised_at() {
                Some(at) => Next::BlocksFrom(at, MarkNoBlockFollows::IsText),
                None => Next::TheFirstBlockAsAPage,
            },
            text: object,
        }))
    }
}

impl StatesBytesInUse for EncodedScripts {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if object.recognised_at().is_none() {
            let mut marks = MarksInAText::from(object.clone(), 0);
            while let Some((mark, _)) = marks.next_block()? {
                if each(mark.with_the_length_stated()) == AfterTheWindow::Stop {
                    break;
                }
            }
        }
        Ok(BytesInUse::Stated)
    }
}

enum Next<'o> {
    TheFirstBlockAsAPage,
    BlocksFrom(u64, MarkNoBlockFollows),
    Blocks(Box<BlocksOfAText<'o>>),
    Nothing,
}

struct Scripts<'o> {
    text: Object<'o>,
    next: Next<'o>,
}

impl<'o> PartSource<'o> for Scripts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match &mut self.next {
                Next::TheFirstBlockAsAPage => {
                    let owed = context.content_owed();
                    self.next = Next::BlocksFrom(0, MarkNoBlockFollows::IsDamage);
                    if let Some(page) = first_block_as_a_page(&self.text, context)? {
                        return Ok(Some(owed.handed_on_as(page)));
                    }
                    context
                        .left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure)
                        .settles(owed);
                }
                Next::BlocksFrom(at, a_mark_alone) => {
                    let (at, a_mark_alone) = (*at, *a_mark_alone);
                    self.next = match context.beyond_the_reference() {
                        Some(beyond) => Next::Blocks(Box::new(BlocksOfAText::from(
                            &self.text,
                            at,
                            a_mark_alone,
                            &beyond,
                        ))),
                        None => Next::Nothing,
                    };
                }
                Next::Blocks(blocks) => {
                    if let Some(script) = blocks.next(context)? {
                        return Ok(Some(script));
                    }
                    let every_block_is_read = blocks.every_block_is_read();
                    self.next = Next::Nothing;
                    if every_block_is_read {
                        return Ok(Some(ModuleOutput::EveryEncodedScriptRead));
                    }
                }
                Next::Nothing => return Ok(None),
            }
        }
    }
}
