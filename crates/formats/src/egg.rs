mod as_the_format_states_it;
mod as_the_reference_reads_it;
mod block_decoding;
mod blocks_of_a_file;
mod decoder_calls;
mod files;
mod listed_files;
mod lzma_block;
pub(crate) mod records;
mod solid_files;
mod texts;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::egg::as_the_format_states_it::{Bytes, Place, Stated, step_at};
use crate::egg::files::Files;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct EggArchives;

pub static EGG_ARCHIVES: EggArchives = EggArchives;

pub const FORMAT: Format = Format {
    name: "egg",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::EggSelfExtracting],
    opened_by: &[&EGG_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEnds(as_the_format_states_it::end_of_an_archive),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Egg];

impl FormatModule for EggArchives {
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
        archive: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Files::of(archive)))
    }
}

impl StatesBytesInUse for EggArchives {
    fn bytes_in_use(
        &self,
        archive: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let mut place = Place::THE_START;
        while let Some(step) = step_at(archive, place)? {
            place = step.next;
            let in_use = match step.stated {
                Stated::Comment {
                    stored,
                    bytes: Bytes::ReadHere,
                    ..
                } => stored,
                Stated::Block {
                    block,
                    bytes: Bytes::ReadHere,
                } => block.data_present_in(archive),
                Stated::Unreadable(window) => window,
                Stated::Comment { .. }
                | Stated::Block { .. }
                | Stated::File(_)
                | Stated::TheFileIsEncrypted
                | Stated::SeveralVolumes
                | Stated::TheEnd => continue,
            };
            if in_use.length > 0 && each(in_use) == AfterTheWindow::Stop {
                break;
            }
        }
        Ok(BytesInUse::Stated)
    }
}
