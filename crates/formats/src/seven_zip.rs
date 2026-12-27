mod archive_header;
mod bytes_in_use;
mod coder_bytes;
mod entries;
mod folder;
mod folder_bytes;
mod folder_on_demand;
mod folders;
mod folders_of_nothing;
mod four_streams;
mod header_meter;
mod header_reader;
mod listed;
mod methods;
mod opening;
mod packed_read;
mod ppmd_stream;
mod walk;

use debar_image::ObjectKind;

use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::seven_zip::entries::Entries;
use crate::where_it_ends::WhereItEnds;

pub struct SevenZipArchives;

pub static SEVEN_ZIP_ARCHIVES: SevenZipArchives = SevenZipArchives;

pub const FORMAT: Format = Format {
    name: "seven_zip",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::SevenZipSelfExtracting],
    opened_by: &[&SEVEN_ZIP_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEnds(bytes_in_use::end_of_an_archive),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::SevenZip];

impl FormatModule for SevenZipArchives {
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
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Entries::new(object)))
    }
}

impl StatesBytesInUse for SevenZipArchives {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(object, each)
    }
}

const PIECES_HELD_PER_CODER: usize = 2;

pub(crate) const WALK_STATE_HELD_BYTES: usize =
    archive_header::MOST_CODERS * PIECES_HELD_PER_CODER * coder_bytes::PIECE_BYTES;
