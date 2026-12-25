mod after_the_end;
mod bytes_in_use;
mod cut_short;
mod entries;
mod extended_records;
mod header;
mod headers_passed_over;
mod known_entries;
mod known_header;
mod known_records;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::tar::entries::Entries;
use crate::tar::header::{BLOCK_BYTES, Recognised, recognised_header};
use crate::where_it_ends::WhereItEnds;

pub struct TarArchives;

pub static TAR_ARCHIVES: TarArchives = TarArchives;

pub const FORMAT: Format = Format {
    name: "tar",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&TAR_ARCHIVES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: Some(kind_of_an_archive),
};

const CLAIMED_KINDS: [ObjectKind; 2] = [ObjectKind::PosixTar, ObjectKind::OldTar];

impl FormatModule for TarArchives {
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
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let posix = context.current_kind() == ObjectKind::PosixTar;
        Ok(Box::new(Entries::new(object, posix)))
    }

    fn kind_in_binary_data(&self, first_bytes: &[u8]) -> Option<ObjectKind> {
        kind_of_a_first_block(first_bytes.first_chunk::<BLOCK_BYTES>()?)
    }
}

fn kind_of_a_first_block(block: &[u8; BLOCK_BYTES]) -> Option<ObjectKind> {
    recognised_header(block).map(|recognised| match recognised {
        Recognised::Standard => ObjectKind::PosixTar,
        Recognised::OldFashioned => ObjectKind::OldTar,
    })
}

fn kind_of_an_archive(object: &Object<'_>) -> Result<Option<ObjectKind>, InputError> {
    let mut block = [0u8; BLOCK_BYTES];
    if object.length() < block.length() {
        return Ok(None);
    }
    object.read_at(0, &mut block)?;
    Ok(kind_of_a_first_block(&block))
}

impl StatesBytesInUse for TarArchives {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(object, each)
    }
}
