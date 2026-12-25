mod adaptive_code;
mod adaptive_decoder;
mod after_the_walk;
mod bit_input;
mod block_decoder;
mod bytes_in_use;
mod code_table;
mod crc16;
mod damaged_headers;
mod dictionary_decoder;
mod digests;
mod extraction;
mod headers;
mod members;
mod methods;
mod names;
mod pm1_decoder;
mod pm2_decoder;
mod recency_list;
mod search;
mod sliding_output;
mod stopped;
mod texts_beside_a_member;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::lha::members::Members;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct LhaArchives;

pub static LHA_ARCHIVES: LhaArchives = LhaArchives;

pub const FORMAT: Format = Format {
    name: "lha",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&LHA_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEnds(bytes_in_use::end_of_an_archive),
    marked_away_from_its_first_byte: Some(kind_of_an_archive),
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Lha];

fn kind_of_an_archive(object: &Object<'_>) -> Result<Option<ObjectKind>, InputError> {
    Ok(headers::starts_an_archive(object)?.then_some(ObjectKind::Lha))
}

impl FormatModule for LhaArchives {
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
        Ok(Box::new(Members::of(archive)))
    }
}

impl StatesBytesInUse for LhaArchives {
    fn bytes_in_use(
        &self,
        archive: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(archive, each)
    }
}
