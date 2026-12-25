mod bytes_in_use;
mod catalogue;
mod data_blocks;
mod decoder_input;
mod files;
mod folder_bytes;
mod folders_accounted_for;
mod lzx_folder;
mod mszip;
mod mszip_codes;
mod quantum;
mod quantum_folder;
mod quantum_input;
mod quantum_model;
mod quantum_window;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::cabinet::catalogue::{Damage, catalogue, starts_as_a_cabinet};
use crate::cabinet::files::CabinetFiles;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, LeftOutOfAFind, ModuleError,
    ObjectWindow, PartSource, Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct CabinetArchives;

pub static CABINET_ARCHIVES: CabinetArchives = CabinetArchives;

pub const FORMAT: Format = Format {
    name: "cabinet",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::CabinetSelfExtracting],
    opened_by: &[&CABINET_ARCHIVES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::MicrosoftCabinet];

impl FormatModule for CabinetArchives {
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
        Ok(Box::new(CabinetFiles::new(object)))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        Ok(match catalogue(from, Damage::Refused)? {
            Some(catalogue) if catalogue.declares_room_for_its_header() => HeaderCheck::Holds {
                length: u64::from(catalogue.declared_length),
            },
            Some(_) => HeaderCheck::LeavesOut(LeftOutOfAFind::ForItsDamage),
            None if starts_as_a_cabinet(from)? => {
                HeaderCheck::LeavesOut(LeftOutOfAFind::ForItsDamage)
            }
            None => HeaderCheck::HoldsNothingOfItsFormat {
                because: "four letters with no cabinet header after them",
            },
        })
    }
}

impl StatesBytesInUse for CabinetArchives {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(object, each)
    }
}

const DECODER_STATE_HELD_BYTES: usize = 64 * 1024;

pub(crate) const WALK_STATE_HELD_BYTES: usize =
    catalogue::CATALOGUE_HELD_BYTES + DECODER_STATE_HELD_BYTES;
