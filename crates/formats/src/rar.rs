mod archive_end;
mod blake2sp;
mod blocks;
mod bytes_in_use;
mod comment_text;
mod content_check;
mod declared_size;
mod entries;
mod entry_production;
mod extraction_proof;
mod headers;
mod marker;
mod names;
mod packed_wide_names;
mod present;
mod rar14_headers;
mod rar15_averages;
mod rar15_decoder;
mod rar15_numbers;
mod rar15_operations;
mod rar15_short_forms;
mod rar15_use_orders;
mod rar20_audio;
mod rar20_decoder;
mod rar20_tables;
mod rar3_audio;
mod rar3_channels;
mod rar3_decoder;
mod rar3_executables;
mod rar3_files;
mod rar3_filter_records;
mod rar3_low_distances;
mod rar3_picture;
mod rar3_ppmd;
mod rar3_programs;
mod rar3_releases;
mod rar3_tables;
mod rar3_transforms;
mod rar4_headers;
mod rar4_matches;
mod rar4_slots;
mod rar4_stream;
mod rar5_blocks;
mod rar5_declared_fields;
mod rar5_decoder;
mod rar5_files;
mod rar5_filter_records;
mod rar5_filters;
mod rar5_headers;
mod rar5_matches;
mod rar5_output;
mod rar5_releases;
mod rar_bits;
mod rar_codes;
mod rar_window;
mod what_a_mark_opens;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{ExtentFound, FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::rar::archive_end::{archive_extent_found_beyond_the_reference, ends_with_an_end_block};
use crate::rar::entries::Entries;
use crate::where_it_ends::WhereItEnds;

pub struct RarArchives;

pub static RAR_ARCHIVES: RarArchives = RarArchives;

pub const FORMAT: Format = Format {
    name: "rar",
    kinds: &CLAIMED_KINDS,
    found_inside: &[
        ObjectKind::RarSelfExtracting,
        ObjectKind::Rar5SelfExtracting,
        ObjectKind::Rar14SelfExtracting,
        ObjectKind::Rar4FoundByDebarAlone,
    ],
    opened_by: &[&RAR_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEnds(bytes_in_use::end_of_an_archive),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Rar];

impl FormatModule for RarArchives {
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

    fn extent_found_beyond_the_reference(
        &self,
        from: &Object<'_>,
    ) -> Result<ExtentFound, ModuleError> {
        archive_extent_found_beyond_the_reference(from)
    }

    fn ends_with_an_archive_found_beyond_the_reference(
        &self,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        ends_with_an_end_block(object)
    }
}

impl StatesBytesInUse for RarArchives {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(object, each)
    }
}
