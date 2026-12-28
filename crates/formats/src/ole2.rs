mod biff_names;
mod biff_records;
mod bytes_in_use;
mod ciphered_blocks;
pub mod codepages;
mod compressed_container;
mod deciphered_stream;
mod default_password;
mod directory;
mod directory_in_order;
mod distributed_stream;
mod drawing_group_pictures;
mod encrypted_packages;
mod fields_in_order;
mod findings;
mod folders;
mod formula_text;
mod hangul_document_information;
mod hangul_documents;
mod hangul_streams_left_out;
mod header;
mod listing_lines;
mod macro_sheet_listing;
mod modules_as_written;
mod modules_given;
mod normalised_source;
mod office_art_pictures;
mod office_macros;
mod packaged_files;
mod pending_outputs;
mod performance_cache;
mod powerpoint_storages;
mod presentation_directory;
mod project_text;
mod project_text_reading;
mod projects_left_out;
mod protected_part;
mod sectors;
mod sources_read;
mod stream_bytes;
mod stream_decoding;
mod stream_tail;
mod stream_texts;
mod streams;
mod streams_left_out;
mod streams_read_again;
mod utf16_text;
mod visited;
mod walk;
mod waymarks;
mod word_basic_macros;
mod zlib_stream;

use debar_image::ObjectKind;

use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::ole2::streams::DocumentStreams;
use crate::where_it_ends::WhereItEnds;

pub struct Ole2Documents;

pub static OLE2_DOCUMENTS: Ole2Documents = Ole2Documents;

pub const FORMAT: Format = Format {
    name: "ole2",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&OLE2_DOCUMENTS],
    ends: WhereItEnds::WhereItsStructureEnds(bytes_in_use::end_of_a_document),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Ole2];

impl FormatModule for Ole2Documents {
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
        Ok(Box::new(DocumentStreams::new(object, context)))
    }
}

impl StatesBytesInUse for Ole2Documents {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(object, accounts, each)
    }
}
