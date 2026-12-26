mod between_streams;
mod characters;
mod stream_as_the_reference_reads;
mod stream_layout;
mod streams_as_the_format_defines;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::binhex::stream_as_the_reference_reads::StreamAsTheReferenceReads;
use crate::binhex::streams_as_the_format_defines::StreamsAsTheFormatDefines;
use crate::context::{ContentBeingScanned, ModuleContext};
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct BinHexFiles;

pub static BINHEX_FILES: BinHexFiles = BinHexFiles;

pub const FORMAT: Format = Format {
    name: "binhex",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::BinHexDataInAText],
    opened_by: &[&BINHEX_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::BinHex];

impl FormatModule for BinHexFiles {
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
        Ok(match context.content_being_scanned() {
            ContentBeingScanned::Required => {
                Box::new(StreamAsTheReferenceReads::opened(object, context)?)
            }
            ContentBeingScanned::Extra => {
                Box::new(StreamsAsTheFormatDefines::opened(object, context)?)
            }
        })
    }
}

impl StatesBytesInUse for BinHexFiles {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        each(everything_in(object));
        Ok(BytesInUse::Stated)
    }
}
