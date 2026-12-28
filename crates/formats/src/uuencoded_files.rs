mod encoded_blocks;
mod every_block;
mod first_block;
mod one_byte_a_character;
mod one_plain_block;
mod prefixed_blocks;

pub use encoded_blocks::{ENCODED_BLOCKS, EncodedBlocks, TextWithEncodedBlocks};
pub use one_plain_block::is_one_plain_uuencoded_block;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::{ContentBeingScanned, ModuleContext};
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;
use crate::uuencoded_files::first_block::first_block;
use crate::where_it_ends::WhereItEnds;

pub struct UuencodedFiles;

pub static UUENCODED_FILES: UuencodedFiles = UuencodedFiles;

pub const FORMAT: Format = Format {
    name: "uuencoded_files",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::UuencodedDataInAText],
    opened_by: &[&UUENCODED_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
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
        Ok(Box::new(TheFirstBlock {
            of: (!was_read_with_its_message).then_some(text),
        }))
    }
}

struct TheFirstBlock<'o> {
    of: Option<Object<'o>>,
}

impl<'o> PartSource<'o> for TheFirstBlock<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.of
            .take()
            .map_or(Ok(None), |text| first_block(&text, context))
    }
}
