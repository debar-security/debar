mod archive_header;
mod coder_bytes;
mod entries;
mod folder;
mod folder_bytes;
mod folder_on_demand;
mod four_streams;
mod header_reader;
mod opening;
mod ppmd_stream;
mod walk;

use debar_image::ObjectKind;

use crate::context::ModuleContext;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::seven_zip::entries::Entries;

pub struct SevenZipArchives;

pub static SEVEN_ZIP_ARCHIVES: SevenZipArchives = SevenZipArchives;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::SevenZip];

impl FormatModule for SevenZipArchives {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Entries::new(object)))
    }
}

const PIECES_HELD_PER_CODER: usize = 2;
const STREAMS_A_FOLDER_DECODES_AT_ONCE: usize = 4;

pub(crate) const FOLDER_DECODING_HELD_BYTES: usize =
    STREAMS_A_FOLDER_DECODES_AT_ONCE * PIECES_HELD_PER_CODER * coder_bytes::PIECE_BYTES;
