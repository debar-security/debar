mod biff_names;
mod biff_records;
mod codepages;
mod compressed_container;
mod directory;
mod drawing_group_pictures;
mod extra_reading;
mod findings;
mod folders;
mod formula_text;
mod header;
mod listing_lines;
mod macro_sheet_listing;
mod normalised_source;
mod office_art_pictures;
mod packaged_files;
mod powerpoint_storages;
mod project_text;
mod project_text_reading;
mod sectors;
mod stream_bytes;
mod streams;
mod streams_beyond_the_reference;
mod streams_left_behind;
mod utf16_text;
mod visited;
mod walk;
mod zlib_stream;

use debar_image::ObjectKind;

use crate::context::ModuleContext;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::ole2::streams::DocumentStreams;

pub struct Ole2Documents;

pub static OLE2_DOCUMENTS: Ole2Documents = Ole2Documents;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Ole2];

impl FormatModule for Ole2Documents {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DocumentStreams::new(object, context)))
    }
}
