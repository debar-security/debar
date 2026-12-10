mod archive_end;
mod comment_text;
mod entries;
mod extraction_proof;
mod headers;
mod marker;
mod names;
mod present;
mod rar4_headers;
mod rar5_bits;
mod rar5_blocks;
mod rar5_codes;
mod rar5_declared_fields;
mod rar5_decoder;
mod rar5_files;
mod rar5_filters;
mod rar5_headers;
mod rar5_output;
mod rar5_window;

use debar_image::ObjectKind;

use crate::context::ModuleContext;
use crate::module::{ExtentFound, FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::rar::archive_end::rar5_archive_extent;
use crate::rar::entries::Entries;

pub struct RarArchives;

pub static RAR_ARCHIVES: RarArchives = RarArchives;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Rar];

impl FormatModule for RarArchives {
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

    fn extent_found_beyond_the_reference(
        &self,
        from: &Object<'_>,
    ) -> Result<ExtentFound, ModuleError> {
        rar5_archive_extent(from)
    }
}
