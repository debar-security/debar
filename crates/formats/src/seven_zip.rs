mod archive_header;
mod entries;
mod folder;
mod folder_bytes;
mod header_reader;
mod opening;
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
