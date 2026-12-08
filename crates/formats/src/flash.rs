mod child_output;
mod compressed_child;
mod header;
mod lzma_body;
mod steps;
mod zlib_body;

use debar_image::{EngineFeature, ObjectKind};

use crate::context::ModuleContext;
use crate::flash::compressed_child::CompressedChild;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;

pub struct FlashFiles;

pub static FLASH_FILES: FlashFiles = FlashFiles;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Flash];

impl FormatModule for FlashFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn engine_feature_needed(&self) -> Option<EngineFeature> {
        Some(EngineFeature::DocumentSwf)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(CompressedChild::new(object)))
    }
}
