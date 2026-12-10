mod block_check;
mod branch_checkpoints;
mod branch_conversion;
mod headers;
mod unpacked;

use debar_image::ObjectKind;

use crate::context::ModuleContext;
use crate::decoded_child::DecodedChild;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::xz::unpacked::Unpacked;

pub struct XzFiles;

pub static XZ_FILES: XzFiles = XzFiles;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Xz];

impl FormatModule for XzFiles {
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
        Ok(Box::new(DecodedChild::<Unpacked<'o>>::new(object)))
    }
}
