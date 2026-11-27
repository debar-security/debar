mod written_out;

use debar_image::ObjectKind;

use crate::bzip2::written_out::WrittenOut;
use crate::context::ModuleContext;
use crate::decoded_child::DecodedChild;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;

pub struct Bzip2Files;

pub static BZIP2_FILES: Bzip2Files = Bzip2Files;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Bzip2];

impl FormatModule for Bzip2Files {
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
        Ok(Box::new(DecodedChild::<WrittenOut<'o>>::new(object)))
    }
}
