mod decompressed;
mod member_header;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::decoded_child::DecodedChild;
use crate::gzip::decompressed::Decompressed;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;

pub struct GzipFiles;

pub static GZIP_FILES: GzipFiles = GzipFiles;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Gzip];

impl FormatModule for GzipFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "gzip" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DecodedChild::<Decompressed<'o>>::new(object)))
    }
}
