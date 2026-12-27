mod block_check;
mod headers;
mod unpacked;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::decoded_child::DecodedChild;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;
pub use crate::xz::unpacked::Unpacked;

pub struct XzFiles;

pub static XZ_FILES: XzFiles = XzFiles;

pub const FORMAT: Format = Format {
    name: "xz",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&XZ_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Xz];

impl FormatModule for XzFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "xz" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DecodedChild::<Unpacked<'o>>::new(object)))
    }
}
