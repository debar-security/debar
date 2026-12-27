mod written_out;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
pub use crate::bzip2::written_out::WrittenOut;
use crate::context::ModuleContext;
use crate::decoded_child::DecodedChild;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct Bzip2Files;

pub static BZIP2_FILES: Bzip2Files = Bzip2Files;

pub const FORMAT: Format = Format {
    name: "bzip2",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&BZIP2_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Bzip2];

impl FormatModule for Bzip2Files {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "bzip2" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DecodedChild::<WrittenOut<'o>>::new(object)))
    }
}
