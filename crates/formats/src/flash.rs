mod child_output;
mod compressed_child;
mod end;
mod header;
mod lzma_body;
mod steps;
mod zlib_body;

use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::facts::LeftByASwitch;
use crate::flash::compressed_child::CompressedChild;
use crate::formats::Format;
use crate::module::{FeatureSwitch, FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct FlashFiles;

pub static FLASH_FILES: FlashFiles = FlashFiles;

pub const FORMAT: Format = Format {
    name: "flash",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&FLASH_FILES],
    ends: WhereItEnds::WhereItsStructureEnds(end::end_of_a_file),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Flash];
const COMPRESSED_SIGNATURES: [&[u8; 3]; 2] = [b"CWS", b"ZWS"];

fn compressed_flash_file_left_unopened(
    object: &Object<'_>,
) -> Result<Option<LeftByASwitch>, InputError> {
    let mut start = [0u8; 3];
    if object.length() < 3 {
        return Ok(None);
    }
    object.read_at(0, &mut start)?;
    Ok(COMPRESSED_SIGNATURES
        .contains(&&start)
        .then_some(LeftByASwitch::CompressedFlashFile))
}

impl FormatModule for FlashFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "Flash" }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::DocumentSwf,
            left_unopened_when_off: compressed_flash_file_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(CompressedChild::new(object)))
    }
}
