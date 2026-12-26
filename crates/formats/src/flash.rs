mod carried_files;
mod child_output;
mod compressed_child;
mod end;
mod header;
mod lzma_body;
mod steps;
mod tags;
mod zlib_body;

use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::facts::LeftByASwitch;
use crate::flash::carried_files::CarriedFiles;
use crate::flash::compressed_child::CompressedChild;
use crate::flash::header::compressed_header;
use crate::flash::tags::Tags;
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

fn flash_file_left_unopened(object: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    let mut start = [0u8; 3];
    if object.length() < 3 {
        return Ok(None);
    }
    object.read_at(0, &mut start)?;
    if COMPRESSED_SIGNATURES.contains(&&start) {
        return Ok(Some(LeftByASwitch::CompressedFlashFile));
    }
    let Some(mut tags) = Tags::of(object)? else {
        return Ok(None);
    };
    Ok(tags
        .next_carried()?
        .map(|_| LeftByASwitch::FilesInFlashFile))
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
            left_unopened_when_off: flash_file_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if compressed_header(&object)?.is_none() {
            return Ok(Box::new(CarriedFiles::of(&object, context)?));
        }
        Ok(Box::new(CompressedChild::new(object)))
    }
}
