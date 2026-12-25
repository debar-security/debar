pub mod beside_the_files;
mod boot_catalog;
mod directory_records;
pub mod files_listed;
pub mod files_of_an_image;
pub mod left_beside_structures;
mod names;
mod path_tables;
mod placement;
mod reference_reading;
mod rock_ridge;
mod sector_records;
pub mod stretches_read;
pub mod structures_used;
pub mod volume;
pub mod volume_listing;
mod zisofs;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::files_of_an_image::FilesOfAnImage;
use crate::iso_9660::placement::{Placement, placement_of};
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume_listing::VolumeListing;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct Iso9660Images;

pub static ISO_9660_IMAGES: Iso9660Images = Iso9660Images;

pub const FORMAT: Format = Format {
    name: "iso_9660",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&ISO_9660_IMAGES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Iso9660];
const FIRST_DESCRIPTOR_OF_AN_IMAGE_AT: u64 = 32_768;

impl FormatModule for Iso9660Images {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndAllThatLiesBesideThem
    }

    fn opens_an_object_again_at_each_mark(&self) -> bool {
        true
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(FilesOfAnImage::new(object, context)))
    }
}

pub enum FoundAtTheMark {
    AVolume(VolumeListing),
    OneWhoseRootIsNowhere(Option<VolumeListing>),
    NothingToRead,
}

pub fn listing_in(
    object: &Object<'_>,
    files: FilesListed,
    memory: &BoundedMemory,
    used: StructuresUsed,
) -> Result<FoundAtTheMark, InputError> {
    let Some(mark_at) = object.recognised_at() else {
        return Ok(FoundAtTheMark::NothingToRead);
    };
    let is_the_first_mark = mark_at == FIRST_DESCRIPTOR_OF_AN_IMAGE_AT;
    Ok(match placement_of(object, mark_at)? {
        Placement::At(placed) => {
            FoundAtTheMark::AVolume(VolumeListing::of(&placed, files, memory, used, object)?)
        }
        Placement::NoPlaceHoldsItsRoot => FoundAtTheMark::OneWhoseRootIsNowhere(
            is_the_first_mark
                .then(|| {
                    VolumeListing::of_what_stands_beside_a_lost_volume(files, memory, used, object)
                })
                .transpose()?,
        ),
        Placement::NoVolume if is_the_first_mark => FoundAtTheMark::AVolume(
            VolumeListing::of_what_stands_beside_a_lost_volume(files, memory, used, object)?,
        ),
        Placement::ReadForAnEarlierMark | Placement::NoVolume => FoundAtTheMark::NothingToRead,
    })
}
