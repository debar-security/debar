mod descriptor_tags;
mod directory_listing;
mod entry_contents;
mod extended_attributes;
pub mod extents;
mod file_entries;
mod files_of_an_image;
mod partition_maps;
mod partitions;
mod readings;
pub mod recognition;
mod reference_reading;
mod space_kept;
pub mod volume_descriptors;
pub mod volume_listing;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::udf::files_of_an_image::FilesOfAUdfImage;
use crate::udf::recognition::{FIRST_MARK_AT, MarksOfTheStandard};
use crate::udf::volume_descriptors::AnchorStanding;
use crate::udf::volume_listing::UdfListing;
use crate::where_it_ends::WhereItEnds;

pub struct UdfImages;

pub static UDF_IMAGES: UdfImages = UdfImages;

pub const FORMAT: Format = Format {
    name: "udf",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&UDF_IMAGES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Udf];

impl FormatModule for UdfImages {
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
        Ok(Box::new(FilesOfAUdfImage::new(object, context)))
    }
}

fn is_the_first_mark_of_an_image(object: &Object<'_>) -> bool {
    object.recognised_at() == Some(FIRST_MARK_AT)
}

fn listing_of(
    object: &Object<'_>,
    files: FilesListed,
    memory: &BoundedMemory,
    used: &StructuresUsed,
) -> Result<Option<UdfListing>, InputError> {
    if !is_the_first_mark_of_an_image(object) {
        return Ok(None);
    }
    let volume = Volume {
        starts_at: 0,
        sector_bytes: SECTOR_DATA_BYTES,
        block_bytes: 2048,
        object_length: object.length(),
    };
    let mut listing = UdfListing::of(
        volume,
        SYSTEM_AREA_SECTORS,
        files,
        memory,
        used.clone(),
        object,
    )?;
    let is_an_image = listing.anchor() != AnchorStanding::None
        || MarksOfTheStandard::in_the_first_structures_of(object)? != MarksOfTheStandard::Lack;
    if !is_an_image {
        return Ok(None);
    }
    used.the_whole_object_is_judged(object);
    listing.lists_what_stands_before_it_too();
    Ok(Some(listing))
}
