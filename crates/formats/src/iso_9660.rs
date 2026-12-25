mod beside_the_files;
mod boot_catalog;
mod directory_records;
mod files_listed;
mod files_of_an_image;
mod names;
mod path_tables;
mod placement;
mod reference_reading;
mod rock_ridge;
mod sector_records;
mod stretches_read;
mod structures_used;
mod volume;
mod volume_listing;
mod zisofs;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::iso_9660::files_of_an_image::FilesOfAnImage;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;

pub struct Iso9660Images;

pub static ISO_9660_IMAGES: Iso9660Images = Iso9660Images;

pub const FORMAT: Format = Format {
    name: "iso_9660",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&ISO_9660_IMAGES],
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

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mark_at = mark_this_run_is_for(&object);
        Ok(Box::new(FilesOfAnImage::new(object, mark_at, context)))
    }
}

fn mark_this_run_is_for(object: &Object<'_>) -> u64 {
    object
        .recognised_at()
        .unwrap_or(FIRST_DESCRIPTOR_OF_AN_IMAGE_AT)
}
