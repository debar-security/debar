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
mod volume;
mod volume_listing;
mod zisofs;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::files_of_an_image::FilesOfAnImage;
use crate::iso_9660::placement::{Placement, placement_of};
use crate::iso_9660::volume_listing::VolumeListing;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;

pub struct Iso9660Images;

pub static ISO_9660_IMAGES: Iso9660Images = Iso9660Images;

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
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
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

impl StatesBytesInUse for Iso9660Images {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let placed = match placement_of(object, mark_this_run_is_for(object))? {
            Placement::At(placed) => placed,
            Placement::NoPlaceHoldsItsRoot => {
                each(everything_in(object));
                return Ok(BytesInUse::Stated);
            }
            Placement::ReadForAnEarlierMark | Placement::NoVolume => {
                return Ok(BytesInUse::Stated);
            }
        };
        let memory = accounts.memory();
        let mut listing = VolumeListing::of(&placed, FilesListed::within(memory), memory, object)?;
        while let Some(file) = listing.next_file(object)? {
            let goes_on = file
                .runs()
                .iter()
                .all(|run| run.each_window(&mut |window| each(window) == AfterTheWindow::GoOn));
            if !goes_on {
                return Ok(BytesInUse::Stated);
            }
        }
        Ok(if listing.left_unread().for_want_of_room {
            BytesInUse::NotLearnedForWantOfRoom
        } else {
            BytesInUse::Stated
        })
    }
}

fn mark_this_run_is_for(object: &Object<'_>) -> u64 {
    object
        .recognised_at()
        .unwrap_or(FIRST_DESCRIPTOR_OF_AN_IMAGE_AT)
}
