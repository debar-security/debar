mod boot_catalog;
mod directory_records;
pub mod files_listed;
pub mod files_of_an_image;
mod names;
mod path_tables;
mod placement;
mod reference_reading;
mod rock_ridge;
mod sector_records;
pub mod stretches_read;
pub mod volume;
pub mod volume_listing;
mod zisofs;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::files_listed::{FilesListed, an_earlier_run_handed_on};
use crate::iso_9660::files_of_an_image::FilesOfAnImage;
use crate::iso_9660::placement::{Placement, placement_of};
use crate::iso_9660::volume_listing::VolumeListing;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::strided_bytes::{Run, RunsInOrder};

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
        Ok(Box::new(FilesOfAnImage::new(object, context)))
    }
}

impl StatesBytesInUse for Iso9660Images {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let memory = accounts.memory();
        let mut listing = match listing_in(object, FilesListed::within(memory), memory)? {
            FoundAtTheMark::AVolume(listing) => listing,
            FoundAtTheMark::OneWhoseRootIsNowhere(_) => {
                each(everything_in(object));
                return Ok(BytesInUse::Stated);
            }
            FoundAtTheMark::NothingToRead => return Ok(BytesInUse::Stated),
        };
        while let Some(file) = listing.next_file(object)? {
            if an_earlier_run_handed_on(&file, object)? {
                continue;
            }
            if stated_whole(&file, each) == AfterTheWindow::Stop {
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

pub enum FoundAtTheMark {
    AVolume(VolumeListing),
    OneWhoseRootIsNowhere(Option<VolumeListing>),
    NothingToRead,
}

pub fn listing_in(
    object: &Object<'_>,
    files: FilesListed,
    memory: &BoundedMemory,
) -> Result<FoundAtTheMark, InputError> {
    let Some(mark_at) = object.recognised_at() else {
        return Ok(FoundAtTheMark::NothingToRead);
    };
    let is_the_first_mark = mark_at == FIRST_DESCRIPTOR_OF_AN_IMAGE_AT;
    Ok(match placement_of(object, mark_at)? {
        Placement::At(placed) => {
            FoundAtTheMark::AVolume(VolumeListing::of(&placed, files, memory, object)?)
        }
        Placement::NoPlaceHoldsItsRoot => FoundAtTheMark::OneWhoseRootIsNowhere(
            is_the_first_mark
                .then(|| VolumeListing::of_what_stands_beside_a_lost_volume(files, memory, object))
                .transpose()?,
        ),
        Placement::NoVolume if is_the_first_mark => FoundAtTheMark::AVolume(
            VolumeListing::of_what_stands_beside_a_lost_volume(files, memory, object)?,
        ),
        Placement::ReadForAnEarlierMark | Placement::NoVolume => FoundAtTheMark::NothingToRead,
    })
}

pub fn stated_whole(
    file: &impl RunsInOrder,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> AfterTheWindow {
    let mut goes_on = true;
    file.each_run(&mut |run| {
        if let Run::Stored(run) = run {
            goes_on =
                goes_on && run.each_window(&mut |window| each(window) == AfterTheWindow::GoOn);
        }
    });
    if goes_on {
        AfterTheWindow::GoOn
    } else {
        AfterTheWindow::Stop
    }
}
