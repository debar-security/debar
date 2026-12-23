mod descriptor_tags;
mod directory_listing;
mod entry_contents;
pub mod extents;
mod file_entries;
mod files_of_an_image;
mod partition_maps;
mod partitions;
mod readings;
pub mod recognition;
mod reference_reading;
pub mod volume_descriptors;
pub mod volume_listing;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::files_listed::{FilesListed, Listed};
use crate::iso_9660::stated_whole;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::strided_bytes::Strided;
use crate::udf::extents::RunsOfExtents;
use crate::udf::files_of_an_image::FilesOfAUdfImage;
use crate::udf::recognition::{FIRST_MARK_AT, MarksOfTheStandard};
use crate::udf::reference_reading::{FoundInOrder, VolumesTheReferenceReads};
use crate::udf::volume_descriptors::AnchorStanding;
use crate::udf::volume_listing::UdfListing;

pub struct UdfImages;

pub static UDF_IMAGES: UdfImages = UdfImages;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Udf];

impl FormatModule for UdfImages {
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
        Ok(Box::new(FilesOfAUdfImage::new(object, context)))
    }
}

impl StatesBytesInUse for UdfImages {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let memory = accounts.memory();
        let Some(mut listing) = listing_of(object, FilesListed::within(memory), memory)? else {
            return Ok(BytesInUse::Stated);
        };
        if listing.anchor() == AnchorStanding::None {
            each(everything_in(object));
            return Ok(BytesInUse::Stated);
        }
        let volume = *listing.volume();
        while let Some(extents) = listing.next_file(object)? {
            let runs = RunsOfExtents {
                extents: &extents,
                volume: &volume,
            };
            if stated_whole(&runs, each) == AfterTheWindow::Stop {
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

pub fn files_read_for_the_first_mark(
    volume: Volume,
    mut files: FilesListed,
    memory: &BoundedMemory,
    object: &Object<'_>,
) -> Result<(FilesListed, RoomForThem), InputError> {
    let mut room = RoomForThem::Enough;
    let mut in_order = VolumesTheReferenceReads::after_the_mark(FIRST_MARK_AT, memory);
    loop {
        match in_order.next(object)? {
            FoundInOrder::File(window) => {
                if files.list([Strided::contiguous(window)].as_slice()) == Listed::NotForWantOfRoom
                {
                    room = RoomForThem::TooLittle;
                }
            }
            FoundInOrder::Ended => break,
            FoundInOrder::NoRoom => {
                room = RoomForThem::TooLittle;
                break;
            }
        }
    }
    let mut listing = UdfListing::of(volume, SYSTEM_AREA_SECTORS, files, memory, object)?;
    while listing.next_file(object)?.is_some() {}
    if listing.left_unread().for_want_of_room {
        room = RoomForThem::TooLittle;
    }
    Ok((listing.files_listed(), room))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomForThem {
    Enough,
    TooLittle,
}

fn is_the_first_mark_of_an_image(object: &Object<'_>) -> bool {
    object.recognised_at() == Some(FIRST_MARK_AT)
}

fn listing_of(
    object: &Object<'_>,
    files: FilesListed,
    memory: &BoundedMemory,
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
    let listing = UdfListing::of(volume, SYSTEM_AREA_SECTORS, files, memory, object)?;
    let is_an_image = listing.anchor() != AnchorStanding::None
        || MarksOfTheStandard::in_the_first_structures_of(object)? != MarksOfTheStandard::Lack;
    Ok(is_an_image.then_some(listing))
}
