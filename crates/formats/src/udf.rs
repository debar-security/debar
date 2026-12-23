mod descriptor_tags;
mod directory_listing;
mod entry_contents;
pub mod extents;
mod file_entries;
mod files_of_an_image;
mod partition_maps;
mod partitions;
mod reference_reading;
mod volume_descriptors;
pub mod volume_listing;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::stated_whole;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::udf::extents::RunsOfExtents;
use crate::udf::files_of_an_image::FilesOfAUdfImage;
use crate::udf::volume_listing::UdfListing;

pub struct UdfImages;

pub static UDF_IMAGES: UdfImages = UdfImages;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Udf];
const FIRST_MARK_AT: u64 = 32_768;
const RECOGNITION_BYTES: u64 = 2048;
const STRUCTURES_AFTER_THE_FIRST_MARK: u64 = 8;
const STANDARD_IDENTIFIER: std::ops::Range<usize> = 1..6;
const NAMES_OF_THE_STANDARD: [&[u8]; 2] = [b"NSR02", b"NSR03"];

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
        if listing.leads_nowhere() {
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

fn is_the_first_mark_of_an_image(object: &Object<'_>) -> bool {
    object
        .recognised_at()
        .is_none_or(|mark_at| mark_at == FIRST_MARK_AT)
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
    Ok((!listing.leads_nowhere() || names_the_standard(object)?).then_some(listing))
}

fn names_the_standard(object: &Object<'_>) -> Result<bool, InputError> {
    for nth in 1..=STRUCTURES_AFTER_THE_FIRST_MARK {
        let at = FIRST_MARK_AT.saturating_add(nth.saturating_mul(RECOGNITION_BYTES));
        let mut structure = [0u8; 7];
        if at.saturating_add(RECOGNITION_BYTES) > object.length() {
            return Ok(false);
        }
        object.read_at(at, &mut structure)?;
        let name = structure.get(STANDARD_IDENTIFIER).unwrap_or_default();
        if NAMES_OF_THE_STANDARD.contains(&name) {
            return Ok(true);
        }
    }
    Ok(false)
}
