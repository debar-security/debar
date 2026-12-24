mod apple_maps;
mod boot_records;
mod guid_tables;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::byte_store::StoreError;
use crate::charged_list::ChargedList;
use crate::file_system_volume::{FileSystemVolume, file_system_volume};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::apple_map::{BlockSizeStated, MapEntry};
use crate::partition_tables::boot_record::{BootRecord, first_sector};
use crate::partition_tables::everything_listed::apple_maps::apple_maps_read;
use crate::partition_tables::everything_listed::boot_records::boot_records_read;
use crate::partition_tables::everything_listed::guid_tables::{
    guid_tables_read, places_of_a_header,
};
use crate::partition_tables::guid_header::{SECTOR_SIZES, is_marked_at};

pub struct EverythingListed {
    pub partitions: ChargedList<ObjectWindow>,
    pub partitions_read_another_way: ChargedList<ObjectWindow>,
    pub tables: ChargedList<ObjectWindow>,
    pub is_damaged: bool,
    disk_length: u64,
}

pub fn holds_a_partition_table(disk: &Object<'_>) -> Result<bool, InputError> {
    Ok(holds_a_boot_record_believed(disk)?
        || holds_a_guid_header(disk)?
        || holds_an_apple_map(disk)?)
}

pub fn holds_a_boot_record_believed(disk: &Object<'_>) -> Result<bool, InputError> {
    let is_believed =
        BootRecord::at_sector(disk, 0)?.is_some_and(|record| record.is_believed_on(disk.length()));
    if !is_believed {
        return Ok(false);
    }
    Ok(match file_system_volume(disk)? {
        Some(FileSystemVolume::ExFat | FileSystemVolume::Ntfs | FileSystemVolume::Fat) => false,
        Some(FileSystemVolume::HfsPlus | FileSystemVolume::Hfs | FileSystemVolume::Apfs) | None => {
            true
        }
    })
}

pub fn holds_a_guid_header(disk: &Object<'_>) -> Result<bool, InputError> {
    for sector_size in SECTOR_SIZES {
        for place in places_of_a_header(disk, sector_size)? {
            if is_marked_at(disk, place.saturating_mul(sector_size))? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn holds_an_apple_map(disk: &Object<'_>) -> Result<bool, InputError> {
    let stated = BlockSizeStated::on(disk)?;
    for block_size in stated.block_sizes() {
        if MapEntry::starts_a_map_of(disk, block_size, stated)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

impl EverythingListed {
    pub fn on(disk: &Object<'_>, memory: &BoundedMemory) -> Result<Self, ModuleError> {
        let mut listed = Self {
            partitions: ChargedList::within(memory),
            partitions_read_another_way: ChargedList::within(memory),
            tables: ChargedList::within(memory),
            is_damaged: false,
            disk_length: disk.length(),
        };
        listed.table(first_sector())?;
        if holds_a_boot_record_believed(disk)? {
            boot_records_read(disk, &mut listed)?;
        }
        guid_tables_read(disk, &mut listed)?;
        apple_maps_read(disk, &mut listed)?;
        Ok(listed)
    }

    fn table(&mut self, window: ObjectWindow) -> Result<(), ModuleError> {
        kept(&mut self.tables, window)
    }

    fn partition(&mut self, window: ObjectWindow) -> Result<InTheDisk, ModuleError> {
        self.partition_read_as(ReadAs::TheTableIsWritten, window)
    }

    fn partition_read_as(
        &mut self,
        read_as: ReadAs,
        window: ObjectWindow,
    ) -> Result<InTheDisk, ModuleError> {
        let left = self.disk_length.saturating_sub(window.offset);
        let within = ObjectWindow {
            offset: window.offset,
            length: window.length.min(left),
        };
        if within.length > 0 && within.length < self.disk_length {
            let list = match read_as {
                ReadAs::TheTableIsWritten => &mut self.partitions,
                ReadAs::ItMayBeMeantToo => &mut self.partitions_read_another_way,
            };
            kept(list, within)?;
        }
        Ok(if within == window {
            InTheDisk::Whole
        } else {
            InTheDisk::NotAllOfIt
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    TheTableIsWritten,
    ItMayBeMeantToo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InTheDisk {
    Whole,
    NotAllOfIt,
}

fn kept(list: &mut ChargedList<ObjectWindow>, window: ObjectWindow) -> Result<(), ModuleError> {
    if list.pushed(window) {
        return Ok(());
    }
    Err(ModuleError::Store(StoreError::Refused(
        Limit::RegeneratedReadingMemory,
    )))
}
