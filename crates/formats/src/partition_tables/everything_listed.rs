mod apple_maps;
mod boot_records;
mod guid_tables;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::byte_store::StoreError;
use crate::charged_list::ChargedList;
use crate::file_system_volume::file_system_volume;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::apple_map::DriverMap;
use crate::partition_tables::boot_record::{BootRecord, first_sector};
use crate::partition_tables::everything_listed::apple_maps::apple_maps_read;
use crate::partition_tables::everything_listed::boot_records::boot_records_read;
use crate::partition_tables::everything_listed::guid_tables::guid_tables_read;
use crate::partition_tables::guid_header::{SECTOR_SIZES, is_marked_at};

pub struct EverythingListed {
    pub partitions: ChargedList<ObjectWindow>,
    pub tables: ChargedList<ObjectWindow>,
    pub is_damaged: bool,
    disk_length: u64,
}

pub fn holds_a_partition_table(disk: &Object<'_>) -> Result<bool, InputError> {
    Ok(holds_a_boot_record_believed(disk)?
        || holds_a_guid_header(disk)?
        || DriverMap::of(disk)?.is_some())
}

pub fn holds_a_boot_record_believed(disk: &Object<'_>) -> Result<bool, InputError> {
    Ok(
        BootRecord::at_sector(disk, 0)?.is_some_and(|record| record.is_believed_on(disk.length()))
            && file_system_volume(disk)?.is_none(),
    )
}

pub fn holds_a_guid_header(disk: &Object<'_>) -> Result<bool, InputError> {
    for sector_size in SECTOR_SIZES {
        if is_marked_at(disk, sector_size)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn lists_the_whole_disk(disk: &Object<'_>) -> Result<bool, InputError> {
    Ok(BootRecord::at_sector(disk, 0)?
        .is_some_and(|record| record.is_marked && record.lists_the_whole_disk(disk.length())))
}

impl EverythingListed {
    pub fn on(disk: &Object<'_>, memory: &BoundedMemory) -> Result<Self, ModuleError> {
        let mut listed = Self {
            partitions: ChargedList::within(memory),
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
        let left = self.disk_length.saturating_sub(window.offset);
        let within = ObjectWindow {
            offset: window.offset,
            length: window.length.min(left),
        };
        if within.length > 0 && within.length < self.disk_length {
            kept(&mut self.partitions, within)?;
        }
        Ok(if within == window {
            InTheDisk::Whole
        } else {
            InTheDisk::NotAllOfIt
        })
    }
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
