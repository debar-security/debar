mod apple_maps;
mod boot_records;
mod guid_tables;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::apple_disk_image::trailer::Trailer;
use crate::byte_store::StoreError;
use crate::charged_list::ChargedList;
use crate::context::PartitionTablesOpened;
use crate::facts::LeftByASwitch;
use crate::file_system_volume::{FileSystemVolume, file_system_volume_held_in};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::apple_map::{BlockSizeStated, MapEntry};
use crate::partition_tables::boot_record::{BootRecord, first_sector};
use crate::partition_tables::everything_listed::apple_maps::apple_maps_read;
use crate::partition_tables::everything_listed::boot_records::boot_records_read;
use crate::partition_tables::everything_listed::guid_tables::{
    first_and_last_place_of_a_header, guid_tables_read,
};
use crate::partition_tables::guid_header::{SECTOR_SIZES, is_marked_at};
use crate::partition_tables::marks::from_the_start_to_the_end;

pub struct EverythingListed {
    pub partitions: ChargedList<ObjectWindow>,
    pub partitions_read_another_way: ChargedList<ObjectWindow>,
    pub tables: ChargedList<ObjectWindow>,
    pub is_damaged: bool,
    may_reach_into_a_guid_table: Vec<ObjectWindow>,
    guid_tables_start_at: Vec<u64>,
    object_length: u64,
    disk_length: u64,
    stated_length: u64,
    leaves_runs_out: bool,
    data_fork_ends_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TablesToRead {
    OnTheWholeDisk,
    AtItsEnd,
}

pub fn holds_a_partition_table(
    disk: &Object<'_>,
    tables: TablesToRead,
    opened: PartitionTablesOpened,
) -> Result<bool, InputError> {
    let are_at_its_start = tables == TablesToRead::OnTheWholeDisk
        && (opened.boot_records && holds_a_boot_record_believed(disk)?
            || opened.apple_maps && holds_an_apple_map(disk)?);
    Ok(are_at_its_start || opened.guid_tables && holds_a_guid_header(disk, tables)?)
}

pub fn tables_left_by_a_switch(
    disk: &Object<'_>,
    tables: TablesToRead,
    opened: PartitionTablesOpened,
) -> Result<Vec<LeftByASwitch>, InputError> {
    let reads_its_start = tables == TablesToRead::OnTheWholeDisk;
    let mut left = Vec::new();
    if !opened.boot_records
        && reads_its_start
        && holds_a_boot_record_believed(disk)?
        && BootRecord::at_sector(disk, 0)?.is_some_and(|record| !record.lists_a_guid_table_first())
    {
        left.push(LeftByASwitch::BootRecord);
    }
    if !opened.guid_tables && holds_a_guid_header(disk, tables)? {
        left.push(LeftByASwitch::GuidPartitionTable);
    }
    if !opened.apple_maps && reads_its_start && holds_an_apple_map(disk)? {
        left.push(LeftByASwitch::ApplePartitionMap);
    }
    Ok(left)
}

pub fn holds_a_boot_record_believed(disk: &Object<'_>) -> Result<bool, InputError> {
    let is_believed =
        BootRecord::at_sector(disk, 0)?.is_some_and(|record| record.is_believed_on(disk.length()));
    if !is_believed {
        return Ok(false);
    }
    Ok(match file_system_volume_held_in(disk)? {
        Some(FileSystemVolume::ExFat | FileSystemVolume::Ntfs | FileSystemVolume::Fat) => false,
        Some(
            FileSystemVolume::HfsPlus
            | FileSystemVolume::Hfs
            | FileSystemVolume::Apfs
            | FileSystemVolume::Ext
            | FileSystemVolume::Xfs
            | FileSystemVolume::SquashFs,
        )
        | None => true,
    })
}

pub fn holds_a_guid_header(disk: &Object<'_>, tables: TablesToRead) -> Result<bool, InputError> {
    let places = SECTOR_SIZES
        .into_iter()
        .flat_map(|sector_size| {
            first_and_last_place_of_a_header(disk, tables, sector_size)
                .map(|place| place.saturating_mul(sector_size))
        })
        .collect();
    for place in from_the_start_to_the_end(places) {
        if is_marked_at(disk, place)? {
            return Ok(true);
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
    pub fn on(
        disk: &Object<'_>,
        image_that_holds_the_disk: Option<&Trailer>,
        (tables, opened): (TablesToRead, PartitionTablesOpened),
        memory: &BoundedMemory,
    ) -> Result<Self, ModuleError> {
        let image_with_a_list =
            image_that_holds_the_disk.filter(|image| image.property_list_within(disk).is_some());
        let mut listed = Self {
            partitions: ChargedList::within(memory),
            partitions_read_another_way: ChargedList::within(memory),
            tables: ChargedList::within(memory),
            is_damaged: false,
            may_reach_into_a_guid_table: Vec::new(),
            guid_tables_start_at: Vec::new(),
            object_length: disk.length(),
            disk_length: image_with_a_list.map_or(disk.length(), |image| image.starts_at),
            stated_length: image_with_a_list
                .map_or(0, Trailer::length_of_the_disk)
                .max(disk.length()),
            leaves_runs_out: image_with_a_list.is_some_and(Trailer::leaves_runs_out),
            data_fork_ends_at: image_with_a_list
                .and_then(Trailer::data_fork_within)
                .map(|data_fork| data_fork.end()),
        };
        listed.table(first_sector())?;
        let reads_its_start = tables == TablesToRead::OnTheWholeDisk;
        if opened.boot_records && reads_its_start && holds_a_boot_record_believed(disk)? {
            boot_records_read(disk, &mut listed)?;
        }
        if opened.guid_tables {
            guid_tables_read(disk, tables, &mut listed)?;
        }
        if opened.apple_maps && reads_its_start {
            apple_maps_read(disk, &mut listed)?;
        }
        listed.ranges_that_may_reach_into_a_guid_table_cut_there()?;
        Ok(listed)
    }

    fn ranges_that_may_reach_into_a_guid_table_cut_there(&mut self) -> Result<(), ModuleError> {
        for range in std::mem::take(&mut self.may_reach_into_a_guid_table) {
            let end = self
                .guid_tables_start_at
                .iter()
                .copied()
                .filter(|start| *start >= range.offset)
                .fold(range.end().min(self.disk_length), u64::min);
            let before_the_table = ObjectWindow {
                length: end.saturating_sub(range.offset),
                ..range
            };
            self.partition_read_as(ReadAs::ItMayBeMeantToo, before_the_table)?;
        }
        Ok(())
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
        let end = if window.end() <= self.object_length {
            self.object_length
        } else {
            self.disk_length
        };
        let left = end.saturating_sub(window.offset);
        let within = ObjectWindow {
            offset: window.offset,
            length: window.length.min(left),
        };
        if within.length > 0 && within.length < self.object_length {
            let list = match read_as {
                ReadAs::TheTableIsWritten => &mut self.partitions,
                ReadAs::ItMayBeMeantToo => &mut self.partitions_read_another_way,
            };
            kept(list, within)?;
        }
        Ok(if window.end() <= self.stated_length {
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
