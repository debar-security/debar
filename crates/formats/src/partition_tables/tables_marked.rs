use debar_platform::input::{InputError, ObjectBytes as _};

use crate::facts::{LeftByASwitch, PartitionTable};
use crate::file_system_volume::{FileSystemVolume, volume_told_by_its_boot_sector};
use crate::object::Object;
use crate::partition_tables::apple_map::{BlockSizeStated, holds_a_map_somebody_reads};
use crate::partition_tables::boot_record::{BootRecord, SHORTEST_DISK};
use crate::partition_tables::everything_listed::{TablesToRead, holds_a_guid_header};
use crate::partition_tables::marks::holds_a_guid_table_the_other_way_round;

pub fn tables_marked_and_not_left_by_a_switch(
    disk: &Object<'_>,
    left_by_a_switch: &[LeftByASwitch],
) -> Result<Vec<PartitionTable>, InputError> {
    let is_left_open = |left: LeftByASwitch| !left_by_a_switch.contains(&left);
    let holds_a_guid_table = holds_a_guid_header(disk, TablesToRead::OnTheWholeDisk)?;
    let mut marked = Vec::new();
    if is_left_open(LeftByASwitch::BootRecord)
        && holds_a_boot_record_somebody_reads(disk, holds_a_guid_table)?
    {
        marked.push(PartitionTable::BootRecord);
    }
    if is_left_open(LeftByASwitch::GuidPartitionTable)
        && (holds_a_guid_table || holds_a_guid_table_the_other_way_round(disk)?)
    {
        marked.push(PartitionTable::Guid);
    }
    if is_left_open(LeftByASwitch::ApplePartitionMap)
        && holds_a_map_somebody_reads(disk, BlockSizeStated::on(disk)?)?
    {
        marked.push(PartitionTable::Apple);
    }
    Ok(marked)
}

pub fn holds_a_boot_record_somebody_reads(
    disk: &Object<'_>,
    beside_a_guid_table: bool,
) -> Result<bool, InputError> {
    if disk.length() < SHORTEST_DISK {
        return Ok(false);
    }
    let Some(record) = BootRecord::at_sector(disk, 0)? else {
        return Ok(false);
    };
    let starts_a_fat_volume_alone = record.lists_at_most_the_volume_it_starts()
        && volume_told_by_its_boot_sector(disk)? == Some(FileSystemVolume::Fat);
    let stands_for_the_guid_table = beside_a_guid_table && record.lists_a_guid_table_first();
    if starts_a_fat_volume_alone
        || stands_for_the_guid_table
        || record.is_the_header_of_a_kernel_too_short_for_its_last_entry(disk)?
    {
        return Ok(false);
    }
    Ok(record.is_read_whatever_its_statuses_on(disk.length())
        || record.is_believed_on(disk.length()) && !record.is_code_of_a_linux_kernel_on(disk)?)
}
