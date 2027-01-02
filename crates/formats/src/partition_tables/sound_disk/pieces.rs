use debar_platform::input::{InputError, ObjectBytes as _};

use crate::object::Object;
use crate::partition_tables::apple_map::{BlockSizeStated, MapEntry, SMALLEST_BLOCK};
use crate::partition_tables::boot_record::{BootRecord, SECTOR_BYTES, SHORTEST_DISK};
use crate::partition_tables::everything_listed::{TablesToRead, holds_a_guid_header};
use crate::partition_tables::marks::holds_a_guid_table_the_other_way_round;
use crate::partition_tables::walk::UNITS_FOR_AN_ENTRY;

const A_MAP_LIES_WITHIN: u64 = 64 * 1024;

pub fn is_a_marked_piece_that_leads_nowhere(disk: &Object<'_>) -> Result<bool, InputError> {
    let starts_with_a_boot_record =
        BootRecord::at_sector(disk, 0)?.is_some_and(|record| record.is_marked_either_way());
    Ok((starts_with_a_boot_record || holds_an_entry_of_a_map(disk)?)
        && is_a_piece_that_leads_nowhere(disk)?)
}

fn holds_an_entry_of_a_map(disk: &Object<'_>) -> Result<bool, InputError> {
    for block_size in BlockSizeStated::on(disk)?.block_sizes() {
        if MapEntry::at(disk, block_size)?.is_some_and(|entry| entry.is_marked_either_way()) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn is_a_piece_that_leads_nowhere(disk: &Object<'_>) -> Result<bool, InputError> {
    if disk.length() < SHORTEST_DISK {
        return every_entry_of_a_boot_record_starts_behind(disk);
    }
    if disk.length() > A_MAP_LIES_WITHIN
        || BootRecord::at_sector(disk, 0)?.is_some_and(|record| record.is_marked_either_way())
        || holds_a_guid_header(disk, TablesToRead::OnTheWholeDisk)?
        || holds_a_guid_table_the_other_way_round(disk)?
    {
        return Ok(false);
    }
    for block_size in BlockSizeStated::on(disk)?.block_sizes() {
        if !every_entry_of_a_map_starts_behind(disk, block_size)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn every_entry_of_a_boot_record_starts_behind(disk: &Object<'_>) -> Result<bool, InputError> {
    let Some(record) = BootRecord::at_sector(disk, 0)? else {
        return Ok(true);
    };
    Ok(record.entries.iter().all(|entry| {
        entry.says_nothing() || entry.first.saturating_mul(SECTOR_BYTES) >= disk.length()
    }))
}

fn every_entry_of_a_map_starts_behind(
    disk: &Object<'_>,
    block_size: u64,
) -> Result<bool, InputError> {
    let mut at = block_size;
    let mut counted_to = 0u64;
    while let Some(entry) = MapEntry::at(disk, at)? {
        disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
        let is_marked = entry.is_marked_either_way();
        if is_marked {
            let entries = u64::from(entry.entries.min(entry.entries.swap_bytes()));
            counted_to = counted_to.max(entries.saturating_mul(block_size));
        } else if at > counted_to {
            break;
        }
        let lists_a_partition =
            !entry.lists_the_map && (is_marked || (entry.first, entry.blocks) != (0, 0));
        let starts_on_the_piece =
            |first: u32| u64::from(first).saturating_mul(SMALLEST_BLOCK) < disk.length();
        if lists_a_partition
            && (starts_on_the_piece(entry.first) || starts_on_the_piece(entry.first.swap_bytes()))
        {
            return Ok(false);
        }
        at = at.saturating_add(block_size);
    }
    Ok(true)
}
