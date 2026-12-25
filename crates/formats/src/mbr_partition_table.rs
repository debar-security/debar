use debar_platform::input::{InputError, ObjectBytes};

use crate::file_system_volume::{BOOT_SECTOR_BYTES, marked_by_its_boot_sector};
use crate::object::Object;

const SECTOR_BYTES: u64 = 512;
const SMALLEST_DISK_IN_SECTORS: u64 = 2;
const PARTITION_TABLE_AT: usize = 446;
const ENTRY_BYTES: usize = 16;
const ENTRIES: usize = 4;
const SIGNATURE: [u8; 2] = [0x55, 0xaa];
const INACTIVE: u8 = 0x00;
const ACTIVE: u8 = 0x80;
const FIRST_SECTOR_AT: usize = 8;
const SECTOR_COUNT_AT: usize = 12;

pub fn holds_an_mbr_partition_table(object: &Object<'_>) -> Result<bool, InputError> {
    let length = object.length();
    if length / SECTOR_BYTES < SMALLEST_DISK_IN_SECTORS {
        return Ok(false);
    }
    let mut boot_sector = [0u8; BOOT_SECTOR_BYTES];
    object.read_at(0, &mut boot_sector)?;
    let (_, table) = boot_sector.split_at(PARTITION_TABLE_AT);
    let (entries, signature) = table.split_at(ENTRY_BYTES * ENTRIES);
    if signature != SIGNATURE || marked_by_its_boot_sector(&boot_sector).is_some() {
        return Ok(false);
    }
    let entries = entries.as_chunks::<ENTRY_BYTES>().0;
    let is_a_whole_number_of_sectors = length.is_multiple_of(SECTOR_BYTES);
    Ok(entries.iter().all(|entry| entry_lies_within(entry, length))
        && (is_a_whole_number_of_sectors || entries.iter().any(|entry| holds_sectors(entry))))
}

fn entry_lies_within(entry: &[u8; ENTRY_BYTES], length: u64) -> bool {
    let status_is_known = matches!(entry.first(), Some(&INACTIVE | &ACTIVE));
    let Some((first, count)) =
        sectors_at(entry, FIRST_SECTOR_AT).zip(sectors_at(entry, SECTOR_COUNT_AT))
    else {
        return false;
    };
    let end = first.saturating_add(count).saturating_mul(SECTOR_BYTES);
    status_is_known && end <= length
}

fn holds_sectors(entry: &[u8; ENTRY_BYTES]) -> bool {
    sectors_at(entry, SECTOR_COUNT_AT).is_some_and(|count| count > 0)
}

fn sectors_at(entry: &[u8; ENTRY_BYTES], at: usize) -> Option<u64> {
    let bytes = entry.get(at..)?.first_chunk::<4>()?;
    Some(u64::from(u32::from_le_bytes(*bytes)))
}
