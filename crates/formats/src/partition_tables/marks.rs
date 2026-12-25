use debar_platform::input::{InputError, ObjectBytes as _};

use crate::object::Object;
use crate::partition_tables::apple_map;
use crate::partition_tables::boot_record::{self, MARK_IN_THE_FIRST_SECTOR, SHORTEST_DISK};
use crate::partition_tables::guid_header::{self, SECTOR_SIZES};

const BYTES_BEHIND_THE_BOOT_RECORD_AT: usize = boot_record::MARK.len();
const BYTES_READ: usize = BYTES_BEHIND_THE_BOOT_RECORD_AT + guid_header::MARK.len();

pub fn holds_the_mark_of_a_partition_table(disk: &Object<'_>) -> Result<bool, InputError> {
    let length = disk.length();
    if length < SHORTEST_DISK {
        return Ok(false);
    }
    let mut first = [0u8; BYTES_READ];
    disk.read_at(MARK_IN_THE_FIRST_SECTOR, &mut first)?;
    if first.starts_with(boot_record::MARK)
        || first.starts_with(boot_record::MARK_THE_OTHER_WAY_ROUND)
        || starts_a_table(
            first
                .get(BYTES_BEHIND_THE_BOOT_RECORD_AT..)
                .unwrap_or_default(),
        )
    {
        return Ok(true);
    }
    for sector_size in SECTOR_SIZES {
        let is_the_last_sector = length <= sector_size.saturating_mul(2);
        if sector_size > boot_record::SECTOR_BYTES && marks_a_table(disk, sector_size)? {
            return Ok(true);
        }
        if is_the_last_sector {
            break;
        }
        let behind_the_last_sector = length.checked_rem(sector_size).unwrap_or(0);
        let last_sector = length
            .saturating_sub(behind_the_last_sector)
            .saturating_sub(sector_size);
        if marks_a_table(disk, last_sector)? {
            return Ok(true);
        }
    }
    apple_map::is_marked_where_its_driver_map_says(disk)
}

fn marks_a_table(disk: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let mut mark = [0u8; guid_header::MARK.len()];
    if at.saturating_add(mark.length()) > disk.length() {
        return Ok(false);
    }
    disk.read_at(at, &mut mark)?;
    Ok(starts_a_table(&mark))
}

fn starts_a_table(bytes: &[u8]) -> bool {
    bytes.starts_with(guid_header::MARK)
        || bytes.starts_with(apple_map::MARK)
        || apple_map::starts_in_either_order(bytes)
}
