use debar_platform::input::{InputError, ObjectBytes as _};

use crate::object::Object;
use crate::partition_tables::apple_map;
use crate::partition_tables::boot_record::{self, MARK_IN_THE_FIRST_SECTOR, SHORTEST_DISK};
use crate::partition_tables::guid_header::{self, SECTOR_SIZES};

pub fn holds_the_mark_of_a_partition_table(disk: &Object<'_>) -> Result<bool, InputError> {
    if disk.length() < SHORTEST_DISK {
        return Ok(false);
    }
    let mut mark = [0u8; boot_record::MARK.len()];
    disk.read_at(MARK_IN_THE_FIRST_SECTOR, &mut mark)?;
    Ok(mark == boot_record::MARK
        || mark == boot_record::MARK_THE_OTHER_WAY_ROUND
        || is_marked_where_tables_start(disk, starts_a_table)?
        || apple_map::is_marked_where_its_driver_map_says(disk)?)
}

pub fn holds_a_guid_table_the_other_way_round(disk: &Object<'_>) -> Result<bool, InputError> {
    is_marked_where_tables_start(disk, |bytes| bytes == guid_header::MARK_THE_OTHER_WAY_ROUND)
}

fn is_marked_where_tables_start(
    disk: &Object<'_>,
    is_a_mark: impl Fn(&[u8]) -> bool,
) -> Result<bool, InputError> {
    for place in from_the_start_to_the_end(places_where_tables_start(disk.length())) {
        if is_marked_at(disk, place, &is_a_mark)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn places_where_tables_start(length: u64) -> Vec<u64> {
    let mut places = Vec::new();
    for sector_size in SECTOR_SIZES {
        places.push(sector_size);
        if length <= sector_size.saturating_mul(2) {
            break;
        }
        let behind_the_last_sector = length.checked_rem(sector_size).unwrap_or(0);
        places.push(
            length
                .saturating_sub(behind_the_last_sector)
                .saturating_sub(sector_size),
        );
    }
    places
}

pub fn from_the_start_to_the_end(mut places: Vec<u64>) -> Vec<u64> {
    places.sort_unstable();
    places.dedup();
    places
}

fn is_marked_at(
    disk: &Object<'_>,
    at: u64,
    is_a_mark: impl Fn(&[u8]) -> bool,
) -> Result<bool, InputError> {
    let mut mark = [0u8; guid_header::MARK.len()];
    if at.saturating_add(mark.length()) > disk.length() {
        return Ok(false);
    }
    disk.read_at(at, &mut mark)?;
    Ok(is_a_mark(&mark))
}

fn starts_a_table(bytes: &[u8]) -> bool {
    bytes == guid_header::MARK
        || bytes == guid_header::MARK_THE_OTHER_WAY_ROUND
        || apple_map::starts_in_either_order(bytes)
}
