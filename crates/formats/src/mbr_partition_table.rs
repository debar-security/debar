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
        && (is_a_whole_number_of_sectors || entries.iter().any(holds_sectors)))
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;

    use super::*;

    const EIGHT_SECTORS_FROM_THE_SECOND: &[u8; ENTRY_BYTES] =
        b"\x80\0\x01\0\x07\0\x01\0\x01\0\0\0\x08\0\0\0";

    fn is_a_table(length: usize, entry: &[u8; ENTRY_BYTES], label: &[u8]) -> bool {
        let mut bytes = vec![0u8; length];
        for (at, field) in [
            (3, label),
            (PARTITION_TABLE_AT, entry.as_slice()),
            (BOOT_SECTOR_BYTES - SIGNATURE.len(), &SIGNATURE),
        ] {
            bytes
                .get_mut(at..at + field.len())
                .unwrap()
                .copy_from_slice(field);
        }
        holds_an_mbr_partition_table(&Object::held(bytes, WorkMeter::unlimited())).unwrap()
    }

    #[test]
    fn a_file_of_any_length_that_holds_a_partition_is_a_disk() {
        let partition = EIGHT_SECTORS_FROM_THE_SECOND;
        assert!(is_a_table(9 * 512, partition, b""));
        assert!(is_a_table(9 * 512 + 1, partition, b""));
        assert!(!is_a_table(9 * 512 - 1, partition, b""));
        assert!(is_a_table(9 * 512, &[0; ENTRY_BYTES], b""));
        assert!(!is_a_table(9 * 512 + 1, &[0; ENTRY_BYTES], b""));
    }

    #[test]
    fn a_boot_sector_a_volume_marks_as_its_own_is_no_partition_table() {
        assert!(!is_a_table(
            9 * 512,
            EIGHT_SECTORS_FROM_THE_SECOND,
            b"NTFS    "
        ));
    }
}
