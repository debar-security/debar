use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const SECTOR_BYTES: u64 = 512;
const SMALLEST_DISK_IN_SECTORS: u64 = 2;
const PARTITION_TABLE_AT: u64 = 446;
const ENTRY_BYTES: usize = 16;
const ENTRIES: usize = 4;
const SIGNATURE: [u8; 2] = [0x55, 0xaa];
const INACTIVE: u8 = 0x00;
const ACTIVE: u8 = 0x80;
const FIRST_SECTOR_AT: usize = 8;
const SECTOR_COUNT_AT: usize = 12;

pub fn holds_an_mbr_partition_table(object: &Object<'_>) -> Result<bool, InputError> {
    let length = object.length();
    if !length.is_multiple_of(SECTOR_BYTES) || length / SECTOR_BYTES < SMALLEST_DISK_IN_SECTORS {
        return Ok(false);
    }
    let mut table = [0u8; ENTRY_BYTES * ENTRIES + 2];
    object.read_at(PARTITION_TABLE_AT, &mut table)?;
    let (entries, signature) = table.split_at(ENTRY_BYTES * ENTRIES);
    if signature != SIGNATURE {
        return Ok(false);
    }
    Ok(entries
        .as_chunks::<ENTRY_BYTES>()
        .0
        .iter()
        .all(|entry| entry_lies_within(entry, length)))
}

fn entry_lies_within(entry: &[u8; ENTRY_BYTES], length: u64) -> bool {
    let status_is_known = matches!(entry.first(), Some(&INACTIVE | &ACTIVE));
    let sectors_at = |at: usize| {
        entry
            .get(at..at.saturating_add(4))
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(|bytes| u64::from(u32::from_le_bytes(bytes)))
    };
    let (Some(first), Some(count)) = (sectors_at(FIRST_SECTOR_AT), sectors_at(SECTOR_COUNT_AT))
    else {
        return false;
    };
    let end = first.saturating_add(count).saturating_mul(SECTOR_BYTES);
    status_is_known && end <= length
}
