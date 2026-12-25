use debar_platform::input::{InputError, ObjectBytes};

use crate::disk_layouts::{a_partition_lays_out_a_disk, holds_at};
use crate::file_system_volume::{BOOT_SECTOR_BYTES, marked_by_its_boot_sector};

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
const LINUX_BOOT_MARK_AT: u64 = 514;
const LINUX_BOOT_MARK: &[u8] = b"HdrS";
const SETUP_SECTORS_WHEN_NONE_ARE_STATED: u64 = 4;
const BYTES_COUNTED_AS_ONE_OF_A_KERNEL: u64 = 16;
const MOST_BYTES_BEHIND_A_KERNEL: u64 = 64 * 1024;
const VIDEO_MODES_A_KERNEL_ASKS_FOR: std::ops::RangeInclusive<u64> = 0xfffd..=0xffff;

pub fn holds_an_mbr_partition_table(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    let is_a_whole_number_of_sectors = object.length().is_multiple_of(SECTOR_BYTES);
    Ok(is_a_whole_number_of_sectors && table_of(object)?.is_some())
}

pub fn an_mbr_partition_table_lays_out_a_partition(
    object: &dyn ObjectBytes,
) -> Result<bool, InputError> {
    let Some(entries) = table_of(object)? else {
        return Ok(false);
    };
    let [first, second, third, last] = &entries;
    if [first, second, third]
        .into_iter()
        .any(|entry| first_sector_of_a_partition(entry).is_some())
    {
        return Ok(true);
    }
    let Some(sector) = first_sector_of_a_partition(last) else {
        return Ok(false);
    };
    if !holds_the_header_of_a_linux_kernel(last, object)? {
        return Ok(true);
    }
    a_partition_lays_out_a_disk(&From {
        object,
        starts_at: sector.saturating_mul(SECTOR_BYTES),
    })
}

type Entries = [[u8; ENTRY_BYTES]; ENTRIES];

fn table_of(object: &dyn ObjectBytes) -> Result<Option<Entries>, InputError> {
    let length = object.length();
    if length / SECTOR_BYTES < SMALLEST_DISK_IN_SECTORS {
        return Ok(None);
    }
    let mut boot_sector = [0u8; BOOT_SECTOR_BYTES];
    object.read_at(0, &mut boot_sector)?;
    let (_, table) = boot_sector.split_at(PARTITION_TABLE_AT);
    let (entries, signature) = table.split_at(ENTRY_BYTES * ENTRIES);
    if signature != SIGNATURE || marked_by_its_boot_sector(&boot_sector).is_some() {
        return Ok(None);
    }
    let entries = entries.as_chunks::<ENTRY_BYTES>().0.first_chunk();
    Ok(entries
        .filter(|entries| entries.iter().all(|entry| entry_lies_within(entry, length)))
        .copied())
}

fn first_sector_of_a_partition(entry: &[u8; ENTRY_BYTES]) -> Option<u64> {
    sectors_at(entry, SECTOR_COUNT_AT).filter(|count| *count > 0)?;
    sectors_at(entry, FIRST_SECTOR_AT)
}

fn holds_the_header_of_a_linux_kernel(
    last_entry: &[u8; ENTRY_BYTES],
    object: &dyn ObjectBytes,
) -> Result<bool, InputError> {
    let [
        _,
        _,
        _,
        setup_sectors,
        root_is_read_only,
        _,
        code_length @ ..,
    ] = last_entry;
    let code_length = code_length
        .first_chunk()
        .map_or(0, |bytes| u64::from(u32::from_le_bytes(*bytes)))
        .saturating_mul(BYTES_COUNTED_AS_ONE_OF_A_KERNEL);
    let setup_sectors = match setup_sectors {
        0 => SETUP_SECTORS_WHEN_NONE_ARE_STATED,
        stated => u64::from(*stated),
    };
    let kernel_ends_at = setup_sectors
        .saturating_add(1)
        .saturating_mul(SECTOR_BYTES)
        .saturating_add(code_length);
    let ends_with_the_file = object
        .length()
        .checked_sub(kernel_ends_at)
        .is_some_and(|behind| behind <= MOST_BYTES_BEHIND_A_KERNEL);
    let asks_for_a_video_mode = sectors_at(last_entry, SECTOR_COUNT_AT)
        .is_some_and(|mode| VIDEO_MODES_A_KERNEL_ASKS_FOR.contains(&mode));
    Ok(*root_is_read_only <= 1
        && asks_for_a_video_mode
        && ends_with_the_file
        && holds_at(object, LINUX_BOOT_MARK_AT, LINUX_BOOT_MARK)?)
}

struct From<'o> {
    object: &'o dyn ObjectBytes,
    starts_at: u64,
}

impl ObjectBytes for From<'_> {
    fn length(&self) -> u64 {
        self.object.length().saturating_sub(self.starts_at)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.object
            .read_at(self.starts_at.saturating_add(offset), into)
    }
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

fn sectors_at(entry: &[u8; ENTRY_BYTES], at: usize) -> Option<u64> {
    let bytes = entry.get(at..)?.first_chunk::<4>()?;
    Some(u64::from(u32::from_le_bytes(*bytes)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    const EIGHT_SECTORS_FROM_THE_SECOND: &[u8; ENTRY_BYTES] =
        b"\x80\0\x01\0\x07\0\x01\0\x01\0\0\0\x08\0\0\0";

    fn disk(length: usize, entry: &[u8; ENTRY_BYTES], parts: &[(usize, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0u8; length];
        let table = [
            (PARTITION_TABLE_AT, entry.as_slice()),
            (BOOT_SECTOR_BYTES - SIGNATURE.len(), &SIGNATURE),
        ];
        for (at, field) in table.iter().chain(parts) {
            bytes
                .get_mut(*at..*at + field.len())
                .unwrap()
                .copy_from_slice(field);
        }
        bytes
    }

    fn lays_out(bytes: &[u8]) -> bool {
        an_mbr_partition_table_lays_out_a_partition(&bytes).unwrap()
    }

    #[test]
    fn a_table_lays_out_a_disk_of_any_length_when_a_partition_of_it_holds_sectors() {
        let partition = EIGHT_SECTORS_FROM_THE_SECOND;
        assert!(lays_out(&disk(9 * 512, partition, &[])));
        assert!(lays_out(&disk(9 * 512 + 1, partition, &[])));
        assert!(!lays_out(&disk(9 * 512 - 1, partition, &[])));
        assert!(!lays_out(&disk(9 * 512, &[0; ENTRY_BYTES], &[])));
        assert!(!lays_out(&disk(9 * 512 + 1, &[0; ENTRY_BYTES], &[])));
    }

    #[test]
    fn a_whole_number_of_sectors_may_start_with_an_empty_table() {
        let holds = |bytes: &[u8]| holds_an_mbr_partition_table(&bytes).unwrap();
        assert!(holds(&disk(9 * 512, &[0; ENTRY_BYTES], &[])));
        assert!(!holds(&disk(9 * 512 + 1, &[0; ENTRY_BYTES], &[])));
    }

    #[test]
    fn a_boot_sector_a_volume_marks_as_its_own_is_no_partition_table() {
        let marked = disk(9 * 512, EIGHT_SECTORS_FROM_THE_SECOND, &[(3, b"NTFS    ")]);
        assert!(!lays_out(&marked));
        assert!(!holds_an_mbr_partition_table(&marked.as_slice()).unwrap());
    }

    const KERNEL_BYTES: usize = 35 << 20;
    const LAST_ENTRY_AT: usize = PARTITION_TABLE_AT + 3 * ENTRY_BYTES;
    const SETUP_SECTORS: usize = 27;

    fn kernel(parts: &[(usize, &[u8])]) -> Vec<u8> {
        let code_length = u32::try_from((KERNEL_BYTES - (SETUP_SECTORS + 1) * 512) / 16).unwrap();
        let mut last_entry = [0, 0xff, 0xff, 27, 1, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0];
        last_entry
            .get_mut(6..10)
            .unwrap()
            .copy_from_slice(&code_length.to_le_bytes());
        let mut all = vec![
            (LAST_ENTRY_AT, last_entry.as_slice()),
            (514, b"HdrS".as_slice()),
        ];
        all.extend_from_slice(parts);
        disk(KERNEL_BYTES, &[0; ENTRY_BYTES], &all)
    }

    fn first_partition_a_kernel_seems_to_hold_at() -> usize {
        let bytes = kernel(&[]);
        let entry = bytes.get(LAST_ENTRY_AT..).unwrap().first_chunk().unwrap();
        usize::try_from(first_sector_of_a_partition(entry).unwrap()).unwrap() * 512
    }

    #[test]
    fn a_linux_kernel_s_header_is_no_partition_table() {
        let bytes = kernel(&[]);
        assert!(table_of(&bytes.as_slice()).unwrap().is_some());
        assert!(!lays_out(&bytes));
    }

    #[test]
    fn a_kernel_s_header_lists_a_partition_where_a_disk_is_laid_out() {
        let at = first_partition_a_kernel_seems_to_hold_at();
        for (mark_at, mark) in [
            (510, SIGNATURE.as_slice()),
            (65_600, b"_BHRfS_M"),
            (512, b"EFI PART"),
            (32_768, b"\x01CD001"),
            (32_768, b"\0NSR02"),
        ] {
            assert!(lays_out(&kernel(&[(at + mark_at, mark)])), "{mark:?}");
        }
    }

    #[test]
    fn a_kernel_s_mark_hides_no_partition_its_header_would_not_state() {
        let listed = EIGHT_SECTORS_FROM_THE_SECOND.as_slice();
        let marked = (514, b"HdrS".as_slice());
        for at in (0..ENTRIES).map(|entry| PARTITION_TABLE_AT + entry * ENTRY_BYTES) {
            let bytes = disk(9 * 512, &[0; ENTRY_BYTES], &[marked, (at, listed)]);
            assert!(lays_out(&bytes), "{at}");
            assert!(lays_out(&kernel(&[(at, listed)])), "{at}");
        }
        for (field, other) in [(3, 200u8), (4, 0x83), (8, 1), (12, 0)] {
            let bytes = kernel(&[(LAST_ENTRY_AT + field, &[other])]);
            assert!(lays_out(&bytes), "{field}");
        }
    }
}
