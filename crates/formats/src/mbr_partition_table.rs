use debar_platform::input::{InputError, ObjectBytes};

use crate::file_system_volume::{BOOT_SECTOR_BYTES, file_system_volume, marked_by_its_boot_sector};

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
const LINUX_BOOT_MARK: [u8; 4] = *b"HdrS";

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
    let mut first_sectors = entries.iter().filter_map(first_sector_of_a_partition);
    if !starts_as_a_linux_kernel(object)? {
        return Ok(first_sectors.next().is_some());
    }
    first_sectors.try_fold(false, |is_laid_out, first| {
        Ok(is_laid_out || a_volume_starts_at(object, first.saturating_mul(SECTOR_BYTES))?)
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

fn starts_as_a_linux_kernel(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    let mut mark = [0u8; LINUX_BOOT_MARK.len()];
    if object.length() < LINUX_BOOT_MARK_AT.saturating_add(mark.length()) {
        return Ok(false);
    }
    object.read_at(LINUX_BOOT_MARK_AT, &mut mark)?;
    Ok(mark == LINUX_BOOT_MARK)
}

fn a_volume_starts_at(object: &dyn ObjectBytes, at: u64) -> Result<bool, InputError> {
    let partition = From {
        object,
        starts_at: at,
    };
    if partition.length() < SECTOR_BYTES {
        return Ok(false);
    }
    let mut start = [0u8; BOOT_SECTOR_BYTES];
    partition.read_at(0, &mut start)?;
    Ok(start.ends_with(&SIGNATURE) || file_system_volume(&start, &partition)?.is_some())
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

    #[test]
    fn what_reads_as_a_partition_in_a_linux_kernel_is_one_only_where_a_volume_starts() {
        const FIRST_PARTITION_AT: usize = 512;
        let kernel = (514, b"HdrS".as_slice());
        let block_size = 4096u32.to_be_bytes();
        for (parts, held) in [
            (&[kernel][..], false),
            (&[kernel, (FIRST_PARTITION_AT + 510, &SIGNATURE)], true),
            (
                &[
                    kernel,
                    (FIRST_PARTITION_AT + 1024, b"H+\0\x04"),
                    (FIRST_PARTITION_AT + 1064, &block_size),
                ],
                true,
            ),
        ] {
            let bytes = disk(9 * 512, EIGHT_SECTORS_FROM_THE_SECOND, parts);
            assert_eq!(lays_out(&bytes), held, "{parts:?}");
        }
    }
}
