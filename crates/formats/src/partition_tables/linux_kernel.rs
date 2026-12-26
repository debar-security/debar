use debar_platform::input::{InputError, ObjectBytes as _};

use crate::disk_layouts::a_disk_is_marked_in;
use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::partition_tables::boot_record::{Entry, SECTOR_BYTES};

const LAST_ENTRY_AT: u64 = 494;
const LAST_ENTRY_BYTES: u64 = 16;
const SETUP_SECTORS_AT: usize = 3;
const ROOT_IS_READ_ONLY_AT: usize = 4;
const CODE_LENGTH_AT: usize = 6;
const VIDEO_MODE_AT: usize = 12;
const MARK_AT: u64 = 514;
const MARK: &[u8] = b"HdrS";
const SETUP_SECTORS_WHEN_NONE_ARE_STATED: u64 = 4;
const BYTES_COUNTED_AS_ONE: u64 = 16;
const MOST_BYTES_BEHIND_A_KERNEL: u64 = 64 * 1024;
const VIDEO_MODES_ASKED_FOR: std::ops::RangeInclusive<u32> = 0xfffd..=0xffff;

pub fn is_marked_in(disk: &Object<'_>) -> Result<bool, InputError> {
    let mark = read_within(disk, MARK_AT, MARK.length())?;
    Ok(mark.as_deref() == Some(MARK))
}

pub fn states_its_header_where_the_last_entry_is(
    disk: &Object<'_>,
    last: &Entry,
) -> Result<bool, InputError> {
    if !is_marked_in(disk)? || !states_a_kernel_that_ends_with(disk)? {
        return Ok(false);
    }
    if last.first == 0 {
        return Ok(true);
    }
    let seems_to_start_at = last.first.saturating_mul(SECTOR_BYTES);
    match disk.onward_from(seems_to_start_at) {
        Some(there) => Ok(!a_disk_is_marked_in(&there)?),
        None => Ok(true),
    }
}

fn states_a_kernel_that_ends_with(disk: &Object<'_>) -> Result<bool, InputError> {
    let Some(entry) = read_within(disk, LAST_ENTRY_AT, LAST_ENTRY_BYTES)? else {
        return Ok(false);
    };
    let fields = Fields::of(&entry);
    let byte_at = |at: usize| entry.get(at).copied().unwrap_or_default();
    let setup_sectors = match byte_at(SETUP_SECTORS_AT) {
        0 => SETUP_SECTORS_WHEN_NONE_ARE_STATED,
        stated => u64::from(stated),
    };
    let kernel_ends_at = setup_sectors
        .saturating_add(1)
        .saturating_mul(SECTOR_BYTES)
        .saturating_add(
            u64::from(fields.u32_at(CODE_LENGTH_AT)).saturating_mul(BYTES_COUNTED_AS_ONE),
        );
    let ends_with_the_file = disk
        .length()
        .checked_sub(kernel_ends_at)
        .is_some_and(|behind| behind <= MOST_BYTES_BEHIND_A_KERNEL);
    Ok(byte_at(ROOT_IS_READ_ONLY_AT) <= 1
        && VIDEO_MODES_ASKED_FOR.contains(&fields.u32_at(VIDEO_MODE_AT))
        && ends_with_the_file)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;
    use debar_platform::input::ObjectBytes as _;

    use crate::facts::PartitionTable;
    use crate::object::Object;
    use crate::partition_tables::boot_record::BootRecord;
    use crate::partition_tables::tables_marked_and_not_left_by_a_switch;

    const ENTRIES_AT: usize = 446;
    const ENTRY_BYTES: usize = 16;
    const LAST_ENTRY_AT: usize = ENTRIES_AT + 3 * ENTRY_BYTES;
    const KERNEL_BYTES: usize = 35 << 20;
    const FIRST_SECTOR_LISTED: usize = 32;
    const SECTORS_LISTED: usize = 0xffff;
    const SETUP_SECTORS: usize = 27;
    const EIGHT_SECTORS_FROM_THE_SECOND: &[u8] = b"\x80\0\x01\0\x07\0\x01\0\x01\0\0\0\x08\0\0\0";

    const A_CHAIN_OF_NO_SECTORS: &[u8] = b"\0\0\x01\0\x05\0\x01\0\x08\0\0\0\0\0\0\0";
    const SECTIONS_OF_A_PROGRAM: &[u8] =
        b"\0\x38\0\0\x80\xd9\x6c\0\0\x38\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x20\0\x50\x60\0\0\0\0";

    fn kernel(parts: &[(usize, &[u8])]) -> Vec<u8> {
        kernel_of(KERNEL_BYTES, parts)
    }

    fn kernel_of(length: usize, parts: &[(usize, &[u8])]) -> Vec<u8> {
        let code_length = u32::try_from((length - (SETUP_SECTORS + 1) * 512) / 16).unwrap();
        let mut bytes = vec![0u8; length];
        let header: [(usize, &[u8]); 5] = [
            (LAST_ENTRY_AT, &[0, 0xff, 0xff, 27, 1, 0]),
            (LAST_ENTRY_AT + 6, &code_length.to_le_bytes()),
            (LAST_ENTRY_AT + 12, &[0xff, 0xff]),
            (510, &[0x55, 0xaa]),
            (514, b"HdrS"),
        ];
        for (at, part) in header.iter().chain(parts) {
            bytes
                .get_mut(*at..*at + part.len())
                .unwrap()
                .copy_from_slice(part);
        }
        bytes
    }

    fn is_taken_for_a_kernel(bytes: Vec<u8>) -> bool {
        let disk = Object::held(bytes, WorkMeter::unlimited());
        let record = BootRecord::at_sector(&disk, 0).unwrap().unwrap();
        assert!(record.is_believed_on(disk.length()));
        record.is_code_of_a_linux_kernel_on(&disk).unwrap()
    }

    #[test]
    fn a_linux_kernels_header_is_no_partition_table() {
        assert!(is_taken_for_a_kernel(kernel(&[])));
    }

    fn is_named_as_a_boot_record(bytes: Vec<u8>) -> bool {
        let disk = Object::held(bytes, WorkMeter::unlimited());
        let named = tables_marked_and_not_left_by_a_switch(&disk, &[]).unwrap();
        named.contains(&PartitionTable::BootRecord)
    }

    #[test]
    fn a_kernel_too_short_for_the_partition_its_header_seems_to_list_is_not_named() {
        for length in [300 << 10, 1 << 20, 7 << 20, 32 << 20] {
            for before in [&[][..], SECTIONS_OF_A_PROGRAM] {
                let bytes = kernel_of(length, &[(ENTRIES_AT, before)]);
                assert!(!is_named_as_a_boot_record(bytes), "{length} {before:?}");
            }
        }
    }

    #[test]
    fn a_kernel_that_holds_most_of_the_partition_its_header_seems_to_list_is_taken_for_a_kernel() {
        let bytes = kernel_of(32 << 20, &[(ENTRIES_AT, SECTIONS_OF_A_PROGRAM)]);
        assert!(is_taken_for_a_kernel(bytes));
    }

    #[test]
    fn a_kernels_header_is_named_from_the_length_that_holds_the_whole_partition_it_lists() {
        let sections = &[(ENTRIES_AT, SECTIONS_OF_A_PROGRAM)];
        let holds_it_all = (FIRST_SECTOR_LISTED + SECTORS_LISTED) * 512;
        assert!(is_named_as_a_boot_record(kernel_of(holds_it_all, sections)));
        assert!(!is_named_as_a_boot_record(kernel_of(
            holds_it_all - 16,
            sections
        )));
    }

    #[test]
    fn a_kernels_header_that_lists_a_partition_on_the_disk_is_named_beside_entries_of_no_sectors() {
        assert!(is_named_as_a_boot_record(kernel(&[])));
        let bytes = kernel(&[(ENTRIES_AT, SECTIONS_OF_A_PROGRAM)]);
        assert!(is_named_as_a_boot_record(bytes));
    }

    #[test]
    fn an_entry_with_sectors_or_a_chain_before_a_kernels_header_is_named() {
        for at in (0..3).map(|entry| ENTRIES_AT + entry * ENTRY_BYTES) {
            for entry in [EIGHT_SECTORS_FROM_THE_SECOND, A_CHAIN_OF_NO_SECTORS] {
                let bytes = kernel_of(7 << 20, &[(at, entry)]);
                assert!(is_named_as_a_boot_record(bytes), "{at} {entry:?}");
            }
        }
    }

    #[test]
    fn a_kernels_header_with_its_mark_the_other_way_round_is_named() {
        let bytes = kernel_of(7 << 20, &[(510, &[0xaa, 0x55])]);
        assert!(is_named_as_a_boot_record(bytes));
    }

    #[test]
    fn a_kernels_header_lists_a_partition_where_a_disk_is_laid_out() {
        let code_length = (KERNEL_BYTES - (SETUP_SECTORS + 1) * 512) / 16;
        let at = (code_length >> 16) * 512;
        for (mark_at, mark) in [
            (510, [0x55, 0xaa].as_slice()),
            (65_600, b"_BHRfS_M"),
            (512, b"EFI PART"),
            (32_768, b"\x01CD001"),
            (32_768, b"\0NSR02"),
        ] {
            let bytes = kernel(&[(at + mark_at, mark)]);
            assert!(!is_taken_for_a_kernel(bytes), "{mark:?}");
        }
    }

    #[test]
    fn a_kernels_mark_hides_no_partition_its_header_would_not_state() {
        for at in (0..4).map(|entry| ENTRIES_AT + entry * ENTRY_BYTES) {
            let bytes = kernel(&[(at, EIGHT_SECTORS_FROM_THE_SECOND)]);
            assert!(!is_taken_for_a_kernel(bytes), "{at}");
        }
        for (field, other) in [(3, 200u8), (4, 0x83), (8, 1), (12, 0)] {
            let bytes = kernel(&[(LAST_ENTRY_AT + field, &[other])]);
            assert!(!is_taken_for_a_kernel(bytes), "{field}");
        }
    }
}
