#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/numbered_disks.rs"]
#[allow(dead_code)]
mod numbered_disks;
#[path = "modules/one_format_scans.rs"]
#[allow(dead_code)]
mod one_format_scans;
#[path = "../../../acceptance/src/partition_tables.rs"]
#[allow(dead_code)]
mod partition_tables;

use std::ops::Range;

use debar_formats::{APPLE_PARTITION_MAPS, GUID_PARTITION_TABLES, MASTER_BOOT_RECORDS};
use numbered_disks::{numbered, sectors_of, with_both_guid_headers};
use one_format_scans::OneFormat;
use partition_tables::{AppleRange, GuidDisk, PROTECTIVE, Slot, apple_disk, boot_record, slot};

const BOOT_RECORDS: OneFormat = OneFormat {
    modules: &[&MASTER_BOOT_RECORDS],
    for_any_kind: &[],
    typed_by: (510, &[0x55, 0xaa]),
};
const TYPED_WITHOUT_THE_MARK: OneFormat = OneFormat {
    modules: &[&MASTER_BOOT_RECORDS],
    for_any_kind: &[],
    typed_by: (100, b"typed here"),
};
const GUID_TABLES: OneFormat = OneFormat {
    modules: &[&GUID_PARTITION_TABLES],
    for_any_kind: &[],
    typed_by: (512, b"EFI PART"),
};
const APPLE_MAPS: OneFormat = OneFormat {
    modules: &[&APPLE_PARTITION_MAPS],
    for_any_kind: &[],
    typed_by: (512, b"PM\0\0"),
};
const NOTHING: Slot = slot(0, 0, 0);
const BOOT_SECTOR: Range<usize> = 0..1;

type SlotsAndWhatTheyList<'a> = (&'a str, &'a [Slot], &'a [Range<usize>]);
type RangesAndWhatTheyList<'a> = (&'a str, u16, [AppleRange; 3], &'a [Range<usize>]);

fn compared_objects_are(opened_as: &OneFormat, disk: &[u8], listed: &[Range<usize>], case: &str) {
    let expected: Vec<_> = listed
        .iter()
        .map(|sectors| sectors_of(disk, sectors.clone()))
        .collect();
    let seen = opened_as.compared(disk);
    let sizes = |objects: &[Vec<u8>]| objects.iter().map(Vec::len).collect::<Vec<_>>();
    assert!(
        seen.objects == expected,
        "{case}: {:?} instead of {:?}",
        sizes(&seen.objects),
        sizes(&expected)
    );
}

fn extended_then_primary(record: &[Slot], behind: &[Slot]) -> Vec<u8> {
    numbered(
        64,
        &[
            (
                0,
                &boot_record(b"", &[slot(0x05, 10, 20), slot(0x83, 40, 2)]),
            ),
            (10, &boot_record(b"", record)),
            (14, &boot_record(b"", behind)),
        ],
    )
}

#[test]
fn a_chained_record_lists_its_partitions_and_says_whether_the_walk_goes_on() {
    let unused_with_an_unknown_status = Slot {
        status: 1,
        ..NOTHING
    };
    let cases: [SlotsAndWhatTheyList; 5] = [
        (
            "one partition",
            &[slot(0x83, 1, 2)],
            &[BOOT_SECTOR, 11..13, 40..42],
        ),
        (
            "a third slot that says nothing but has an unknown status",
            &[slot(0x83, 1, 2), NOTHING, unused_with_an_unknown_status],
            &[BOOT_SECTOR, 11..13, 40..42],
        ),
        (
            "a third slot that is used ends the walk",
            &[slot(0x83, 1, 2), NOTHING, slot(0x83, 3, 1)],
            &[BOOT_SECTOR, 11..13],
        ),
        (
            "a second link ends the walk",
            &[slot(0x05, 4, 4), slot(0x05, 4, 4)],
            &[BOOT_SECTOR],
        ),
        (
            "a partition past the extended one ends the walk",
            &[slot(0x83, 1, 24)],
            &[BOOT_SECTOR],
        ),
    ];
    for (case, record, listed) in cases {
        let disk = extended_then_primary(record, &[slot(0x83, 1, 1)]);
        compared_objects_are(&BOOT_RECORDS, &disk, listed, case);
    }
}

#[test]
fn a_chain_of_fifty_records_ends_the_walk_before_the_next_primary_entry() {
    let records: Vec<_> = (0u32..55)
        .map(|number| boot_record(b"", &[slot(0x83, 1, 1), slot(0x05, 2 * number + 2, 2)]))
        .collect();
    let table = boot_record(b"", &[slot(0x05, 10, 120), slot(0x83, 140, 2)]);
    let mut pieces: Vec<(usize, &[u8])> = vec![(0, &table)];
    pieces.extend(
        records
            .iter()
            .enumerate()
            .map(|(number, record)| (10 + 2 * number, record.as_slice())),
    );
    let disk = numbered(160, &pieces);
    let mut listed = vec![BOOT_SECTOR];
    listed.extend((0..50).map(|number| 11 + 2 * number..12 + 2 * number));
    compared_objects_are(&BOOT_RECORDS, &disk, &listed, "fifty records");
}

#[test]
fn the_entries_of_a_boot_record_are_listed_as_they_are_written() {
    let cases: [SlotsAndWhatTheyList; 3] = [
        (
            "an entry of no sectors reaches the end of the disk",
            &[slot(0x83, 4, 0)],
            &[BOOT_SECTOR, 4..64],
        ),
        (
            "a protective entry behind the first one is an ordinary one",
            &[slot(0x83, 2, 2), slot(PROTECTIVE, 20, 2)],
            &[BOOT_SECTOR, 2..4, 20..22],
        ),
        (
            "an entry that is the whole disk is listed",
            &[slot(0x83, 0, 64)],
            &[BOOT_SECTOR, 0..64],
        ),
    ];
    for (case, slots, listed) in cases {
        let disk = numbered(64, &[(0, &boot_record(b"", slots))]);
        compared_objects_are(&BOOT_RECORDS, &disk, listed, case);
    }
}

#[test]
fn a_boot_record_the_reference_refuses_lists_nothing() {
    let mut boot_code = vec![0u8; 100];
    boot_code.extend_from_slice(b"typed here");
    let record = boot_record(&boot_code, &[slot(0x83, 2, 2)]);
    let mut odd_length = numbered(64, &[(0, &record)]);
    odd_length.extend_from_slice(&[b'x'; 100]);
    compared_objects_are(&BOOT_RECORDS, &odd_length, &[], "a part of a sector");
    let mut unmarked = numbered(64, &[(0, &record)]);
    unmarked[510] = 0;
    compared_objects_are(&TYPED_WITHOUT_THE_MARK, &unmarked, &[], "no mark");
    let marked = numbered(64, &[(0, &record)]);
    compared_objects_are(
        &TYPED_WITHOUT_THE_MARK,
        &marked,
        &[BOOT_SECTOR, 2..4],
        "marked",
    );
}

#[test]
fn an_apple_map_lists_the_ranges_it_holds_in_its_own_units() {
    let range = |holds: &'static [u8], first, blocks| AppleRange {
        name: b"part",
        holds,
        first,
        blocks,
    };
    let cases: [RangesAndWhatTheyList; 3] = [
        (
            "a range past the end of the disk is passed over",
            512,
            [
                range(b"Apple_HFS", 8, 2),
                range(b"Apple_HFS", 60, 10),
                range(b"Apple_HFS", 12, 3),
            ],
            &[8..10, 12..15],
        ),
        (
            "a range from the first block is passed over",
            512,
            [
                range(b"Apple_HFS", 0, 2),
                range(b"Apple_HFS", 8, 2),
                range(b"Apple_HFS", 12, 3),
            ],
            &[8..10, 12..15],
        ),
        (
            "a driver in every fourth entry is counted in large blocks",
            2048,
            [
                range(b"Apple_HFS", 8, 2),
                range(b"Apple_HFS", 12, 2),
                range(b"Apple_Driver43", 20, 3),
            ],
            &[8..10, 12..14, 20..32],
        ),
    ];
    for (case, block_size, ranges, listed) in cases {
        let mut disk = apple_disk(block_size, 64, &ranges, &[]);
        let filled = numbered(64, &[]);
        for sector in 5..64 {
            let at = sector * partition_tables::SECTOR..(sector + 1) * partition_tables::SECTOR;
            disk[at.clone()].copy_from_slice(&filled[at]);
        }
        compared_objects_are(&APPLE_MAPS, &disk, listed, case);
    }
}

fn guid_disk_listing(ranges: &[(u64, u64)]) -> Vec<u8> {
    let disk = GuidDisk::of(512, 80, ranges);
    let filled = numbered(80, &[]);
    let pieces: Vec<(usize, &[u8])> = (34..46)
        .map(|sector| (sector, &filled[sector * 512..(sector + 1) * 512]))
        .collect();
    disk.written(&pieces)
}

#[test]
fn a_guid_table_lists_only_what_lies_between_its_usable_sectors() {
    let disk = guid_disk_listing(&[(20, 21), (36, 37), (60, 61), (40, 42)]);
    compared_objects_are(&GUID_TABLES, &disk, &[36..38, 40..43], "usable");
}

#[test]
fn a_guid_header_the_reference_refuses_lists_nothing() {
    let whole = guid_disk_listing(&[(36, 37), (40, 42)]);
    compared_objects_are(&GUID_TABLES, &whole, &[36..38, 40..43], "unchanged");
    let cases: [(&str, usize, &[u8]); 5] = [
        ("reserved bytes that are used", 20, &[1]),
        ("a place of its own it is not at", 24, &[5]),
        ("a last usable sector at the end of the disk", 48, &[79]),
        ("another checksum of its table", 88, &[1, 2, 3, 4]),
        ("a size it cannot have", 12, &[40]),
    ];
    for (case, field, value) in cases {
        let disk = with_both_guid_headers(&whole, field, value);
        compared_objects_are(&GUID_TABLES, &disk, &[], case);
    }
    let mut odd_length = whole;
    odd_length.extend_from_slice(&[b'x'; 100]);
    compared_objects_are(&GUID_TABLES, &odd_length, &[], "a part of a sector");
}
