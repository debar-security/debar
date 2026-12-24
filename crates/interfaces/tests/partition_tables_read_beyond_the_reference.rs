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

use debar_formats::{
    APPLE_PARTITION_MAPS, DISKS_OF_ANY_KIND, GUID_PARTITION_TABLES, MASTER_BOOT_RECORDS,
};
use numbered_disks::{guid_header_with, numbered, sectors_of, with_both_guid_headers};
use one_format_scans::{OneFormat, Scanned};
use partition_tables::{
    AppleRange, GuidDisk, PROTECTIVE, SECTOR, STATUS_AT, Slot, apple_disk, boot_record, crc32,
    disk_holding, slot, write_at,
};

const BOOT_RECORDS: OneFormat = OneFormat {
    modules: &[&MASTER_BOOT_RECORDS],
    for_any_kind: &[&DISKS_OF_ANY_KIND],
    typed_by: (510, &[0x55, 0xaa]),
};
const GUID_TABLES: OneFormat = OneFormat {
    modules: &[&GUID_PARTITION_TABLES],
    for_any_kind: &[&DISKS_OF_ANY_KIND],
    typed_by: (512, b"EFI PART"),
};
const APPLE_MAPS: OneFormat = OneFormat {
    modules: &[&APPLE_PARTITION_MAPS],
    for_any_kind: &[&DISKS_OF_ANY_KIND],
    typed_by: (512, b"PM\0\0"),
};
const DAMAGED: &str = "DamagedStructure";
const NOBODY: [String; 0] = [];
const NOTHING: Slot = slot(0, 0, 0);
const REFUSING_THE_BOOT_RECORD: Slot = Slot {
    status: 1,
    ..NOTHING
};

type SlotsAndWhatTheyList<'a> = (&'a str, &'a [Slot], &'a [Range<usize>]);

fn record_on_a_disk(slots: &[Slot], pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let table = boot_record(b"", slots);
    let mut all: Vec<(usize, &[u8])> = vec![(0, &table)];
    all.extend_from_slice(pieces);
    numbered(64, &all)
}

fn assert_objects(seen: &Scanned, disk: &[u8], listed: &[Range<usize>], case: &str) {
    let expected: Vec<_> = listed
        .iter()
        .map(|sectors| sectors_of(disk, sectors.clone()))
        .collect();
    let sizes = |objects: &[Vec<u8>]| objects.iter().map(Vec::len).collect::<Vec<_>>();
    assert!(
        seen.objects == expected,
        "{case}: {:?} instead of {:?}",
        sizes(&seen.objects),
        sizes(&expected)
    );
}

fn assert_each_is_an_object(seen: &Scanned, disk: &[u8], listed: &[Range<usize>], case: &str) {
    for sectors in listed {
        assert!(
            seen.objects.contains(&sectors_of(disk, sectors.clone())),
            "{case}: {sectors:?}"
        );
    }
}

#[test]
fn a_boot_record_is_read_in_full_as_each_of_its_entries_says() {
    let cases: [SlotsAndWhatTheyList; 3] = [
        (
            "an entry of no sectors reaches the end of the disk",
            &[slot(0x83, 40, 0), REFUSING_THE_BOOT_RECORD],
            &[40..64, 0..1, 1..40],
        ),
        (
            "a partition inside another leaves nothing of the outer one over",
            &[
                slot(0x83, 30, 20),
                slot(0x83, 34, 2),
                REFUSING_THE_BOOT_RECORD,
            ],
            &[30..50, 34..36, 0..1, 1..30, 50..64],
        ),
        (
            "an entry from the first sector on is read in small sectors only",
            &[slot(0x83, 8, 4), slot(0x83, 0, 1)],
            &[0..1, 8..12, 0..1, 1..8, 12..64],
        ),
    ];
    for (case, slots, listed) in cases {
        let disk = record_on_a_disk(slots, &[]);
        assert_objects(&BOOT_RECORDS.scanned(&disk), &disk, listed, case);
    }
}

#[test]
fn a_protective_entry_does_not_stop_the_others_being_read_in_larger_sectors() {
    let disk = record_on_a_disk(&[slot(0x83, 8, 4), slot(PROTECTIVE, 1, 63)], &[]);
    let seen = BOOT_RECORDS.scanned(&disk);
    assert_objects(
        &seen,
        &disk,
        &[0..1, 8..12, 1..64, 16..24, 32..48],
        "protective",
    );
    assert_eq!(seen.named(), [DAMAGED]);
}

#[test]
fn a_link_counted_from_the_start_of_the_disk_is_followed() {
    let first = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 20, 2)]);
    let second = boot_record(b"", &[slot(0x83, 1, 2)]);
    let disk = record_on_a_disk(&[slot(0x05, 10, 40)], &[(10, &first), (20, &second)]);
    let seen = BOOT_RECORDS.scanned(&disk);
    assert_objects(
        &seen,
        &disk,
        &[0..1, 11..13, 21..23, 1..10, 10..11, 13..20, 20..21, 23..64],
        "absolute link",
    );
    assert_eq!(seen.named(), NOBODY);
}

fn guid_disk_of(ranges: &[(u64, u64)]) -> Vec<u8> {
    let filled = numbered(80, &[]);
    let pieces: Vec<(usize, &[u8])> = (34..46)
        .map(|sector| (sector, &filled[sector * SECTOR..(sector + 1) * SECTOR]))
        .collect();
    GuidDisk::of(512, 80, ranges).written(&pieces)
}

#[test]
fn what_a_chain_of_boot_records_cannot_say_is_named() {
    let link = |to| slot(0x05, to, 2);
    let listing = boot_record(b"", &[slot(0x83, 1, 2)]);
    let linking_once = boot_record(b"", &[slot(0x83, 1, 2), link(10)]);
    let linking_twice = boot_record(b"", &[slot(0x83, 1, 2), link(10), link(10)]);
    let chain_at_ten: &[Slot] = &[slot(0x05, 10, 40)];
    let blank = [0u8; SECTOR];
    let cases: [(&str, Vec<u8>, &[&str]); 6] = [
        (
            "a blank first record",
            record_on_a_disk(chain_at_ten, &[(10, &blank)]),
            &[],
        ),
        (
            "an unmarked first record with content",
            record_on_a_disk(chain_at_ten, &[]),
            &[DAMAGED],
        ),
        (
            "a chain outside the disk",
            record_on_a_disk(&[slot(0x83, 2, 2), slot(0x05, 1000, 4)], &[]),
            &[DAMAGED],
        ),
        (
            "one link in a record",
            record_on_a_disk(chain_at_ten, &[(10, &linking_once), (20, &listing)]),
            &[],
        ),
        (
            "two links in a record",
            record_on_a_disk(chain_at_ten, &[(10, &linking_twice), (20, &listing)]),
            &[DAMAGED],
        ),
        (
            "a blank record only where sectors are larger",
            record_on_a_disk(&[slot(0x05, 8, 4)], &[(16, &blank)]),
            &[DAMAGED],
        ),
    ];
    for (case, disk, named) in cases {
        assert_eq!(BOOT_RECORDS.scanned(&disk).named(), named, "{case}");
    }
}

#[test]
fn a_guid_table_that_cannot_be_as_it_says_is_named() {
    let whole = guid_disk_of(&[(36, 37), (40, 42)]);
    let cases: [(&str, Vec<u8>, &[&str]); 4] = [
        ("unchanged", whole.clone(), &[]),
        (
            "a range that ends before it starts",
            guid_disk_of(&[(36, 37), (42, 40)]),
            &[DAMAGED],
        ),
        (
            "a size no header has",
            with_both_guid_headers(&whole, 12, &[40]),
            &[DAMAGED],
        ),
        (
            "a place of its own it is not at",
            with_both_guid_headers(&whole, 24, &[5]),
            &[DAMAGED],
        ),
    ];
    for (case, disk, named) in cases {
        assert_eq!(GUID_TABLES.scanned(&disk).named(), named, "{case}");
    }
}

#[test]
fn a_guid_table_with_entries_of_a_size_that_is_not_read_is_read_as_of_the_usual_size() {
    let whole = guid_disk_of(&[(36, 37), (40, 42)]);
    let disk = with_both_guid_headers(&whole, 84, &64u32.to_le_bytes());
    let seen = GUID_TABLES.scanned(&disk);
    assert_each_is_an_object(&seen, &disk, &[36..38, 40..43], "entry size 64");
    assert_eq!(seen.named(), [DAMAGED]);
}

#[test]
fn a_third_guid_header_where_another_one_points_is_read() {
    for pointing in [1usize, 199] {
        let filled = numbered(200, &[]);
        let mut disk = GuidDisk::of(512, 200, &[(36, 37)]).written(&[(140, &filled[..2 * SECTOR])]);
        let mut table = vec![0u8; 128 * 128];
        write_at(&mut table, 0, &[0xa2; 32]);
        write_at(&mut table, 32, &140u64.to_le_bytes());
        write_at(&mut table, 40, &141u64.to_le_bytes());
        write_at(&mut disk, 100 * SECTOR, &table);
        let primary = disk[SECTOR..2 * SECTOR].to_vec();
        write_at(&mut disk, 90 * SECTOR, &primary);
        guid_header_with(&mut disk, 90, 24, &90u64.to_le_bytes());
        guid_header_with(&mut disk, 90, 72, &100u64.to_le_bytes());
        guid_header_with(&mut disk, 90, 88, &crc32(&table).to_le_bytes());
        guid_header_with(&mut disk, pointing, 32, &90u64.to_le_bytes());
        let seen = GUID_TABLES.scanned(&disk);
        assert_each_is_an_object(
            &seen,
            &disk,
            &[36..38, 140..142],
            &format!("from {pointing}"),
        );
    }
}

fn hfs_range(first: u32, blocks: u32) -> AppleRange {
    AppleRange {
        name: b"part",
        holds: b"Apple_HFS",
        first,
        blocks,
    }
}

fn filled_behind_the_map(mut disk: Vec<u8>, map_ends_at: usize) -> Vec<u8> {
    let sectors = disk.len() / SECTOR;
    let filled = numbered(sectors, &[]);
    let from = map_ends_at * SECTOR;
    disk[from..].copy_from_slice(&filled[from..]);
    disk
}

#[test]
fn an_entry_of_an_apple_map_that_two_block_sizes_share_is_read_in_each_way() {
    let ranges = [hfs_range(40, 2), hfs_range(44, 2), hfs_range(8, 2)];
    let disk = filled_behind_the_map(apple_disk(2048, 256, &ranges, &[]), 5);
    let seen = APPLE_MAPS.scanned(&disk);
    assert_each_is_an_object(&seen, &disk, &[8..10, 8..16, 32..40], "shared entry");
}

#[test]
fn an_apple_map_is_read_as_far_as_the_largest_count_in_its_entries() {
    let ranges = [hfs_range(8, 2), hfs_range(12, 3)];
    let mut disk = filled_behind_the_map(apple_disk(512, 64, &ranges, &[]), 4);
    write_at(&mut disk, SECTOR + 4, &2u32.to_be_bytes());
    write_at(&mut disk, 2 * SECTOR + 4, &4u32.to_be_bytes());
    write_at(&mut disk, 3 * SECTOR, b"XX");
    let seen = APPLE_MAPS.scanned(&disk);
    assert_each_is_an_object(&seen, &disk, &[8..10, 12..15], "larger count");
}

#[test]
fn what_only_looks_like_a_boot_record_is_not_read_as_one() {
    let kind_nothing = |status, first| Slot {
        status,
        ..slot(0, first, 0)
    };
    let refused_but_believed: &[Slot] = &[slot(0x83, 40, 2), REFUSING_THE_BOOT_RECORD];
    let believed = record_on_a_disk(refused_but_believed, &[]);
    assert_objects(
        &BOOT_RECORDS.scanned(&believed),
        &believed,
        &[40..42, 0..1, 1..40, 42..64],
        "believed",
    );
    let beside = |at: usize, mark: &[u8]| {
        let mut disk = believed.clone();
        write_at(&mut disk, at, mark);
        disk
    };
    for (case, disk) in [
        (
            "an entry of no kind and no sectors among unknown statuses",
            record_on_a_disk(&[kind_nothing(1, 4)], &[]),
        ),
        (
            "an entry of no kind that starts outside the disk",
            record_on_a_disk(&[kind_nothing(0, 1000)], &[]),
        ),
        (
            "an entry that starts at the first sector and ends outside",
            record_on_a_disk(&[slot(0x83, 0, 1000)], &[]),
        ),
        ("an exFAT volume", beside(3, b"EXFAT   ")),
        ("an NTFS volume", beside(3, b"NTFS    ")),
        ("a FAT volume", beside(54, b"FAT16   ")),
    ] {
        let seen = BOOT_RECORDS.scanned(&disk);
        assert_objects(&seen, &disk, &[], case);
        assert!(!seen.named().contains(&DAMAGED.to_owned()), "{case}");
    }
}

#[test]
fn a_disk_read_in_full_by_one_table_is_not_read_in_full_again_by_the_next() {
    let range = |first, blocks| AppleRange {
        name: b"part",
        holds: b"Apple_HFS",
        first,
        blocks,
    };
    let filled = numbered(24, &[]);
    let mut disk = apple_disk(
        512,
        24,
        &[range(8, 2), range(12, 3)],
        &[
            (8, &filled[..1024]),
            (12, &filled[1024..2560]),
            (20, &filled[2560..3584]),
        ],
    );
    let record = boot_record(b"", &[slot(0x83, 8, 2)]);
    write_at(&mut disk, STATUS_AT, &record[STATUS_AT..]);
    let seen = BOOT_RECORDS.scanned_also_retyped_by(&disk, &APPLE_PARTITION_MAPS, (512, b"PM"));
    let both_tables_list = [8..10, 12..15];
    for sectors in both_tables_list {
        let times = seen.times_holding(&sectors_of(&disk, sectors.clone()));
        assert_eq!(times, 2, "{sectors:?}");
    }
    assert_eq!(seen.objects.len(), 11);
}

#[test]
fn bytes_beside_the_partitions_are_scanned_from_behind_their_sectors_of_zeros_too() {
    let hidden = numbered(1, &[]);
    let record = boot_record(b"", &[slot(0x83, 20, 2)]);
    for into_its_sector in [0, 40, 448] {
        let mut disk = disk_holding(24, &[(0, &record), (20, &hidden)]);
        write_at(&mut disk, 13 * SECTOR + into_its_sector, &hidden);
        let seen = BOOT_RECORDS.scanned(&disk);
        for sectors in [1..20, 13..20] {
            let times = seen.times_holding(&sectors_of(&disk, sectors.clone()));
            assert_eq!(times, 1, "{into_its_sector}: {sectors:?}");
        }
        assert_eq!(seen.objects.len(), 4, "{into_its_sector}");
        assert_eq!(seen.named(), Vec::<String>::new(), "{into_its_sector}");
    }

    let mut behind_another_byte = disk_holding(24, &[(0, &record), (20, &hidden)]);
    write_at(&mut behind_another_byte, SECTOR, &[0xff; 12 * SECTOR]);
    write_at(&mut behind_another_byte, 13 * SECTOR, &hidden);
    let seen = BOOT_RECORDS.scanned(&behind_another_byte);
    assert_eq!(seen.objects.len(), 3);
    assert_eq!(
        seen.times_holding(&sectors_of(&behind_another_byte, 1..20)),
        1
    );
}

#[test]
fn a_comparison_report_names_no_partition_it_left_as_the_reference_does() {
    let record = boot_record(b"", &[slot(0x83, 2, 2)]);
    let disk = disk_holding(64, &[(0, &record), (2, &numbered(2, &[]))]);
    let seen = BOOT_RECORDS.compared(&disk);
    assert_eq!(seen.named(), Vec::<String>::new());
    assert_eq!(seen.objects.len(), 2);
}
