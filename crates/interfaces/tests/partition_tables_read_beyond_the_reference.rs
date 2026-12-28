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
    APPLE_PARTITION_MAPS, DISKS_OF_ANY_KIND, FormatModule, GUID_PARTITION_TABLES,
    MASTER_BOOT_RECORDS, WINDOWS_EXECUTABLE_SECTIONS,
};
use debar_image::ObjectKind;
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

type OtherModule = (&'static dyn FormatModule, (u32, &'static [u8]));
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
            "an entry from the first sector on says nothing of the size of a sector",
            &[slot(0x83, 8, 4), slot(0x83, 0, 1)],
            &[0..1, 8..12, 0..1, 0..2, 0..4, 16..24, 32..48, 1..8, 12..64],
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
        &[
            0..1,
            11..13,
            21..23,
            22..26,
            1..10,
            10..11,
            13..20,
            20..21,
            23..64,
        ],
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

#[test]
fn a_partition_of_an_unknown_status_is_read_as_far_as_it_lies_on_the_disk() {
    const MARK_OF_A_KERNEL_AT: usize = 0x202;
    let odd = |first, sectors| Slot {
        status: 3,
        ..slot(0x83, first, sectors)
    };
    for (case, slots, mark, listed, named) in [
        (
            "on the disk",
            odd(40, 2),
            &b""[..],
            &[40..42, 1..40, 42..64][..],
            &[][..],
        ),
        ("cut", odd(14, 65_535), b"", &[14..64, 1..14], &[DAMAGED]),
        ("a kernel", odd(14, 65_535), b"HdrS", &[14..64, 1..14], &[]),
        (
            "a kernel's mark alone",
            slot(0x83, 14, 65_535),
            b"HdrS",
            &[14..64, 1..14],
            &[DAMAGED],
        ),
    ] {
        let mut disk = record_on_a_disk(&[NOTHING, NOTHING, NOTHING, slots], &[]);
        write_at(&mut disk, MARK_OF_A_KERNEL_AT, mark);
        let seen = BOOT_RECORDS.scanned(&disk);
        assert_each_is_an_object(&seen, &disk, listed, case);
        assert_eq!(seen.named(), named, "{case}");
    }
}

#[test]
fn a_gap_within_a_partition_that_starts_with_the_disk_is_scanned() {
    for sectors in [50, 64] {
        let disk = record_on_a_disk(
            &[
                slot(0x83, 0, sectors),
                slot(0x83, 40, 2),
                REFUSING_THE_BOOT_RECORD,
            ],
            &[],
        );
        let seen = BOOT_RECORDS.scanned(&disk);
        assert_each_is_an_object(&seen, &disk, &[40..42, 1..40, 42..64], "gaps");
        let mut optical = numbered(80, &[(0, &disk[..SECTOR])]);
        write_at(&mut optical, 0x8001, b"CD001");
        let seen = BOOT_RECORDS.scanned(&optical);
        assert_eq!(seen.times_holding(&sectors_of(&optical, 1..40)), 0);
    }
}

#[test]
fn a_disk_that_is_the_whole_of_a_partition_is_read_as_its_own_kind_reads_it() {
    let finished_with = |slots: &[Slot]| {
        let mut inner = record_on_a_disk(slots, &[]);
        inner[..one_format_scans::MARK.len()].copy_from_slice(&one_format_scans::MARK);
        write_at(&mut inner, 54, b"FAT16   ");
        let sectors = u32::try_from(inner.len() / SECTOR).unwrap();
        let mut disk = record_on_a_disk(&[slot(0x83, 8, sectors)], &[]);
        disk.truncate(8 * SECTOR);
        disk.extend(inner);
        BOOT_RECORDS.scanned(&disk).finished
    };
    assert!(finished_with(&[slot(0x83, 20, 2)]) > finished_with(&[NOTHING]));
}

#[test]
fn the_table_of_a_disk_is_not_read_again_in_a_partition_that_starts_with_it() {
    let disk = record_on_a_disk(
        &[
            slot(0x83, 0, 40),
            slot(0x83, 50, 2),
            REFUSING_THE_BOOT_RECORD,
        ],
        &[],
    );
    let seen = BOOT_RECORDS.scanned(&disk);
    assert_objects(
        &seen,
        &disk,
        &[0..40, 50..52, 40..50, 52..64],
        "from the first sector",
    );
    assert_eq!(seen.named(), NOBODY);
}

#[test]
fn a_sound_partition_is_read_whatever_an_unused_entry_beside_it_says() {
    const FAR: u32 = 0xc800_0080;
    let sound = slot(0x83, 40, 2);
    let is_read = std::slice::from_ref(&(40..42));
    for (status, first, sectors) in [
        (0, FAR, 0),
        (0, FAR, 5),
        (0, 1, u32::MAX),
        (0, 0, 7),
        (1, 0, 0),
        (1, FAR, 0),
        (1, FAR, 5),
        (0x55, u32::MAX, u32::MAX),
    ] {
        let unused = Slot {
            status,
            ..slot(0, first, sectors)
        };
        for slots in [
            [sound, unused, NOTHING, NOTHING],
            [unused, sound, NOTHING, NOTHING],
            [unused, unused, unused, sound],
        ] {
            for (at, mark) in [(0, &b""[..]), (0, b"MZ"), (0x202, b"HdrS")] {
                let mut disk = record_on_a_disk(&slots, &[]);
                write_at(&mut disk, at, mark);
                let scans = if mark == b"MZ" {
                    let program = (0, b"MZ".as_slice());
                    let sections = &WINDOWS_EXECUTABLE_SECTIONS;
                    vec![
                        BOOT_RECORDS.scanned_also_retyped_by(&disk, sections, program),
                        BOOT_RECORDS.scanned_typed_as(ObjectKind::WindowsExecutable, &disk),
                    ]
                } else {
                    vec![BOOT_RECORDS.scanned(&disk)]
                };
                let case = format!("{unused:?} in {slots:?}, {mark:?}");
                for seen in scans {
                    assert_each_is_an_object(&seen, &disk, is_read, &case);
                }
            }
        }
    }
}

#[test]
fn a_partition_is_read_in_larger_sectors_whatever_the_unused_entries_say() {
    let used = slot(0x83, 2, 2);
    let in_large_sectors = 16..32;
    for (case, other) in [
        ("an entry of no kind outside the disk", slot(0, 9_000, 4)),
        ("an entry from the first sector on", slot(0x83, 0, 4)),
        ("an entry of no kind on the disk", slot(0, 9, 4)),
        ("a last partition cut short", slot(0x83, 5, 4)),
    ] {
        let disk = record_on_a_disk(&[used, other], &[]);
        let seen = BOOT_RECORDS.scanned(&disk);
        assert_each_is_an_object(&seen, &disk, std::slice::from_ref(&in_large_sectors), case);
    }
}

#[test]
fn a_partition_cut_short_in_larger_sectors_is_no_whole_reading() {
    let whole_in_none = [slot(0x83, 2, 2), slot(0x83, 5, 4), slot(0, 9_000, 4)];
    let seen = BOOT_RECORDS.scanned(&record_on_a_disk(&whole_in_none, &[]));
    assert_eq!(seen.named(), NOBODY, "whole in small sectors");
    let cut_in_both = [slot(0x83, 2, 2), slot(0x83, 7, 60)];
    let seen = BOOT_RECORDS.scanned(&record_on_a_disk(&cut_in_both, &[]));
    assert_eq!(seen.named(), [DAMAGED], "cut in every size of sector");
}

#[test]
fn a_disk_with_no_partition_on_it_in_larger_sectors_is_read_in_small_ones_only() {
    let disk = record_on_a_disk(&[slot(0x83, 40, 4), slot(0, 50, 9)], &[]);
    let seen = BOOT_RECORDS.scanned(&disk);
    let in_small_sectors = 40..44;
    assert_each_is_an_object(
        &seen,
        &disk,
        std::slice::from_ref(&in_small_sectors),
        "in small sectors",
    );
    assert_eq!(seen.named(), NOBODY);
}

#[test]
fn a_disk_its_partitions_fill_is_read_in_small_sectors_only() {
    let disk = record_on_a_disk(
        &[
            slot(0x83, 2, 6),
            slot(0x83, 8, 56),
            REFUSING_THE_BOOT_RECORD,
        ],
        &[],
    );
    let seen = BOOT_RECORDS.scanned(&disk);
    assert_objects(&seen, &disk, &[2..8, 8..64, 0..1, 1..2], "a full disk");
}

#[test]
fn an_entry_that_stands_for_a_guid_table_is_read_where_it_says_something_else_too() {
    for (case, holds) in [("protective", PROTECTIVE), ("hybrid", 0xed)] {
        let mut whole = GuidDisk::of(512, 80, &[(34, 36)]);
        whole.boot_record = boot_record(b"", &[slot(holds, 40, 2)]);
        let filled = numbered(80, &[]);
        let disk = whole.written(&[(40, &filled[40 * SECTOR..42 * SECTOR])]);
        let seen = GUID_TABLES.scanned(&disk);
        assert_each_is_an_object(&seen, &disk, std::slice::from_ref(&(40..42)), case);
        assert_eq!(seen.named(), NOBODY, "{case}");
    }
}

#[test]
fn a_second_guid_header_alone_opens_a_disk_with_bytes_behind_its_last_sector() {
    const ANY: OneFormat = OneFormat {
        modules: &[&MASTER_BOOT_RECORDS],
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (0, b"MARK"),
    };
    for sector_size in [512, 4096] {
        let filled = numbered(64, &[]);
        let mut whole = GuidDisk::of(sector_size, 80, &[(34, 36)]);
        whole.boot_record = vec![0; SECTOR];
        let mut disk = whole.written(&[(34, &filled[..sector_size])]);
        disk[sector_size..2 * sector_size].fill(0);
        write_at(&mut disk, 0, b"MARK");
        disk.extend([7; 100]);
        let seen = ANY.scanned(&disk);
        let partition = &disk[34 * sector_size..37 * sector_size];
        assert!(
            seen.objects.iter().any(|object| object == partition),
            "{sector_size}"
        );
    }
}

#[test]
fn content_before_the_entries_of_an_unmarked_chained_record_is_named() {
    for at in [0, 200, 445] {
        let mut record = [0u8; SECTOR];
        record[at] = b'x';
        let disk = record_on_a_disk(&[slot(0x05, 10, 40)], &[(10, &record)]);
        assert_eq!(BOOT_RECORDS.scanned(&disk).named(), [DAMAGED], "{at}");
    }
}

#[test]
fn a_volume_that_starts_with_a_boot_record_is_named_whatever_the_file_is_typed_as() {
    const TYPED_AS_ANOTHER_KIND: OneFormat = OneFormat {
        modules: &[&GUID_PARTITION_TABLES],
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (0, b"G"),
    };
    for (at, mark, volume) in [
        (3, b"EXFAT   ", "exfat-volume"),
        (3, b"NTFS    ", "ntfs-volume"),
        (54, b"FAT16   ", "fat-volume"),
        (82, b"FAT32   ", "fat-volume"),
    ] {
        let mut disk = record_on_a_disk(&[slot(0x83, 40, 2), REFUSING_THE_BOOT_RECORD], &[]);
        write_at(&mut disk, 0, b"G");
        write_at(&mut disk, at, mark);
        let named = [format!("Content({volume:?})")];
        assert_eq!(TYPED_AS_ANOTHER_KIND.scanned(&disk).named(), named);
        assert_eq!(TYPED_AS_ANOTHER_KIND.compared(&disk).named(), NOBODY);
    }
}

fn a_volume_that_starts_with(slots: &[Slot], mark: &[u8]) -> Vec<String> {
    let mut volume = record_on_a_disk(slots, &[]);
    write_at(&mut volume, 54, mark);
    let seen = BOOT_RECORDS.scanned(&volume);
    let of_the_file = seen
        .report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what));
    of_the_file
        .filter(|named| named.starts_with("Content("))
        .collect()
}

#[test]
fn a_fat_volume_whose_boot_sector_lists_only_the_volume_itself_holds_no_table() {
    const FAT: &str = "Content(\"fat-volume\")";
    const TABLE: &str = "Content(\"mbr-partition-table\")";
    let active = |holds, first| Slot {
        status: 0x80,
        ..slot(holds, first, 64)
    };
    let of_the_volume = active(0x04, 0);
    for slots in [&[of_the_volume][..], &[NOTHING, of_the_volume]] {
        assert_eq!(a_volume_that_starts_with(slots, b"FAT12   "), [FAT]);
        assert_eq!(a_volume_that_starts_with(slots, b"        "), [TABLE]);
    }
    for beside_it in [
        slot(0x83, 40, 2),
        slot(0x83, 0x2800_0000, 2),
        slot(0, 40, 0),
        slot(0x05, 0, 64),
        slot(0x0f, 0, 64),
        slot(0x85, 0, 64),
        slot(PROTECTIVE, 0, 64),
        slot(0xed, 0, 64),
    ] {
        let slots = [of_the_volume, beside_it];
        assert_eq!(
            a_volume_that_starts_with(&slots, b"FAT12   "),
            [FAT, TABLE],
            "{beside_it:?}"
        );
    }
}

fn nested_disks(levels: usize) -> Vec<u8> {
    let mut disk = numbered(4, &[]);
    for _ in 0..levels {
        let sectors = disk.len() / SECTOR;
        let table = boot_record(b"", &[slot(0x83, 2, u32::try_from(sectors).unwrap())]);
        disk = numbered(sectors + 4, &[(0, &table), (2, &disk)]);
    }
    disk
}

#[test]
fn a_disk_in_a_partition_is_opened_once() {
    let opened = |levels| BOOT_RECORDS.scanned(&nested_disks(levels)).finished;
    let for_a_level = opened(3) - opened(2);
    assert_eq!(opened(8) - opened(7), for_a_level);
}

#[test]
fn a_range_that_stands_for_a_guid_table_ends_where_the_table_starts() {
    let mut whole = GuidDisk::of(512, 80, &[(34, 36)]);
    whole.boot_record = boot_record(b"", &[slot(PROTECTIVE, 1, 33), slot(PROTECTIVE, 40, 40)]);
    let filled = numbered(80, &[]);
    let disk = whole.written(&[(38, &filled[38 * SECTOR..46 * SECTOR])]);
    let seen = GUID_TABLES.scanned(&disk);
    assert_each_is_an_object(
        &seen,
        &disk,
        std::slice::from_ref(&(40..47)),
        "before the second table",
    );
    assert_eq!(seen.named(), NOBODY);
}

#[test]
fn a_partition_cut_short_in_larger_sectors_ends_where_a_guid_table_starts() {
    for sectors in [5, 7] {
        let mut whole = GuidDisk::of(512, 80, &[(34, 36)]);
        whole.boot_record = boot_record(b"", &[slot(0x83, 5, sectors), slot(PROTECTIVE, 1, 79)]);
        let filled = numbered(80, &[]);
        let disk = whole.written(&[(36, &filled[36 * SECTOR..46 * SECTOR])]);
        let seen = GUID_TABLES.scanned(&disk);
        assert_each_is_an_object(
            &seen,
            &disk,
            std::slice::from_ref(&(40..47)),
            "read in the largest sectors",
        );
        assert_eq!(seen.named(), NOBODY);
    }
}

#[test]
fn a_second_guid_table_at_the_end_of_a_partition_that_starts_with_the_disk_is_read() {
    let filled = numbered(100, &[]);
    let inner = GuidDisk::of(512, 80, &[(40, 41)]).written(&[(40, &filled[..2 * SECTOR])]);
    let table = boot_record(
        b"",
        &[
            slot(0x83, 0, 80),
            slot(0x83, 90, 2),
            REFUSING_THE_BOOT_RECORD,
        ],
    );
    let mut disk = [inner, filled[80 * SECTOR..].to_vec()].concat();
    write_at(&mut disk, 0, &table);
    disk[SECTOR..2 * SECTOR].fill(0);
    let table_starts_at = 47 * SECTOR;
    let with_a_partition = BOOT_RECORDS.scanned(&disk).finished;
    disk[table_starts_at..table_starts_at + 128].fill(0);
    assert!(BOOT_RECORDS.scanned(&disk).finished < with_a_partition);
}

#[test]
fn a_gap_whose_bytes_change_only_between_two_pieces_read_is_scanned() {
    let table = boot_record(b"", &[slot(0x83, 40, 2), REFUSING_THE_BOOT_RECORD]);
    let mut disk = vec![b'a'; 64 * SECTOR];
    disk[SECTOR + 4096..40 * SECTOR].fill(b'b');
    write_at(&mut disk, 0, &table);
    write_at(&mut disk, 40 * SECTOR, b"partition");
    let seen = BOOT_RECORDS.scanned(&disk);
    assert_objects(&seen, &disk, &[40..42, 0..1, 1..40], "a gap of two values");
}

#[test]
fn a_chain_that_turns_back_is_named_and_read_once() {
    let record = |to| boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, to, 4)]);
    let (first, second, third) = (record(10), record(20), record(10));
    let disk = record_on_a_disk(
        &[slot(0x05, 10, 50), REFUSING_THE_BOOT_RECORD],
        &[(10, &first), (20, &second), (30, &third)],
    );
    let seen = BOOT_RECORDS.scanned(&disk);
    for sectors in [11..13, 21..23, 31..33] {
        assert_eq!(seen.times_holding(&sectors_of(&disk, sectors)), 1);
    }
    assert_eq!(seen.named(), [DAMAGED]);
}

#[test]
fn an_entry_behind_the_count_of_an_apple_map_is_read() {
    let ranges = [hfs_range(8, 2), hfs_range(12, 3)];
    let mut disk = filled_behind_the_map(apple_disk(512, 64, &ranges, &[]), 4);
    for entry in 1..=3 {
        write_at(&mut disk, entry * SECTOR + 4, &2u32.to_be_bytes());
    }
    let seen = APPLE_MAPS.scanned(&disk);
    assert_each_is_an_object(&seen, &disk, &[8..10, 12..15], "behind the count");
}

#[test]
fn a_table_is_read_whichever_kind_the_object_takes_when_it_is_typed_again() {
    let guid = GuidDisk::of(512, 80, &[(40, 41)]);
    let filled = numbered(100, &[]);
    let disk = guid.written(&[(40, &filled[..2 * SECTOR])]);
    let listed = &disk[40 * SECTOR..42 * SECTOR];
    let retyped: [(OneFormat, OtherModule); 4] = [
        (BOOT_RECORDS, (&GUID_PARTITION_TABLES, (512, b"EFI"))),
        (GUID_TABLES, (&GUID_PARTITION_TABLES, (512, b"EFI"))),
        (GUID_TABLES, (&MASTER_BOOT_RECORDS, (510, &[0x55, 0xaa]))),
        (GUID_TABLES, (&APPLE_PARTITION_MAPS, (512, b"EFI"))),
    ];
    for (typed_as, (module, mark)) in retyped {
        let seen = typed_as.scanned_also_retyped_by(&disk, module, mark);
        assert!(seen.times_holding(listed) > 0, "{:?}", module.kinds());
        assert_eq!(seen.named(), NOBODY, "{:?}", module.kinds());
    }
}

#[test]
fn a_part_from_the_first_sector_on_is_read_when_the_whole_was_not() {
    const ONLY_THE_KIND: OneFormat = OneFormat {
        for_any_kind: &[],
        ..BOOT_RECORDS
    };
    let slots = [slot(0x83, 0, 40), slot(0x83, 50, 2), NOTHING];
    let disk = record_on_a_disk(&slots, &[]);
    for scans in [BOOT_RECORDS, ONLY_THE_KIND] {
        let seen = scans.scanned(&disk);
        assert!(seen.times_holding(&sectors_of(&disk, 0..40)) > 0);
        assert!(seen.times_holding(&sectors_of(&disk, 50..52)) > 0);
    }
}
