#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/one_format_scans.rs"]
#[allow(dead_code)]
mod one_format_scans;
#[path = "../../../acceptance/src/partition_tables.rs"]
#[allow(dead_code)]
mod partition_tables;

use debar_formats::{
    APPLE_PARTITION_MAPS, DISKS_OF_ANY_KIND, GUID_PARTITION_TABLES,
    GUID_PARTITION_TABLES_OF_LARGER_SECTORS, MASTER_BOOT_RECORDS,
};
use debar_scan::WhatWasNotScanned;
use one_format_scans::OneFormat;
use partition_tables::{
    AppleRange, GuidDisk, PROTECTIVE, SECTOR, STATUS_AT, Slot, apple_disk, boot_record,
    checksum_guid_header, crc32, disk_holding, slot, write_at,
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
const LARGER_GUID_TABLES: OneFormat = OneFormat {
    modules: &[&GUID_PARTITION_TABLES_OF_LARGER_SECTORS],
    for_any_kind: &[&DISKS_OF_ANY_KIND],
    typed_by: (510, &[0x55, 0xaa]),
};
const APPLE_MAPS: OneFormat = OneFormat {
    modules: &[&APPLE_PARTITION_MAPS],
    for_any_kind: &[&DISKS_OF_ANY_KIND],
    typed_by: (512, b"PM\0\0"),
};
const MBR: &str = "mbr-partition-table";
const GPT: &str = "gpt-partition-table";
const APPLE: &str = "apple-partition-map";
const PARTITION: &str = "partition";
const TEXT: &[u8] = b"a text in a partition too short for a volume\n";
const BOOT_CODE: &[u8] = b"\xfa\x31\xc0 the code that starts a machine";
const SECTORS_OF_A_GUID_DISK: usize = 120;
const LAST_OF_A_GUID_DISK: usize = SECTORS_OF_A_GUID_DISK - 1;
const SECOND_GUID_TABLE: usize = LAST_OF_A_GUID_DISK - 32;

fn names(opened_as: &OneFormat, disk: &[u8]) -> Vec<&'static str> {
    let report = opened_as.scanned(disk).report;
    let mut names: Vec<_> = report
        .not_scanned
        .iter()
        .map(|left| match &left.what {
            WhatWasNotScanned::Content(what) | WhatWasNotScanned::Fact(what) => *what,
            WhatWasNotScanned::SignatureProgram(_) => "signature-program",
        })
        .chain(report.limits.iter().map(|_| "limit"))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn boot_record_disk(slots: &[Slot], pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let record = boot_record(BOOT_CODE, slots);
    let mut all: Vec<(usize, &[u8])> = vec![(0, &record)];
    all.extend_from_slice(pieces);
    disk_holding(64, &all)
}

fn two_partitions() -> Vec<u8> {
    boot_record_disk(
        &[slot(0x83, 8, 3), slot(0x07, 20, 2)],
        &[(8, TEXT), (20, TEXT)],
    )
}

fn chained() -> Vec<u8> {
    let first = boot_record(b"", &[slot(0x83, 1, 3), slot(0x05, 8, 6)]);
    let second = boot_record(b"", &[slot(0x83, 1, 2)]);
    boot_record_disk(
        &[slot(0x83, 5, 3), slot(0x05, 16, 20)],
        &[
            (5, TEXT),
            (16, &first),
            (17, TEXT),
            (24, &second),
            (25, TEXT),
        ],
    )
}

fn guid_disk_of(sector_size: usize, ranges: &[(u64, u64)]) -> GuidDisk {
    GuidDisk::of(sector_size, SECTORS_OF_A_GUID_DISK, ranges)
}

fn guid_disk() -> Vec<u8> {
    guid_disk_of(SECTOR, &[(40, 42), (50, 51)]).written(&[(40, TEXT), (50, TEXT)])
}

const fn range(name: &'static [u8], first: u32, blocks: u32) -> AppleRange {
    AppleRange {
        name,
        holds: b"Apple_HFS",
        first,
        blocks,
    }
}

fn apple() -> Vec<u8> {
    apple_disk(
        512,
        40,
        &[range(b"one", 8, 3), range(b"two", 14, 2)],
        &[(8, TEXT), (14, TEXT)],
    )
}

fn changed(mut disk: Vec<u8>, changes: &[(usize, &[u8])]) -> Vec<u8> {
    for (at, bytes) in changes {
        write_at(&mut disk, *at, bytes);
    }
    disk
}

fn guid_disk_with_both_tables_changed(change: impl Fn(&mut [u8], usize)) -> Vec<u8> {
    let mut disk = guid_disk();
    for (header, table) in [
        (SECTOR, 2 * SECTOR),
        (LAST_OF_A_GUID_DISK * SECTOR, SECOND_GUID_TABLE * SECTOR),
    ] {
        change(&mut disk[table..table + 128 * 128], 0);
        change(&mut disk[header..header + 92], 1);
        let checksum = crc32(&disk[table..table + 128 * 128]);
        write_at(&mut disk, header + 88, &checksum.to_le_bytes());
        checksum_guid_header(&mut disk[header..header + 92]);
    }
    disk
}

#[test]
fn a_table_every_reader_reads_alike_is_not_named() {
    for (case, opened_as, disk) in [
        ("two partitions", BOOT_RECORDS, two_partitions()),
        ("an extended partition", BOOT_RECORDS, chained()),
        ("a guid table", GUID_TABLES, guid_disk()),
        (
            "a guid table of large sectors",
            LARGER_GUID_TABLES,
            guid_disk_of(4096, &[(40, 40)]).written(&[]),
        ),
        ("an apple map", APPLE_MAPS, apple()),
        (
            "an apple map whose drivers state another length",
            APPLE_MAPS,
            changed(apple(), &[(4, b"\x28\0\0\0")]),
        ),
        (
            "an apple map whose writer marked an entry behind its fields",
            APPLE_MAPS,
            changed(apple(), &[(2 * SECTOR + 136, b"goon")]),
        ),
    ] {
        assert_eq!(names(&opened_as, &disk), [""; 0], "{case}");
    }
}

#[test]
fn what_lies_beside_the_partitions_of_a_disc_image_is_the_disc_images_own() {
    const SECTORS: usize = 80;
    let first_descriptor = b"\x01CD001\x01";
    let disc = |slots: &[Slot], descriptor: &[u8]| {
        let record = boot_record(BOOT_CODE, slots);
        disk_holding(SECTORS, &[(0, &record), (64, descriptor), (75, TEXT)])
    };
    let whole = u32::try_from(SECTORS).unwrap();
    for slots in [
        &[slot(0x17, 0, whole)][..],
        &[slot(0, 0, 70), slot(0xef, 72, 3)],
        &[slot(0x17, 0, whole), slot(0xef, 72, 3)],
        &[slot(0xef, 72, 3)],
    ] {
        assert!(!names(&BOOT_RECORDS, &disc(slots, first_descriptor)).contains(&MBR));
        assert!(names(&BOOT_RECORDS, &disc(slots, b"no disc")).contains(&MBR));
    }
    let cut_by_the_first = [slot(0, 0, 73), slot(0xef, 72, 3)];
    let cut = disc(&cut_by_the_first, first_descriptor);
    assert!(names(&BOOT_RECORDS, &cut).contains(&MBR));
}

#[test]
fn a_partition_none_recognises_is_named_in_place_of_a_sound_table() {
    let long = TEXT.repeat(100);
    for (opened_as, disk) in [
        (
            BOOT_RECORDS,
            boot_record_disk(&[slot(0x83, 8, 20)], &[(8, &long)]),
        ),
        (
            GUID_TABLES,
            guid_disk_of(SECTOR, &[(40, 60)]).written(&[(40, &long)]),
        ),
        (
            APPLE_MAPS,
            apple_disk(512, 40, &[range(b"one", 8, 20)], &[(8, &long)]),
        ),
    ] {
        assert_eq!(names(&opened_as, &disk), [PARTITION]);
    }
}

#[test]
fn a_boot_record_that_leaves_something_out_is_named() {
    let link = |at: usize, slots: &[Slot]| (at * SECTOR, boot_record(b"", slots));
    let with_link = |link: (usize, Vec<u8>)| changed(chained(), &[(link.0, &link.1)]);
    let status = STATUS_AT;
    for (case, disk) in [
        (
            "text before the first partition",
            changed(two_partitions(), &[(3 * SECTOR, b"hidden")]),
        ),
        (
            "text behind the last partition",
            changed(two_partitions(), &[(63 * SECTOR + 505, b"hidden")]),
        ),
        (
            "text beside a chained record",
            changed(chained(), &[(16 * SECTOR + 100, b"hidden")]),
        ),
        (
            "partitions over each other",
            boot_record_disk(&[slot(0x83, 8, 3), slot(0x83, 10, 3)], &[]),
        ),
        (
            "a partition over a chained record",
            boot_record_disk(
                &[slot(0x83, 14, 3), slot(0x05, 16, 20)],
                &[(16, &boot_record(b"", &[slot(0x83, 1, 2)]))],
            ),
        ),
        (
            "an unknown status",
            changed(two_partitions(), &[(status, b"\x01")]),
        ),
        (
            "a partition behind the end",
            boot_record_disk(&[slot(0x83, 8, 57)], &[]),
        ),
        (
            "a kind that holds a table of its own",
            boot_record_disk(&[slot(0xa5, 8, 3)], &[]),
        ),
        (
            "a range of no kind",
            boot_record_disk(&[slot(0x83, 8, 3), slot(0, 20, 3)], &[]),
        ),
        (
            "the start of the disk as a partition",
            boot_record_disk(&[slot(0x83, 0, 30)], &[]),
        ),
        (
            "a chain that goes back",
            with_link(link(24, &[slot(0x83, 1, 2), slot(0x05, 0, 6)])),
        ),
        (
            "a chained record of four partitions",
            with_link(link(
                24,
                &[slot(0x83, 1, 2), slot(0, 0, 0), slot(0x83, 4, 2)],
            )),
        ),
        (
            "a chained partition past its extended one",
            with_link(link(24, &[slot(0x83, 1, 13)])),
        ),
        (
            "a link another reader reads from the start of the disk",
            changed(
                chained(),
                &[(8 * SECTOR, &boot_record(b"", &[slot(0x83, 1, 2)]))],
            ),
        ),
        (
            "a volume where sectors of 1024 bytes lead",
            changed(
                boot_record_disk(&[slot(0x83, 8, 24)], &[]),
                &[
                    (16 * SECTOR + 3, b"NTFS    "),
                    (16 * SECTOR + 510, b"\x55\xaa"),
                ],
            ),
        ),
        (
            "a label of another kind",
            changed(two_partitions(), &[(9 * SECTOR, b"\x57\x45\x56\x82")]),
        ),
        (
            "a second table the other way round",
            changed(two_partitions(), &[(SECTOR, b"MP\0\0")]),
        ),
    ] {
        let named = names(&BOOT_RECORDS, &disk);
        assert!(named.contains(&MBR), "{case}: {named:?}");
    }
}

#[test]
fn a_guid_table_that_leaves_something_out_is_named() {
    let last = LAST_OF_A_GUID_DISK * SECTOR;
    let with_record = |slots: &[Slot]| changed(guid_disk(), &[(0, &boot_record(b"", slots))]);
    let whole = u32::try_from(LAST_OF_A_GUID_DISK).unwrap();
    let other_partitions = {
        let other = guid_disk_of(SECTOR, &[(40, 42), (50, 52)]).written(&[]);
        let mut disk = guid_disk();
        disk[SECOND_GUID_TABLE * SECTOR..].copy_from_slice(&other[SECOND_GUID_TABLE * SECTOR..]);
        disk
    };
    let entry = |number: usize, field: usize| number * 128 + field;
    let changing_entries = |changes: &[(usize, &[u8])]| {
        guid_disk_with_both_tables_changed(|bytes, is_header| {
            if is_header == 0 {
                for (at, change) in changes {
                    write_at(bytes, *at, change);
                }
            }
        })
    };
    for (case, disk) in [
        (
            "no first header",
            changed(guid_disk(), &[(SECTOR, &[0; 92])]),
        ),
        ("no last header", changed(guid_disk(), &[(last, &[0; 92])])),
        (
            "a damaged header",
            changed(guid_disk(), &[(SECTOR + 60, b"\x01")]),
        ),
        (
            "a damaged second table",
            changed(guid_disk(), &[(SECOND_GUID_TABLE * SECTOR + 200, b"\x01")]),
        ),
        ("two tables of other partitions", other_partitions),
        (
            "text behind a header",
            changed(guid_disk(), &[(SECTOR + 100, b"hidden")]),
        ),
        (
            "text before the first partition",
            changed(guid_disk(), &[(35 * SECTOR, b"hidden")]),
        ),
        (
            "text behind the last partition",
            changed(guid_disk(), &[(80 * SECTOR, b"hidden")]),
        ),
        (
            "no protective record",
            changed(guid_disk(), &[(0, &[0; SECTOR])]),
        ),
        (
            "a boot record of other partitions",
            with_record(&[slot(PROTECTIVE, 1, 39), slot(0x83, 50, 3)]),
        ),
        (
            "a boot record of partitions alone",
            with_record(&[slot(0x83, 40, 3), slot(0x83, 50, 2)]),
        ),
        (
            "a protective record that ends elsewhere",
            with_record(&[slot(PROTECTIVE, 1, whole + 9)]),
        ),
        (
            "partitions over each other",
            guid_disk_of(SECTOR, &[(40, 44), (43, 46)]).written(&[]),
        ),
        (
            "a partition over the table",
            guid_disk_of(SECTOR, &[(30, 42)]).written(&[]),
        ),
        (
            "a range of no kind",
            changing_entries(&[(entry(1, 0), &[0; 16])]),
        ),
        (
            "a range that ends before it starts",
            changing_entries(&[(entry(1, 40), &[45])]),
        ),
        (
            "the marks of a volume over the whole disk",
            changing_entries(&[(24, &[0; 4]), (56, b"\x53\xef\x01")]),
        ),
        (
            "a second header for larger sectors",
            changed(
                guid_disk_of(4096, &[(40, 40)]).written(&[]),
                &[(1024, b"EFI PART")],
            ),
        ),
    ] {
        let named = names(&GUID_TABLES, &disk);
        let named_larger = names(&LARGER_GUID_TABLES, &disk);
        assert!(
            named.contains(&GPT) || named_larger.contains(&GPT),
            "{case}: {named:?} {named_larger:?}"
        );
    }
    let mut long_entries = guid_disk_of(SECTOR, &[(80, 81)]);
    long_entries.entry_size = 256;
    long_entries.sectors = 200;
    assert_eq!(names(&GUID_TABLES, &long_entries.written(&[])), [GPT]);
}

#[test]
fn a_boot_record_of_the_same_partitions_as_the_guid_table_is_not_named() {
    let record = boot_record(b"", &[slot(PROTECTIVE, 1, 39), slot(0x83, 50, 2)]);
    let disk = changed(guid_disk(), &[(0, &record)]);
    assert_eq!(names(&GUID_TABLES, &disk), [""; 0]);
}

#[test]
fn a_boot_record_beside_a_guid_table_that_leads_to_a_volume_in_larger_sectors_is_named() {
    let record = boot_record(b"", &[slot(PROTECTIVE, 1, 35), slot(0x83, 36, 2)]);
    let mut disk = guid_disk_of(SECTOR, &[(36, 37), (60, 80)]).written(&[]);
    write_at(&mut disk, 0, &record);
    let table_is_named = |disk: &[u8]| names(&GUID_TABLES, disk).contains(&GPT);
    assert!(!table_is_named(&disk));

    write_at(&mut disk, 72 * SECTOR + 3, b"NTFS    ");
    write_at(&mut disk, 72 * SECTOR + 510, b"\x55\xaa");
    assert!(table_is_named(&disk));
}

#[test]
fn an_apple_map_that_leaves_something_out_is_named() {
    let entry = |number: usize, field: usize| number * SECTOR + field;
    for (case, disk) in [
        (
            "blocks of another size",
            changed(apple(), &[(2, b"\x04\0")]),
        ),
        (
            "entries that count otherwise",
            changed(apple(), &[(entry(2, 7), b"\x02")]),
        ),
        (
            "an entry behind the last",
            changed(apple(), &[(entry(4, 0), b"PM\0\0")]),
        ),
        (
            "an unmarked entry",
            changed(apple(), &[(entry(2, 0), b"XX")]),
        ),
        (
            "text behind the fields of an entry",
            changed(apple(), &[(entry(2, 200), b"hidden")]),
        ),
        (
            "text behind an entry",
            changed(apple(), &[(entry(5, 9), b"hidden")]),
        ),
        (
            "text behind the last",
            changed(apple(), &[(39 * SECTOR, b"hidden")]),
        ),
        (
            "a partition past the end",
            changed(apple(), &[(entry(3, 15), b"\x1b")]),
        ),
        (
            "partitions over each other",
            changed(apple(), &[(entry(3, 11), b"\x0a")]),
        ),
        ("no driver record", changed(apple(), &[(0, b"\0\0")])),
    ] {
        let named = names(&APPLE_MAPS, &disk);
        assert!(named.contains(&APPLE), "{case}: {named:?}");
    }
}

#[test]
fn a_piece_of_a_map_that_leads_nowhere_is_not_named() {
    let map = apple()[SECTOR..8 * SECTOR].to_vec();
    assert_eq!(names(&APPLE_MAPS, &map), [""; 0]);
    let leading_into_itself = changed(map, &[(SECTOR + 11, b"\x05")]);
    assert_eq!(names(&APPLE_MAPS, &leading_into_itself), [APPLE]);
    let protective = &guid_disk()[..SECTOR];
    assert_eq!(names(&GUID_TABLES, protective), [""; 0]);
}
