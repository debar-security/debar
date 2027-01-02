#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::apple_disk_image::{DiskImage, Holding, Partition, apple_disk_image};
use acceptance::hfs_plus_volume::{File, HfsPlusVolume, hfs_plus_volume};
use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::partition_tables::{
    AppleRange, GUID_ENTRIES, GuidDisk, PROTECTIVE, SECTOR, STATUS_AT, Slot, apple_disk,
    boot_record, disk_holding, slot, write_at,
};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections,
    scratch_directory, write_file,
};

const SIGNATURES: &str = "\
Test.First:0:0:4649525354424f4459
Test.Second:0:0:5345434f4e44424f4459
Test.Third:0:0:5448495244424f4459
";
const ANYWHERE: &str = "Test.Anywhere:0:*:5345434f4e44424f4459\n";
const FIRST: &[u8] = b"FIRSTBODY of a partition\n";
const SECOND: &[u8] = b"SECONDBODY of a partition\n";
const THIRD: &[u8] = b"THIRDBODY of a partition\n";
const FOUND_FIRST: &str = "Test.First.UNOFFICIAL";
const FOUND_SECOND: &str = "Test.Second.UNOFFICIAL";
const FOUND_THIRD: &str = "Test.Third.UNOFFICIAL";
const DAMAGED: &str = "damaged-structure";
const NOTHING: Vec<String> = Vec::new();
const OPENED_AND_NAMED_ALL_THE_SAME: [&str; 4] = [
    "hfs-plus-partition",
    "mbr-partition-table",
    "gpt-partition-table",
    "apple-partition-map",
];
const UNRECOGNISED: &str = "partition";
const ANY: &str = "CL_TYPE_PART_ANY";
const HFS_PLUS: &str = "CL_TYPE_PART_HFSPLUS";
const BOOT_CODE: &[u8] = b"boot code";

struct Bench {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Part {
    kind: String,
    size: usize,
    detections: Vec<String>,
}

impl Bench {
    fn named(test: &str) -> Self {
        Self::with(test, SIGNATURES)
    }

    fn with(test: &str, signatures: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn objects(&self, disk: &[u8], options: &[&str]) -> Vec<serde_json::Value> {
        let input = self.directory.join("input");
        write_file(&input, disk).unwrap();
        comparison_report_objects(&self.compiled.image, options, &input, &self.directory).unwrap()
    }

    fn compared(&self, disk: &[u8]) -> Vec<Part> {
        self.objects(disk, &["--every-match"])
            .iter()
            .filter(|object| object["depth"] == 1)
            .map(|object| Part {
                kind: object["type"].as_str().unwrap().to_owned(),
                size: usize::try_from(object["size"].as_u64().unwrap()).unwrap(),
                detections: detections(object),
            })
            .collect()
    }

    fn compared_partitions(&self, disk: &[u8]) -> Vec<Part> {
        let mut parts = self.compared(disk);
        parts.retain(|part| [ANY, HFS_PLUS].contains(&part.kind.as_str()));
        parts
    }

    fn scanned(&self, disk: &[u8]) -> NativeScan {
        native_scan(&self.directory, &self.compiled.image, disk, &[]).unwrap()
    }
}

fn beside_its_tables(native: &NativeScan) -> Vec<String> {
    let mut named = native.named.clone();
    named.retain(|name| !OPENED_AND_NAMED_ALL_THE_SAME.contains(&name.as_str()));
    named
}

fn partition(sectors: usize, found: &[&str]) -> Part {
    Part {
        kind: ANY.to_owned(),
        size: sectors * SECTOR,
        detections: found.iter().map(|name| (*name).to_owned()).collect(),
    }
}

fn disk_listing(slots: &[Slot], pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let record = boot_record(BOOT_CODE, slots);
    let mut all: Vec<(usize, &[u8])> = vec![(0, &record)];
    all.extend_from_slice(pieces);
    disk_holding(40, &all)
}

fn ordinary_boot_record_disk() -> Vec<u8> {
    disk_listing(
        &[slot(0x83, 8, 4), slot(0x07, 2, 3)],
        &[(8, FIRST), (2, SECOND)],
    )
}

fn disk_with_logical_partitions(extended_as: u8) -> Vec<u8> {
    let first = boot_record(b"", &[slot(0x83, 1, 3), slot(0x05, 6, 5)]);
    let second = boot_record(b"", &[slot(0x83, 1, 2)]);
    disk_listing(
        &[slot(extended_as, 10, 20), slot(0x83, 32, 2)],
        &[
            (10, &first),
            (11, FIRST),
            (16, &second),
            (17, SECOND),
            (32, THIRD),
        ],
    )
}

fn guid_disk(sector_size: usize) -> (GuidDisk, usize) {
    let sectors_of_a_table = 128 * GUID_ENTRIES / sector_size;
    let start = sectors_of_a_table + 2;
    let at = u64::try_from(start).unwrap();
    (
        GuidDisk::of(
            sector_size,
            start + 12 + sectors_of_a_table + 1,
            &[(at, at + 1), (at + 4, at + 6)],
        ),
        start,
    )
}

fn ordinary_guid_disk(sector_size: usize) -> Vec<u8> {
    let (disk, start) = guid_disk(sector_size);
    disk.written(&[(start, FIRST), (start + 4, SECOND)])
}

const fn listed(name: &'static [u8], first: u32, blocks: u32) -> AppleRange {
    AppleRange {
        name,
        holds: b"Apple_HFS",
        first,
        blocks,
    }
}

fn ordinary_apple_disk() -> Vec<u8> {
    apple_disk(
        512,
        24,
        &[listed(b"one", 8, 2), listed(b"two", 12, 3)],
        &[(8, FIRST), (12, SECOND)],
    )
}

#[test]
fn the_partitions_of_a_disk_image_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "The Partitions Of A Disk Image Are Scanned As Objects Of Their Own";
    let bench = Bench::named("partition-tables-objects");
    let boot_sector = Part {
        kind: "CL_TYPE_MBR".to_owned(),
        size: SECTOR,
        detections: Vec::new(),
    };
    assert_eq!(
        bench.compared(&ordinary_boot_record_disk()),
        [
            boot_sector.clone(),
            partition(4, &[FOUND_FIRST]),
            partition(3, &[FOUND_SECOND])
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(
        bench.compared(&disk_with_logical_partitions(0x05)),
        [
            boot_sector,
            partition(3, &[FOUND_FIRST]),
            partition(2, &[FOUND_SECOND]),
            partition(2, &[FOUND_THIRD])
        ],
        "{REQUIREMENT}"
    );
    for sector_size in [512, 1024, 2048, 4096] {
        let of_sectors = |sectors: usize| sectors * sector_size / SECTOR;
        assert_eq!(
            bench.compared(&ordinary_guid_disk(sector_size)),
            [
                partition(of_sectors(2), &[FOUND_FIRST]),
                partition(of_sectors(3), &[FOUND_SECOND])
            ],
            "{REQUIREMENT}: {sector_size}"
        );
    }
    let first_only = GuidDisk::of(512, 78, &[(34, 35)]);
    let other = GuidDisk::of(512, 78, &[(40, 42)]);
    let mut differing = first_only.written(&[(34, FIRST), (40, SECOND)]);
    let second_table_at = (78 - 33) * SECTOR;
    differing[second_table_at..].copy_from_slice(&other.written(&[])[second_table_at..]);
    assert_eq!(
        bench.compared(&differing),
        [partition(2, &[FOUND_FIRST]), partition(3, &[FOUND_SECOND])],
        "{REQUIREMENT}"
    );
    let apple = [partition(2, &[FOUND_FIRST]), partition(3, &[FOUND_SECOND])];
    assert_eq!(
        bench.compared(&ordinary_apple_disk()),
        apple,
        "{REQUIREMENT}"
    );

    let mut hfs_plus = vec![0; 4 * SECTOR];
    write_at(&mut hfs_plus, 1024, b"H+\0\x04");
    let holding_a_volume = disk_listing(&[slot(0x83, 2, 4)], &[(2, &hfs_plus)]);
    assert_eq!(
        bench.compared(&holding_a_volume)[1].kind,
        HFS_PLUS,
        "{REQUIREMENT}"
    );

    let disk = ordinary_boot_record_disk();
    let zip = zip_archive(&[Member::stored("disk.img", &disk)]);
    let inside: Vec<_> = bench
        .objects(&zip, &["--every-match"])
        .iter()
        .filter(|object| object["depth"] == 2 && object["type"] == ANY)
        .flat_map(detections)
        .collect();
    assert_eq!(inside, [FOUND_FIRST, FOUND_SECOND], "{REQUIREMENT}");
}

#[test]
fn an_images_own_bytes_are_matched_before_the_partitions_its_boot_record_lists() {
    const REQUIREMENT: &str =
        "An Image's Own Bytes Are Matched Before The Partitions Its Boot Record Lists";
    let bench = Bench::with("partition-tables-order", &format!("{SIGNATURES}{ANYWHERE}"));
    for disk in [ordinary_boot_record_disk(), ordinary_guid_disk(4096)] {
        let objects = bench.objects(&disk, &[]);
        assert_eq!(objects.len(), 1, "{REQUIREMENT}");
        assert_eq!(
            detections(&objects[0]),
            ["Test.Anywhere.UNOFFICIAL"],
            "{REQUIREMENT}"
        );
    }
    for disk in [ordinary_guid_disk(512), ordinary_apple_disk()] {
        let objects = bench.objects(&disk, &[]);
        assert_eq!(objects.len(), 2, "{REQUIREMENT}");
        assert_eq!(detections(&objects[1]), [FOUND_FIRST], "{REQUIREMENT}");
    }
}

fn disk_with_a_damaged_link() -> Vec<u8> {
    let first = boot_record(b"", &[slot(0x83, 1, 3), slot(0x05, 6, 5)]);
    disk_listing(
        &[slot(0x05, 10, 20), slot(0x83, 32, 2)],
        &[(10, &first), (11, FIRST), (16, b"no record"), (32, SECOND)],
    )
}

fn guid_disk_of_sixty() -> Vec<u8> {
    let mut ranges: Vec<_> = (0..60).map(|number| (34 + number, 34 + number)).collect();
    ranges[0] = (34, 34);
    GuidDisk::of(512, 140, &ranges).written(&[(34, FIRST), (90, SECOND)])
}

fn with_both_headers_damaged(mut disk: Vec<u8>) -> Vec<u8> {
    let last = disk.len() - SECTOR;
    for header in [SECTOR, last] {
        disk[header + 56] ^= 1;
    }
    disk
}

#[test]
fn a_partition_table_the_reference_scanner_refuses_shows_no_partition_in_a_comparison_report() {
    const REQUIREMENT: &str =
        "A Partition Table The Reference Scanner Refuses Shows No Partition In A Comparison Report";
    let bench = Bench::named("partition-tables-refused");
    let outside = disk_listing(
        &[slot(0x83, 2, 2), slot(0x83, 38, 3)],
        &[(2, FIRST), (38, SECOND)],
    );
    let mut padded = ordinary_apple_disk();
    padded.resize(padded.len() + SECTOR, 0);
    for refused in [
        outside,
        with_both_headers_damaged(ordinary_guid_disk(512)),
        padded,
    ] {
        assert_eq!(bench.compared(&refused), [], "{REQUIREMENT}");
        let native = bench.scanned(&refused);
        assert!(
            [FOUND_FIRST, FOUND_SECOND]
                .iter()
                .all(|name| native.detections.contains(&(*name).to_owned())),
            "{REQUIREMENT}: {native:?}"
        );
    }
    assert_eq!(
        bench.compared_partitions(&disk_with_a_damaged_link()),
        [partition(3, &[FOUND_FIRST])],
        "{REQUIREMENT}"
    );
    let first_fifty = bench.compared_partitions(&guid_disk_of_sixty());
    assert_eq!(first_fifty.len(), 50, "{REQUIREMENT}");
    assert_eq!(first_fifty[0].detections, [FOUND_FIRST], "{REQUIREMENT}");
}

fn guid_disk_known_by_its_last_sector_alone() -> Vec<u8> {
    let mut disk = ordinary_guid_disk(512);
    write_at(&mut disk, 0, &[0; 2 * SECTOR]);
    disk
}

fn guid_disk_of_long_entries() -> Vec<u8> {
    let mut disk = GuidDisk::of(512, 160, &[(70, 71), (74, 76)]);
    disk.entry_size = 256;
    disk.written(&[(70, PLAIN), (74, FIRST)])
}

const PLAIN: &[u8] = b"nothing to find";

fn partition_listed_fourth_in_a_chained_record() -> Vec<u8> {
    let nothing = slot(0, 0, 0);
    let record = boot_record(b"", &[slot(0x83, 1, 3), nothing, nothing, slot(0x83, 6, 2)]);
    disk_listing(
        &[slot(0x05, 10, 20)],
        &[(10, &record), (11, PLAIN), (16, FIRST)],
    )
}

fn map_beside_a_boot_record_behind_another_mark() -> Vec<u8> {
    let mut disk = apple_disk(512, 24, &[listed(b"one", 8, 2)], &[(8, PLAIN), (20, FIRST)]);
    write_at(&mut disk, 100, b"<html>");
    let record = boot_record(b"", &[slot(0x83, 20, 2)]);
    write_at(&mut disk, STATUS_AT, &record[STATUS_AT..]);
    disk
}

fn boot_record_beside_guid_tables() -> Vec<u8> {
    let (guid, start) = guid_disk(512);
    let mut disk = guid.written(&[(start, PLAIN), (start + 4, PLAIN), (start + 9, FIRST)]);
    let record = boot_record(
        b"",
        &[
            slot(PROTECTIVE, 1, 33),
            slot(0x83, u32::try_from(start + 9).unwrap(), 2),
        ],
    );
    write_at(&mut disk, 0, &record);
    disk
}

fn map_that_counts_too_few() -> Vec<u8> {
    let mut disk = apple_disk(
        512,
        24,
        &[listed(b"one", 8, 2), listed(b"two", 12, 3)],
        &[(8, PLAIN), (12, FIRST)],
    );
    for entry in 1..=3 {
        write_at(&mut disk, entry * SECTOR + 4, &2u32.to_be_bytes());
    }
    disk
}

#[test]
fn what_the_reference_scanner_passes_over_on_a_disk_image_is_scanned_too() {
    const REQUIREMENT: &str =
        "What The Reference Scanner Passes Over On A Disk Image Is Scanned Too";
    let bench = Bench::named("partition-tables-passed-over");
    let mut past_the_fiftieth: Vec<_> = (0..60).map(|number| (34 + number, 34 + number)).collect();
    past_the_fiftieth[55] = (100, 101);
    let zip = zip_archive(&[Member::stored("body", FIRST)]);
    let inner = disk_holding(
        10,
        &[(0, &boot_record(b"", &[slot(0x83, 3, 2)])), (3, FIRST)],
    );
    let plain_partition = &[slot(0x83, 2, 4)];
    let after_a_damaged_link = {
        let mut disk = disk_with_a_damaged_link();
        write_at(&mut disk, 11 * SECTOR, PLAIN);
        write_at(&mut disk, 32 * SECTOR, FIRST);
        disk
    };
    let only_the_logical = |extended_as: u8| {
        let mut disk = disk_with_logical_partitions(extended_as);
        write_at(&mut disk, 17 * SECTOR, PLAIN);
        write_at(&mut disk, 32 * SECTOR, PLAIN);
        disk
    };
    for (case, disk) in [
        GuidDisk::of(512, 140, &past_the_fiftieth).written(&[(100, FIRST)]),
        after_a_damaged_link,
        only_the_logical(0x0f),
        only_the_logical(0x85),
        partition_listed_fourth_in_a_chained_record(),
        guid_disk_of_long_entries(),
        ordinary_guid_disk(8192),
        guid_disk_known_by_its_last_sector_alone(),
        disk_listing(plain_partition, &[(2, PLAIN), (1, FIRST)]),
        disk_listing(plain_partition, &[(2, PLAIN), (6, FIRST)]),
        disk_listing(plain_partition, &[(2, &zip)]),
        disk_listing(&[slot(0x83, 2, 10)], &[(2, &inner)]),
        disk_listing(&[slot(0x83, 2, 1)], &[(2, PLAIN), (16, FIRST)]),
        map_beside_a_boot_record_behind_another_mark(),
        boot_record_beside_guid_tables(),
        map_that_counts_too_few(),
    ]
    .iter()
    .enumerate()
    {
        assert!(
            bench
                .compared(disk)
                .iter()
                .all(|part| part.detections.is_empty()),
            "{REQUIREMENT}: {case}"
        );
        let native = bench.scanned(disk);
        assert!(
            native.detections.contains(&FOUND_FIRST.to_owned()),
            "{REQUIREMENT}: {case}: {native:?}"
        );
    }
}

fn without_bodies(mut disk: Vec<u8>) -> Vec<u8> {
    for body in [FIRST, SECOND, THIRD] {
        while let Some(at) = disk.windows(body.len()).position(|window| window == body) {
            write_at(&mut disk, at, b"PLAIN");
        }
    }
    disk
}

#[test]
fn what_a_partition_table_lists_and_the_image_does_not_hold_is_named() {
    const REQUIREMENT: &str = "What A Partition Table Lists And The Image Does Not Hold Is Named";
    let bench = Bench::named("partition-tables-named");
    let back_to_the_first = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 6, 5)]);
    let again = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 0, 5)]);
    let mut cut = ordinary_guid_disk(512);
    cut.truncate(39 * SECTOR);
    let mut cut_apple = ordinary_apple_disk();
    cut_apple.truncate(13 * SECTOR);
    for (case, disk) in [
        disk_listing(&[slot(0x83, 38, 3)], &[(38, FIRST)]),
        disk_listing(&[slot(0x83, 50, 3)], &[]),
        disk_with_a_damaged_link(),
        disk_listing(
            &[slot(0x05, 10, 20)],
            &[(10, &back_to_the_first), (16, &again)],
        ),
        disk_listing(&[slot(PROTECTIVE, 1, 39)], &[(8, PLAIN)]),
        with_both_headers_damaged(ordinary_guid_disk(512)),
        cut,
        cut_apple,
    ]
    .into_iter()
    .enumerate()
    {
        let native = bench.scanned(&without_bodies(disk));
        assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert_eq!(
            beside_its_tables(&native),
            [DAMAGED],
            "{REQUIREMENT}: {case}"
        );
    }
    let mut one_header_damaged = ordinary_guid_disk(512);
    one_header_damaged[SECTOR + 56] ^= 1;
    for (case, disk) in [
        ordinary_boot_record_disk(),
        disk_with_logical_partitions(0x05),
        disk_with_logical_partitions(0x0f),
        ordinary_guid_disk(512),
        ordinary_guid_disk(4096),
        guid_disk_of_long_entries(),
        guid_disk_of_sixty(),
        one_header_damaged,
        ordinary_apple_disk(),
    ]
    .into_iter()
    .enumerate()
    {
        let native = bench.scanned(&without_bodies(disk));
        let mut named = beside_its_tables(&native);
        named.retain(|name| name != UNRECOGNISED);
        assert_eq!(named, NOTHING, "{REQUIREMENT}: {case}");
    }
    let lists_nothing = bench.scanned(&disk_listing(&[], &[(2, PLAIN)]));
    assert_eq!(
        lists_nothing.named,
        ["mbr-partition-table"],
        "{REQUIREMENT}"
    );
    let mut executable = disk_listing(&[], &[(2, PLAIN)]);
    write_at(&mut executable, 0, b"MZ");
    let executable = bench.scanned(&executable);
    assert!(
        !executable.named.contains(&"mbr-partition-table".to_owned()),
        "{REQUIREMENT}: {executable:?}"
    );
    let mut kernel = disk_listing(&[], &[(2, PLAIN)]);
    write_at(&mut kernel, STATUS_AT, &[0xb8; 64]);
    write_at(&mut kernel, 0x202, b"HdrS");
    let kernel = bench.scanned(&kernel);
    assert_eq!(kernel.named, NOTHING, "{REQUIREMENT}");
    assert_eq!(kernel.verdict, "clean", "{REQUIREMENT}");
}

fn first_entry_of_a_map(kind: &[u8], first: u32, blocks: u32) -> Vec<u8> {
    let mut entry = vec![0; 136];
    write_at(&mut entry, 0, b"PM\0\0\0\0\0\x01");
    write_at(&mut entry, 8, &first.to_be_bytes());
    write_at(&mut entry, 12, &blocks.to_be_bytes());
    write_at(&mut entry, 48, kind);
    entry
}

fn map_in_blocks_of(size: u16) -> Vec<u8> {
    let size = usize::from(size);
    let entry = first_entry_of_a_map(b"Apple_HFS", 2, 1);
    let mut disk = disk_holding((size * 4).div_ceil(SECTOR), &[]);
    write_at(&mut disk, 0, b"ER");
    write_at(&mut disk, 2, &u16::try_from(size).unwrap().to_be_bytes());
    write_at(&mut disk, size, &entry);
    write_at(&mut disk, size * 2, PLAIN);
    disk
}

fn guid_disk_of_entries_of(size: usize) -> Vec<u8> {
    let mut disk = GuidDisk::of(512, 200, &[(130, 131), (134, 135)]);
    disk.entry_size = size;
    disk.written(&[(130, PLAIN), (134, PLAIN)])
}

type DiskReadInAnotherWay = (&'static str, Vec<u8>);

fn boot_records_other_readers_read_in_another_way() -> Vec<DiskReadInAnotherWay> {
    let mut of_unknown_status = slot(0x83, 0, 30);
    of_unknown_status.status = 1;
    let mut of_no_whole_sectors = disk_listing(&[slot(0x83, 0, 30)], &[(8, PLAIN)]);
    of_no_whole_sectors.push(0);
    let mut marked_the_other_way_round = disk_listing(&[slot(0x83, 8, 2)], &[(8, PLAIN)]);
    write_at(&mut marked_the_other_way_round, 510, &[0xaa, 0x55]);
    let mut with_every_number_so = marked_the_other_way_round.clone();
    let numbers = [0, 0, 0, 8, 0, 0, 0, 2];
    write_at(&mut with_every_number_so, STATUS_AT + 8, &numbers);
    let mut behind_a_kernels_mark = disk_listing(&[of_unknown_status], &[(8, PLAIN)]);
    write_at(&mut behind_a_kernels_mark, 0x202, b"HdrS");
    let listing = |entry, contents: &[(usize, &[u8])]| disk_listing(&[entry], contents);
    let mut disks: Vec<_> = [0xa5, 0xa6, 0xa9, 0x81, 0x63, 0x82, 0xbf]
        .map(|holds| listing(slot(holds, 8, 20), &[(12, PLAIN)]))
        .map(|disk| ("a partition with a table of its own", disk))
        .into();
    disks.extend([
        ("the first sector on", listing(slot(0x83, 0, 30), &[])),
        ("an unknown status", listing(of_unknown_status, &[])),
        ("a length of no whole sectors", of_no_whole_sectors),
        ("a mark the other way round", marked_the_other_way_round),
        ("every number the other way round", with_every_number_so),
        ("the mark of a Linux kernel", behind_a_kernels_mark),
        (
            "the range of an extended partition",
            listing(slot(0x05, 8, 20), &[(8, PLAIN)]),
        ),
        (
            "a protective range",
            listing(slot(PROTECTIVE, 1, 39), &[(1, PLAIN)]),
        ),
        (
            "an entry of no type",
            listing(slot(0, 0, 30), &[(8, PLAIN)]),
        ),
    ]);
    disks
}

fn guid_tables_other_readers_read_in_another_way() -> Vec<DiskReadInAnotherWay> {
    let mut starts_behind_its_end = ordinary_guid_disk(512);
    let first_entry = 2 * SECTOR + 32;
    let first_sector = 60u64.to_le_bytes();
    write_at(&mut starts_behind_its_end, first_entry, &first_sector);
    let mut the_other_way_round = ordinary_guid_disk(512);
    let last_sector = the_other_way_round.len() - SECTOR;
    for header_at in [SECTOR, last_sector] {
        write_at(&mut the_other_way_round, header_at, b"TRAP IFE");
    }
    vec![
        ("entries of 192 bytes", guid_disk_of_entries_of(192)),
        ("entries of 256 bytes", guid_disk_of_entries_of(256)),
        ("a range that starts behind its end", starts_behind_its_end),
        ("a GPT the other way round", the_other_way_round),
    ]
}

fn apple_maps_other_readers_read_in_another_way() -> Vec<DiskReadInAnotherWay> {
    let mut the_other_way_round = apple_disk(512, 40, &[listed(b"one", 8, 2)], &[(8, PLAIN)]);
    write_at(&mut the_other_way_round, 0, b"RE");
    for sector in [1, 2] {
        write_at(&mut the_other_way_round, sector * SECTOR, b"MP");
    }
    let entry_of_a_volume = first_entry_of_a_map(b"Apple_HFS", 8, 2);
    let of_no_drivers = disk_holding(40, &[(1, &entry_of_a_volume), (8, PLAIN)]);
    let drivers = b"ER\x02\0\0\0\0\x28";
    let entry_of_the_map = first_entry_of_a_map(b"Apple_partition_map", 8, 2);
    let with_reserved_bytes_set = |disk: &[u8], entry_at: usize| {
        let mut disk = disk.to_vec();
        write_at(&mut disk, entry_at + 2, &[1, 2]);
        disk
    };
    let mut disks: Vec<_> = [700, 1536, 16384, 32768]
        .map(|size| ("blocks of an unusual size", map_in_blocks_of(size)))
        .into();
    disks.extend([
        (
            "reserved bytes set in blocks of an unusual size",
            with_reserved_bytes_set(&map_in_blocks_of(16384), 16384),
        ),
        (
            "reserved bytes set and no map of the drivers",
            with_reserved_bytes_set(&of_no_drivers, SECTOR),
        ),
        (
            "reserved bytes set the other way round",
            with_reserved_bytes_set(&the_other_way_round, SECTOR),
        ),
        ("a map the other way round", the_other_way_round),
        ("a map with no map of the drivers", of_no_drivers),
        (
            "a range named as the map",
            disk_holding(40, &[(0, drivers), (1, &entry_of_the_map), (8, PLAIN)]),
        ),
    ]);
    disks
}

fn whole_sectors_of(disk: &[u8]) -> &[u8] {
    &disk[..disk.len() / SECTOR * SECTOR]
}

#[test]
fn a_partition_table_is_named_unless_every_reader_reads_the_disk_alike() {
    const REQUIREMENT: &str = "A Partition Table Is Named Unless Every Reader Reads The Disk Alike";
    let bench = Bench::named("partition-tables-other-readers");
    for (named, disks) in [
        (
            "mbr-partition-table",
            boot_records_other_readers_read_in_another_way(),
        ),
        (
            "gpt-partition-table",
            guid_tables_other_readers_read_in_another_way(),
        ),
        (
            "apple-partition-map",
            apple_maps_other_readers_read_in_another_way(),
        ),
    ] {
        for (case, disk) in disks {
            let in_a_zip = zip_archive(&[Member::stored("disk", &disk)]);
            let in_a_dmg = image_storing(whole_sectors_of(&disk), false);
            for file in [&disk, &in_a_zip, &in_a_dmg] {
                let native = bench.scanned(file);
                assert_ne!(native.verdict, "clean", "{REQUIREMENT}: {case}");
                assert!(
                    native.named.iter().any(|name| name == named),
                    "{REQUIREMENT}: {case}: {native:?}"
                );
            }
        }
    }
    let fat_volume_listing = |beside_the_volume: &[Slot]| {
        let slots = [&[slot(0x04, 0, 40)], beside_the_volume].concat();
        let mut volume = disk_listing(&slots, &[]);
        write_at(&mut volume, 54, b"FAT12   ");
        volume
    };
    let of_a_volume_alone = bench.scanned(&fat_volume_listing(&[]));
    assert_eq!(of_a_volume_alone.verdict, "incomplete", "{REQUIREMENT}");
    let names = |native: &NativeScan, name: &str| native.named.iter().any(|named| named == name);
    assert!(names(&of_a_volume_alone, "fat-volume"), "{REQUIREMENT}");
    assert!(
        !names(&of_a_volume_alone, "mbr-partition-table"),
        "{REQUIREMENT}"
    );
    for beside_it in [slot(0x83, 8, 2), slot(0x05, 0, 40), slot(PROTECTIVE, 0, 40)] {
        let native = bench.scanned(&fat_volume_listing(&[beside_it]));
        for name in ["fat-volume", "mbr-partition-table"] {
            assert!(names(&native, name), "{REQUIREMENT}: {beside_it:?}");
        }
    }
    let boot_record_disk_of_short_partitions = disk_listing(
        &[slot(0x83, 8, 3), slot(0x07, 2, 3)],
        &[(8, PLAIN), (2, PLAIN)],
    );
    for (disk, gap, table) in [
        (
            boot_record_disk_of_short_partitions,
            30 * SECTOR,
            "mbr-partition-table",
        ),
        (ordinary_guid_disk(512), 43 * SECTOR, "gpt-partition-table"),
        (ordinary_apple_disk(), 20 * SECTOR, "apple-partition-map"),
    ] {
        let disk = without_bodies(disk);
        let mut holding_text_beside = disk.clone();
        write_at(&mut holding_text_beside, gap, PLAIN);
        for (disk, named) in [(disk, None), (holding_text_beside, Some(table))] {
            let in_a_zip = zip_archive(&[Member::stored("disk", &disk)]);
            let in_a_dmg = image_storing(&disk, false);
            for file in [&disk, &in_a_zip, &in_a_dmg] {
                let native = bench.scanned(file);
                let verdict = if named.is_some() {
                    "incomplete"
                } else {
                    "clean"
                };
                assert_eq!(native.verdict, verdict, "{REQUIREMENT}: {table}");
                assert_eq!(
                    native.named,
                    named.into_iter().collect::<Vec<_>>(),
                    "{REQUIREMENT}: {table}"
                );
            }
        }
    }
    for of_an_unknown_volume in [ordinary_boot_record_disk(), ordinary_guid_disk(4096)] {
        let native = bench.scanned(&without_bodies(of_an_unknown_volume));
        assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}");
        assert_eq!(native.named, [UNRECOGNISED], "{REQUIREMENT}");
    }
}

#[test]
fn a_disk_image_that_starts_as_another_kind_of_file_is_opened_too() {
    const REQUIREMENT: &str = "A Disk Image That Starts As Another Kind Of File Is Opened Too";
    let bench = Bench::named("partition-tables-other-kinds");
    let both = [partition(4, &[FOUND_FIRST]), partition(3, &[FOUND_SECOND])];
    let starting_with = |start: &[u8], at: usize| {
        let mut disk = ordinary_boot_record_disk();
        write_at(&mut disk, at, start);
        disk
    };
    for (start, at) in [
        (b"MZ".as_slice(), 0),
        (b"\x7fELF", 0),
        (b"GIF89a", 0),
        (b"\x89PNG", 0),
        (b"%PDF-1.4", 0),
        (b"PK\x03\x04", 700),
    ] {
        let disk = starting_with(start, at);
        assert_eq!(
            bench.compared_partitions(&disk),
            both,
            "{REQUIREMENT}: {start:?}"
        );
        let native = bench.scanned(&disk);
        assert_eq!(
            native.detections,
            [FOUND_FIRST, FOUND_SECOND],
            "{REQUIREMENT}: {start:?}"
        );
    }

    let mut holding_a_zip = ordinary_boot_record_disk();
    let zip = zip_archive(&[Member::stored("body", THIRD)]);
    write_at(&mut holding_a_zip, 20 * SECTOR, &zip);
    let in_order: Vec<_> = bench
        .objects(&holding_a_zip, &["--every-match"])
        .iter()
        .flat_map(detections)
        .collect();
    assert_eq!(
        in_order,
        [FOUND_FIRST, FOUND_SECOND, FOUND_THIRD],
        "{REQUIREMENT}"
    );

    let map_beside_a_boot_record = |boot_code: &[u8]| {
        let mut disk = ordinary_apple_disk();
        let record = boot_record(b"", &[slot(0x83, 8, 2)]);
        write_at(&mut disk, STATUS_AT, &record[STATUS_AT..]);
        write_at(&mut disk, 100, boot_code);
        disk
    };
    for (boot_code, kind) in [
        (b"".as_slice(), "CL_TYPE_MBR"),
        (b"<html>", "CL_TYPE_APM"),
        (b"PK\x03\x04", "CL_TYPE_APM"),
        (b"PK\x03\x04 MZ", "CL_TYPE_APM"),
    ] {
        let objects = bench.objects(&map_beside_a_boot_record(boot_code), &["--every-match"]);
        assert_eq!(objects[0]["type"], kind, "{REQUIREMENT}: {boot_code:?}");
    }

    let mut refused = starting_with(b"GIF89a", 0);
    refused[STATUS_AT] = 0x13;
    let objects = bench.objects(&refused, &["--every-match"]);
    assert_eq!(objects.len(), 1, "{REQUIREMENT}");
    assert_eq!(objects[0]["type"], "CL_TYPE_GIF", "{REQUIREMENT}");
}

const EMAIL: &[u8] = b"From: a@b.test\nTo: c@d.test\nSubject: s\nMIME-Version: 1.0\n\nbody\n";
const MANY: usize = 40;
const SECTORS_IN_A_RUN: usize = 40;
const SECTORS_BEHIND: usize = 200;

fn guid_disk_that_starts_as(start: &[u8], sector_size: usize) -> Vec<u8> {
    let mut disk = ordinary_guid_disk(sector_size);
    let lines = b"a line of a letter\n".repeat(MANY);
    disk[..SECTOR].copy_from_slice(&[start, &lines].concat()[..SECTOR]);
    disk
}

#[test]
fn a_partition_table_no_other_reading_of_the_image_opens_is_read() {
    const REQUIREMENT: &str = "A Disk Image That Starts As Another Kind Of File Is Opened Too";
    let bench = Bench::named("partition-tables-in-text");
    for sector_size in [512, 4096] {
        for start in [EMAIL, b"a letter\n"] {
            let native = bench.scanned(&guid_disk_that_starts_as(start, sector_size));
            assert_eq!(
                native.detections,
                [FOUND_FIRST, FOUND_SECOND],
                "{REQUIREMENT}: {sector_size}"
            );
        }
    }
}

fn partitioned_disks_of(contents: &[u8]) -> Vec<Vec<u8>> {
    let sectors = contents.len().div_ceil(SECTOR);
    let length = u32::try_from(sectors).unwrap();
    let last = u64::from(length) + 39;
    let mut guid = GuidDisk::of(512, sectors + SECTORS_BEHIND, &[(40, last)]);
    guid.boot_record = boot_record(b"", &[slot(PROTECTIVE, 1, length + 199)]);
    vec![
        disk_holding(
            sectors + SECTORS_BEHIND,
            &[
                (0, &boot_record(b"", &[slot(0xaf, 8, length)])),
                (8, contents),
            ],
        ),
        guid.written(&[(40, contents)]),
        apple_disk(
            512,
            sectors + SECTORS_BEHIND,
            &[listed(b"one", 8, length)],
            &[(8, contents)],
        ),
    ]
}

fn image_storing(disk: &[u8], leaves_zeros_out: bool) -> Vec<u8> {
    let sectors: Vec<_> = disk.chunks(SECTOR).collect();
    let is_zero = |sector: &[u8]| sector.iter().all(|byte| *byte == 0);
    let is_left_out = |at: usize| {
        let stretch = at / SECTORS_IN_A_RUN * SECTORS_IN_A_RUN;
        leaves_zeros_out
            && sectors[stretch..]
                .iter()
                .take(SECTORS_IN_A_RUN)
                .all(|sector| is_zero(sector))
    };
    let numbers: Vec<_> = (0..sectors.len()).collect();
    let whole = numbers
        .chunk_by(|before, next| is_left_out(*before) == is_left_out(*next))
        .fold(Partition::named("whole disk"), |partition, run| {
            let (holding, packed) = if is_left_out(run[0]) {
                (Holding::Zeros, Vec::new())
            } else {
                (
                    Holding::Stored,
                    disk[run[0] * SECTOR..][..run.len() * SECTOR].to_vec(),
                )
            };
            partition.followed_by(holding, run.len(), packed)
        })
        .terminated();
    let mut image = apple_disk_image(&DiskImage::of(vec![whole])).bytes;
    let sectors_stated_at = image.len() - SECTOR + 492;
    let stated = u64::try_from(sectors.len()).unwrap().to_be_bytes();
    write_at(&mut image, sectors_stated_at, &stated);
    image
}

#[test]
fn an_image_that_stores_a_partitioned_disk_as_it_is_is_whole() {
    const REQUIREMENT: &str = "What A Partition Table Lists And The Image Does Not Hold Is Named";
    let bench = Bench::named("partition-tables-in-images");
    let plain = b"a plain text in a partition\n".repeat(MANY);
    let found = [FIRST, &plain].concat();
    for leaves_zeros_out in [false, true] {
        for (number, disk) in partitioned_disks_of(&plain).iter().enumerate() {
            let native = bench.scanned(&image_storing(disk, leaves_zeros_out));
            let case = format!("{REQUIREMENT}: {number}, {leaves_zeros_out}");
            assert_eq!(native.named, NOTHING, "{case}");
            assert_eq!(native.verdict, "clean", "{case}");
        }
        for (number, disk) in partitioned_disks_of(&found).iter().enumerate() {
            let native = bench.scanned(&image_storing(disk, leaves_zeros_out));
            assert_eq!(native.detections, [FOUND_FIRST], "{REQUIREMENT}: {number}");
        }
    }
}

#[test]
fn a_disk_that_ends_in_an_image_s_trailer_is_still_named_when_its_table_is_damaged() {
    const REQUIREMENT: &str = "What A Partition Table Lists And The Image Does Not Hold Is Named";
    let bench = Bench::named("partition-tables-before-a-trailer");
    let turning_back = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 0, 5)]);
    let disk = disk_listing(&[slot(0x05, 10, 20)], &[(10, &turning_back)]);
    for leaves_zeros_out in [false, true] {
        let native = bench.scanned(&image_storing(&disk, leaves_zeros_out));
        let case = format!("{REQUIREMENT}: {leaves_zeros_out}");
        let named = beside_its_tables(&native);
        assert!(named.contains(&DAMAGED.to_owned()), "{case}");
        assert!(named.iter().all(|name| name == DAMAGED), "{case}");
    }
}

#[test]
fn a_volume_with_a_boot_record_of_its_own_is_no_damaged_disk_in_a_partition() {
    const REQUIREMENT: &str = "What A Partition Table Lists And The Image Does Not Hold Is Named";
    let bench = Bench::named("partition-tables-over-volumes");
    let mut volume = HfsPlusVolume::of(vec![File::holding("one", PLAIN)]);
    volume.boot_blocks = vec![0; 2 * SECTOR];
    let mut volume = hfs_plus_volume(&volume).bytes;
    let sectors = u32::try_from(volume.len() / SECTOR).unwrap();
    for first in [0, 1] {
        let record = boot_record(b"", &[slot(0xaf, first, sectors - first)]);
        write_at(&mut volume, 0, &record);
        for (number, disk) in partitioned_disks_of(&volume).iter().enumerate() {
            let native = bench.scanned(disk);
            let case = format!("{REQUIREMENT}: {number}, {first}");
            assert_eq!(beside_its_tables(&native), NOTHING, "{case}");
        }
    }
}
