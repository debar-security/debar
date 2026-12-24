#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/one_format_scans.rs"]
mod one_format_scans;
#[path = "../../../acceptance/src/partition_tables.rs"]
#[allow(dead_code)]
mod partition_tables;

use std::ops::Range;

use debar_formats::{
    APPLE_PARTITION_MAPS, DISKS_OF_ANY_KIND, GUID_PARTITION_TABLES,
    GUID_PARTITION_TABLES_OF_LARGER_SECTORS, MASTER_BOOT_RECORDS,
};
use debar_scan::{NotScannedCause, Verdict};
use one_format_scans::{OneFormat, Scanned};
use partition_tables::{
    AppleRange, GUID_ENTRIES, GuidDisk, SECTOR, STATUS_AT, apple_disk, boot_record, disk_holding,
    slot,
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
const DAMAGED: &str = "DamagedStructure";
const NOBODY: [String; 0] = [];

fn text(name: usize, sectors: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of partition {name}\n").into_bytes())
        .take(sectors * SECTOR)
        .collect()
}

fn text_in(disk: &[u8], sectors: Range<usize>) -> &[u8] {
    &disk[sectors.start * SECTOR..sectors.end * SECTOR]
}

struct Disk {
    opened_as: OneFormat,
    bytes: Vec<u8>,
    contents: Vec<Vec<u8>>,
    tables: Vec<Range<usize>>,
    last_listed: usize,
}

fn disk_with_a_chain() -> Disk {
    let contents: Vec<_> = (1..=7).map(|name| text(name, 2 + name % 3)).collect();
    let first_record = boot_record(b"", &[slot(0x83, 1, 4), slot(0x05, 8, 8)]);
    let second_record = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 16, 8)]);
    let third_record = boot_record(b"", &[slot(0x83, 1, 3)]);
    let table = [
        slot(0x07, 2, 3),
        slot(0x05, 10, 30),
        slot(0x0c, 44, 4),
        slot(0x0b, 50, 2),
    ];
    let bytes = disk_holding(
        64,
        &[
            (0, &boot_record(b"boot code", &table)),
            (2, &contents[0]),
            (10, &first_record),
            (11, &contents[1]),
            (18, &second_record),
            (19, &contents[2]),
            (26, &third_record),
            (27, &contents[3]),
            (44, &contents[4]),
            (50, &contents[5]),
            (57, &contents[6]),
        ],
    );
    let record = |sector: usize| sector * SECTOR + STATUS_AT..sector * SECTOR + 510;
    Disk {
        opened_as: BOOT_RECORDS,
        contents: vec![
            text_in(&bytes, 0..1).to_vec(),
            text_in(&bytes, 2..5).to_vec(),
            text_in(&bytes, 10..11).to_vec(),
            text_in(&bytes, 11..15).to_vec(),
            text_in(&bytes, 18..19).to_vec(),
            text_in(&bytes, 19..21).to_vec(),
            text_in(&bytes, 26..27).to_vec(),
            text_in(&bytes, 27..30).to_vec(),
            text_in(&bytes, 44..48).to_vec(),
            text_in(&bytes, 50..52).to_vec(),
            text_in(&bytes, 52..64).to_vec(),
            text_in(&bytes, 57..64).to_vec(),
        ],
        tables: vec![record(0), record(10), record(18), record(26)],
        last_listed: 52 * SECTOR,
        bytes,
    }
}

fn disk_with_a_chain_the_reference_refuses() -> Disk {
    let mut disk = disk_with_a_chain();
    disk.bytes[STATUS_AT] = 0x01;
    disk.contents[0] = text_in(&disk.bytes, 0..1).to_vec();
    disk
}

fn guid_disk(sector_size: usize) -> Disk {
    let sectors_of_a_table = 128 * GUID_ENTRIES / sector_size;
    let start = 2 + sectors_of_a_table;
    let total = start + 24 + sectors_of_a_table + 1;
    let of_text = |name: usize, sectors: usize| text(name, sectors * sector_size / SECTOR);
    let contents = [of_text(1, 3), of_text(2, 2), of_text(3, 4), of_text(4, 1)];
    let at = |sector: usize| u64::try_from(start + sector).unwrap();
    let disk = GuidDisk::of(
        sector_size,
        total,
        &[(at(0), at(2)), (at(8), at(11)), (at(5), at(6))],
    );
    let bytes = disk.written(&[
        (start, &contents[0]),
        (start + 5, &contents[1]),
        (start + 8, &contents[2]),
        (start + 15, &contents[3]),
    ]);
    let in_bytes = |sectors: Range<usize>| {
        bytes[sectors.start * sector_size..sectors.end * sector_size].to_vec()
    };
    let header = |sector: usize| sector * sector_size + 8..sector * sector_size + 92;
    Disk {
        opened_as: if sector_size == SECTOR {
            GUID_TABLES
        } else {
            LARGER_GUID_TABLES
        },
        contents: vec![
            bytes[..SECTOR].to_vec(),
            in_bytes(1..2),
            in_bytes(2..start),
            contents[0].clone(),
            contents[1].clone(),
            contents[2].clone(),
            in_bytes(start + 12..total - 1 - sectors_of_a_table),
            in_bytes(start + 15..total - 1 - sectors_of_a_table),
            in_bytes(total - 1 - sectors_of_a_table..total - 1),
            in_bytes(total - 1..total),
        ],
        tables: vec![
            header(1),
            2 * sector_size..2 * sector_size + 3 * 128,
            header(total - 1),
        ],
        last_listed: (start + 12) * sector_size,
        bytes,
    }
}

const fn range(name: &'static [u8], first: u32, blocks: u32) -> AppleRange {
    AppleRange {
        name,
        holds: b"Apple_HFS",
        first,
        blocks,
    }
}

fn apple_disk_of_small_blocks() -> Disk {
    let contents: Vec<_> = (1..=4).map(|name| text(name, 1 + name)).collect();
    let bytes = apple_disk(
        512,
        40,
        &[
            range(b"one", 8, 2),
            range(b"two", 20, 4),
            range(b"three", 14, 3),
        ],
        &[
            (8, &contents[0]),
            (14, &contents[1]),
            (20, &contents[2]),
            (30, &contents[3]),
        ],
    );
    Disk {
        opened_as: APPLE_MAPS,
        contents: vec![
            text_in(&bytes, 0..1).to_vec(),
            text_in(&bytes, 1..2).to_vec(),
            text_in(&bytes, 2..3).to_vec(),
            text_in(&bytes, 3..4).to_vec(),
            text_in(&bytes, 4..5).to_vec(),
            contents[0].clone(),
            contents[1].clone(),
            contents[2].clone(),
            text_in(&bytes, 24..40).to_vec(),
            text_in(&bytes, 30..40).to_vec(),
        ],
        tables: (1..5)
            .map(|block| block * SECTOR + 4..block * SECTOR + 80)
            .collect(),
        last_listed: 24 * SECTOR,
        bytes,
    }
}

fn disks() -> Vec<Disk> {
    vec![
        disk_with_a_chain(),
        guid_disk(512),
        guid_disk(1024),
        guid_disk(4096),
        apple_disk_of_small_blocks(),
    ]
}

fn disks_and_a_refused_one() -> Vec<Disk> {
    let mut all = disks();
    all.push(disk_with_a_chain_the_reference_refuses());
    all
}

impl Disk {
    fn scanned(&self) -> Scanned {
        self.opened_as.scanned(&self.bytes)
    }

    fn is_handed_on_behind_its_zeros_too(&self, contents: &[u8]) -> bool {
        let differ_by_zeros = |whole: &[u8], behind: &[u8]| {
            whole
                .strip_suffix(behind)
                .is_some_and(|before| !before.is_empty() && before.iter().all(|byte| *byte == 0))
        };
        self.contents
            .iter()
            .any(|other| differ_by_zeros(contents, other) || differ_by_zeros(other, contents))
    }

    fn texts(&self) -> impl Iterator<Item = Range<usize>> {
        self.contents
            .iter()
            .filter(|contents| contents.starts_with(b"line 0 of partition"))
            .map(|contents| {
                let start = (0..self.bytes.len())
                    .step_by(SECTOR)
                    .find(|at| self.bytes[*at..].starts_with(contents))
                    .unwrap();
                start..start + contents.len()
            })
    }
}

#[test]
fn everything_on_a_disk_is_handed_on_once() {
    for (number, disk) in disks_and_a_refused_one().iter().enumerate() {
        let seen = disk.scanned();
        for (part, contents) in disk.contents.iter().enumerate() {
            let times = disk
                .contents
                .iter()
                .filter(|other| *other == contents)
                .count();
            assert_eq!(
                seen.times_holding(contents),
                times,
                "disk {number}, part {part}"
            );
        }
        assert_eq!(seen.objects.len(), disk.contents.len(), "disk {number}");
        assert_eq!(seen.named(), NOBODY, "disk {number}");
        assert_eq!(seen.report.verdict, Verdict::NothingFound, "disk {number}");
    }
}

#[test]
fn a_part_a_module_forgets_is_named_whichever_it_is() {
    for (number, disk) in disks_and_a_refused_one().iter().enumerate() {
        for the_part in 0..disk.contents.len() {
            let report = disk
                .opened_as
                .scanned_forgetting(&disk.bytes, the_part)
                .report;
            assert_eq!(
                report.verdict,
                Verdict::NotWhollyScanned,
                "disk {number}, part {the_part}"
            );
            assert!(
                report
                    .not_scanned
                    .iter()
                    .all(|named| named.cause == NotScannedCause::NotAccountedFor),
                "disk {number}, part {the_part}: {:?}",
                report.not_scanned
            );
        }
    }
}

#[test]
fn a_part_taken_as_scanned_and_never_handed_on_is_named_because_the_whole_disk_is_in_use() {
    for (number, disk) in disks().iter().enumerate() {
        for (the_part, contents) in disk.contents.iter().enumerate() {
            if disk.is_handed_on_behind_its_zeros_too(contents) {
                continue;
            }
            let seen = disk
                .opened_as
                .scanned_settling_what_it_forgets(&disk.bytes, the_part);
            assert_eq!(
                seen.report.verdict,
                Verdict::NotWhollyScanned,
                "disk {number}, part {the_part}"
            );
        }
    }
}

fn every_sector_of_text_is_seen(disk: &Disk, bytes: &[u8], seen: &Scanned) -> bool {
    let holds =
        |object: &[u8], sector: &[u8]| object.chunks(SECTOR).any(|held| held.starts_with(sector));
    disk.texts().all(|text| {
        let left = text.end.min(bytes.len()).saturating_sub(text.start);
        bytes[text.start.min(bytes.len())..][..left]
            .chunks(SECTOR)
            .all(|sector| seen.objects.iter().any(|object| holds(object, sector)))
    })
}

#[test]
fn a_byte_changed_in_the_tables_never_hides_a_partition_silently() {
    let mut silent = Vec::new();
    for (number, disk) in [
        disk_with_a_chain(),
        guid_disk(512),
        apple_disk_of_small_blocks(),
    ]
    .iter()
    .enumerate()
    {
        for at in disk.tables.iter().cloned().flatten() {
            for flip in [0x01, 0x80, 0xff] {
                let mut bytes = disk.bytes.clone();
                bytes[at] ^= flip;
                let seen = disk.opened_as.scanned(&bytes);
                if seen.report.verdict == Verdict::NothingFound
                    && !every_sector_of_text_is_seen(disk, &bytes, &seen)
                {
                    silent.push((number, at, flip));
                }
            }
        }
    }
    assert_eq!(silent, []);
}

#[test]
fn a_disk_cut_short_is_scanned_as_far_as_it_goes_and_never_passes_as_scanned() {
    for (number, disk) in disks().iter().enumerate() {
        let is_too_large_for_every_cut = disk.bytes.len() > 400 * SECTOR;
        if is_too_large_for_every_cut {
            continue;
        }
        let last_listed = disk.last_listed;
        for length in (2 * SECTOR..last_listed).step_by(SECTOR / 2) {
            let bytes = &disk.bytes[..length];
            let seen = disk.opened_as.scanned(bytes);
            assert!(
                every_sector_of_text_is_seen(disk, bytes, &seen),
                "disk {number} cut to {length}"
            );
            assert_eq!(
                seen.report.verdict,
                Verdict::NotWhollyScanned,
                "disk {number} cut to {length}"
            );
            assert_eq!(seen.named(), [DAMAGED], "disk {number} cut to {length}");
        }
    }
}
