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

use debar_formats::{DISKS_OF_ANY_KIND, GUID_PARTITION_TABLES, MASTER_BOOT_RECORDS};
use debar_scan::{ScanSettings, ScanTime};
use numbered_disks::{numbered, sectors_of};
use one_format_scans::OneFormat;
use partition_tables::{GuidDisk, STATUS_AT, boot_record, slot};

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

fn disk_of_many_partitions() -> Vec<u8> {
    let first = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 4, 4)]);
    let second = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 8, 4)]);
    let third = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 12, 4)]);
    let fourth = boot_record(b"", &[slot(0x83, 1, 2)]);
    let table = boot_record(
        b"",
        &[
            slot(0x83, 2, 3),
            slot(0x05, 10, 30),
            slot(0x83, 44, 4),
            slot(0x83, 50, 2),
        ],
    );
    numbered(
        64,
        &[
            (0, &table),
            (10, &first),
            (14, &second),
            (18, &third),
            (22, &fourth),
        ],
    )
}

fn guid_disk_of_many_partitions() -> Vec<u8> {
    let ranges: Vec<_> = (0..40).map(|number| (34 + number, 34 + number)).collect();
    let filled = numbered(80, &[]);
    let pieces: Vec<(usize, &[u8])> = (34..74)
        .map(|sector| (sector, &filled[sector * 512..(sector + 1) * 512]))
        .collect();
    GuidDisk::of(512, 140, &ranges).written(&pieces)
}

#[test]
fn however_little_is_left_for_reading_in_full_what_is_not_scanned_as_it_would_be_is_named() {
    let mut refused = disk_of_many_partitions();
    refused[STATUS_AT] = 1;
    for (number, (opened_as, disk)) in [
        (BOOT_RECORDS, disk_of_many_partitions()),
        (BOOT_RECORDS, refused),
        (GUID_TABLES, guid_disk_of_many_partitions()),
    ]
    .iter()
    .enumerate()
    {
        let unlimited = opened_as.scanned(disk);
        assert!(unlimited.named().is_empty(), "disk {number}");
        let held = (0..=8192).step_by(32).map(Some);
        for most_bytes_held in held.chain([None]) {
            let seen = opened_as.scanned_under(disk, |settings: &mut ScanSettings<'_>| {
                let extra = &mut settings.limits.extra_content;
                match most_bytes_held {
                    Some(most) => extra.most_bytes_held = most,
                    None => extra.longest_added_scan = ScanTime::from_milliseconds(0),
                }
            });
            if seen.named().is_empty() {
                assert!(
                    seen.objects == unlimited.objects,
                    "disk {number}, {most_bytes_held:?}"
                );
            }
        }
    }
}

#[test]
fn no_room_to_remember_what_was_handed_on_is_named() {
    let disk = disk_of_many_partitions();
    let seen = BOOT_RECORDS.scanned_under(&disk, |settings| {
        settings.limits.most_regenerated_reading_memory = Some(0);
    });
    assert_eq!(seen.named(), ["RegeneratedReadingMemory"]);
}

#[test]
fn a_partition_refused_by_a_limit_ends_the_walk_the_reference_makes() {
    let table = boot_record(b"", &[slot(0x83, 8, 30), slot(0x83, 40, 1)]);
    let disk = numbered(64, &[(0, &table)]);
    let largest_scan = u64::try_from(disk.len() + 5 * 512).unwrap();
    let seen = BOOT_RECORDS.scanned_under(&disk, |settings| {
        settings.limits.largest_scan = Some(largest_scan);
    });
    let at = |sectors| {
        let listed = sectors_of(&disk, sectors);
        seen.objects.iter().position(|object| *object == listed)
    };
    let named = seen.named();
    assert!(!named.is_empty() && named.iter().all(|limit| *limit == "LargestScan"));
    assert!(at(8..38).unwrap() < at(40..41).unwrap());
}
