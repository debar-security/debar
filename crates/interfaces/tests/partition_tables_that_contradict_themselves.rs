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
    APPLE_PARTITION_MAPS, DISKS_OF_ANY_KIND, FormatModule, GUID_PARTITION_TABLES,
    GUID_PARTITION_TABLES_OF_LARGER_SECTORS, MASTER_BOOT_RECORDS,
};
use one_format_scans::OneFormat;
use partition_tables::{STATUS_AT, Slot, boot_record, checksum_guid_header, crc32, slot, write_at};

const DISK_BYTES: usize = 1024 * 1024;
const GUID_SECTOR_SIZES: [usize; 5] = [512, 1024, 2048, 4096, 8192];
const APPLE_BLOCK_SIZES: [usize; 4] = [512, 1024, 2048, 4096];
const LARGER_BOOT_RECORD_SECTORS: [usize; 4] = [1024, 2048, 4096, 8192];
const PLACES_START_AT: usize = 256 * 1024;
const PLACE_BYTES: usize = 64 * 1024;
const TEXT_BYTES: usize = 8192;
const ENTRY_BYTES: usize = 128;
const NOBODY: [String; 0] = [];

const TYPED_AS: [OneFormat; 5] = [
    OneFormat {
        modules: &[&MASTER_BOOT_RECORDS],
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (510, &[0x55, 0xaa]),
    },
    OneFormat {
        modules: &[&GUID_PARTITION_TABLES],
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (512, b"EFI PART"),
    },
    OneFormat {
        modules: &[&GUID_PARTITION_TABLES_OF_LARGER_SECTORS],
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (510, &[0x55, 0xaa]),
    },
    OneFormat {
        modules: &[&APPLE_PARTITION_MAPS],
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (512, b"PM\0\0"),
    },
    OneFormat {
        modules: OF_A_KIND_NOTHING_IS_TYPED_AS,
        for_any_kind: &[&DISKS_OF_ANY_KIND],
        typed_by: (0, b"a kind no disk starts as"),
    },
];
const OF_A_KIND_NOTHING_IS_TYPED_AS: &[&dyn FormatModule] = &[&GUID_PARTITION_TABLES];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Description {
    BootRecord(BootRecordWritten),
    FirstGuidHeader { sector_size: usize },
    LastGuidHeader { sector_size: usize },
    AppleMap { block_size: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootRecordWritten {
    ForSectorsOf(usize),
    WithUnknownStatuses,
    WithAnEntryFromTheFirstSectorOn,
    BesideTheMarkOfAVolume,
    ListingARangeThatHoldsNothing,
}

impl Description {
    const fn leaves_something_unread(&self) -> bool {
        matches!(
            self,
            Self::BootRecord(
                BootRecordWritten::WithAnEntryFromTheFirstSectorOn
                    | BootRecordWritten::BesideTheMarkOfAVolume
            )
        )
    }
}

struct Disk {
    bytes: Vec<u8>,
    is_written: Vec<bool>,
}

fn text(name: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of the content of place {name}\n").into_bytes())
        .take(TEXT_BYTES)
        .collect()
}

const fn place(name: usize) -> usize {
    PLACES_START_AT + name * PLACE_BYTES
}

fn in_units(bytes: usize, unit: usize) -> u32 {
    u32::try_from(bytes / unit).unwrap()
}

impl Disk {
    fn blank() -> Self {
        Self {
            bytes: vec![0; DISK_BYTES],
            is_written: vec![false; DISK_BYTES],
        }
    }

    fn write(&mut self, at: usize, bytes: &[u8]) -> Option<()> {
        let written = &mut self.is_written[at..at + bytes.len()];
        if written.contains(&true) {
            return None;
        }
        written.fill(true);
        write_at(&mut self.bytes, at, bytes);
        Some(())
    }

    fn described_by(descriptions: &[Description]) -> Option<Self> {
        let mut disk = Self::blank();
        for (name, description) in descriptions.iter().enumerate() {
            disk.write(place(name), &text(name))?;
            match *description {
                Description::BootRecord(written) => disk.boot_record(written, place(name))?,
                Description::FirstGuidHeader { sector_size } => {
                    disk.guid_header(sector_size, sector_size, place(name))?;
                }
                Description::LastGuidHeader { sector_size } => {
                    disk.guid_header(sector_size, DISK_BYTES - sector_size, place(name))?;
                }
                Description::AppleMap { block_size } => disk.apple_map(block_size, place(name))?,
            }
        }
        Some(disk)
    }

    fn boot_record(&mut self, written: BootRecordWritten, at: usize) -> Option<()> {
        let of = |sector_size: usize| {
            slot(
                0x83,
                in_units(at, sector_size),
                in_units(TEXT_BYTES, sector_size),
            )
        };
        let unknown = |status: u8| Slot {
            status,
            ..slot(0, 0, 0)
        };
        let slots = match written {
            BootRecordWritten::ForSectorsOf(sector_size) => vec![of(sector_size)],
            BootRecordWritten::BesideTheMarkOfAVolume => {
                self.write(1024, b"H+\0\x04")?;
                self.write(1064, &4096u32.to_be_bytes())?;
                vec![of(512)]
            }
            BootRecordWritten::WithUnknownStatuses => {
                vec![of(512), unknown(1), unknown(2), unknown(0x7f)]
            }
            BootRecordWritten::WithAnEntryFromTheFirstSectorOn => {
                vec![of(512), slot(0x83, 0, 0)]
            }
            BootRecordWritten::ListingARangeThatHoldsNothing => vec![Slot {
                holds: 0,
                ..of(512)
            }],
        };
        self.write(STATUS_AT, &boot_record(b"", &slots)[STATUS_AT..])
    }

    fn guid_header(&mut self, sector_size: usize, at: usize, listed: usize) -> Option<()> {
        let wide = |bytes: usize| u64::from(in_units(bytes, sector_size)).to_le_bytes();
        let table_at = listed + PLACE_BYTES / 2;
        let mut table = vec![0u8; ENTRY_BYTES * 4];
        write_at(&mut table, 0, &[0xa2; 32]);
        write_at(&mut table, 32, &wide(listed));
        write_at(&mut table, 40, &wide(listed + TEXT_BYTES - 1));
        let mut header = vec![0u8; 92];
        let is_the_first = at == sector_size;
        write_at(&mut header, 0, b"EFI PART\0\0\x01\0");
        write_at(&mut header, 12, &92u32.to_le_bytes());
        write_at(&mut header, 24, &wide(at));
        write_at(
            &mut header,
            32,
            &wide(if is_the_first {
                DISK_BYTES - sector_size
            } else {
                sector_size
            }),
        );
        write_at(&mut header, 40, &wide(PLACES_START_AT));
        write_at(&mut header, 48, &wide(DISK_BYTES - 2 * sector_size));
        write_at(&mut header, 72, &wide(table_at));
        write_at(&mut header, 80, &4u32.to_le_bytes());
        write_at(&mut header, 84, &128u32.to_le_bytes());
        write_at(&mut header, 88, &crc32(&table).to_le_bytes());
        checksum_guid_header(&mut header);
        self.write(table_at, &table)?;
        self.write(at, &header)
    }

    fn apple_map(&mut self, block_size: usize, listed: usize) -> Option<()> {
        for (number, holds, first, bytes) in [
            (1usize, &b"Apple_partition_map"[..], block_size, block_size),
            (2, b"Apple_HFS", listed, TEXT_BYTES),
        ] {
            let mut entry = vec![0u8; 136];
            write_at(&mut entry, 0, b"PM");
            write_at(&mut entry, 4, &2u32.to_be_bytes());
            write_at(&mut entry, 8, &in_units(first, block_size).to_be_bytes());
            write_at(&mut entry, 12, &in_units(bytes, block_size).to_be_bytes());
            write_at(&mut entry, 48, holds);
            self.write(number * block_size, &entry)?;
        }
        Some(())
    }
}

fn descriptions() -> Vec<Description> {
    let boot_records = [
        BootRecordWritten::ForSectorsOf(512),
        BootRecordWritten::WithUnknownStatuses,
        BootRecordWritten::WithAnEntryFromTheFirstSectorOn,
        BootRecordWritten::BesideTheMarkOfAVolume,
        BootRecordWritten::ListingARangeThatHoldsNothing,
    ]
    .into_iter()
    .chain(LARGER_BOOT_RECORD_SECTORS.map(BootRecordWritten::ForSectorsOf))
    .map(Description::BootRecord);
    boot_records
        .chain(GUID_SECTOR_SIZES.map(|sector_size| Description::FirstGuidHeader { sector_size }))
        .chain(GUID_SECTOR_SIZES.map(|sector_size| Description::LastGuidHeader { sector_size }))
        .chain(APPLE_BLOCK_SIZES.map(|block_size| Description::AppleMap { block_size }))
        .collect()
}

fn disks_with_up_to_three_descriptions() -> Vec<Vec<Description>> {
    let all = descriptions();
    let mut found = Vec::new();
    for (first, one) in all.iter().enumerate() {
        found.push(vec![*one]);
        for (second, other) in all.iter().enumerate().skip(first + 1) {
            found.push(vec![*one, *other]);
            for third in &all[second + 1..] {
                found.push(vec![*one, *other, *third]);
            }
        }
    }
    found
}

#[test]
fn every_description_of_a_disk_is_read_whatever_the_others_say_and_whatever_it_is_typed_as() {
    let mut read = 0usize;
    let mut unread = Vec::new();
    for described in disks_with_up_to_three_descriptions() {
        let Some(disk) = Disk::described_by(&described) else {
            continue;
        };
        for (number, typed_as) in TYPED_AS.iter().enumerate() {
            let seen = typed_as.scanned(&disk.bytes);
            for name in 0..described.len() {
                if !seen.objects.contains(&text(name)) {
                    unread.push((number, described.clone(), name));
                }
            }
            if !described.iter().any(Description::leaves_something_unread) {
                assert_eq!(seen.named(), NOBODY, "{number}: {described:?}");
            }
            read += 1;
        }
    }
    println!("{read} disks read");
    assert!(
        unread.is_empty(),
        "{} {:?}",
        unread.len(),
        &unread[..unread.len().min(12)]
    );
    assert!(read > 2_000, "{read}");
}

#[test]
fn a_second_table_with_the_checksum_and_the_count_of_the_first_is_read_too() {
    for sector_size in GUID_SECTOR_SIZES {
        let described = [
            Description::FirstGuidHeader { sector_size },
            Description::LastGuidHeader { sector_size },
        ];
        let mut disk = Disk::described_by(&described).unwrap();
        let checksum_at = |at: usize| at + 88..at + 92;
        let first = disk.bytes[checksum_at(sector_size)].to_vec();
        let last = DISK_BYTES - sector_size;
        let table_at = place(1) + PLACE_BYTES / 2;
        let table = &mut disk.bytes[table_at..table_at + ENTRY_BYTES * 4];
        forged_to_the_checksum(table, u32::from_le_bytes(first.clone().try_into().unwrap()));
        assert_eq!(crc32(table).to_le_bytes().to_vec(), first);
        disk.bytes[checksum_at(last)].copy_from_slice(&first);
        checksum_guid_header(&mut disk.bytes[last..last + 92]);
        for typed_as in &TYPED_AS {
            let seen = typed_as.scanned(&disk.bytes);
            for name in 0..2 {
                assert!(seen.objects.contains(&text(name)), "{sector_size}, {name}");
            }
        }
    }
}

fn forged_to_the_checksum(table: &mut [u8], checksum: u32) {
    let last = table.len() - 4;
    table[last..].fill(0);
    let of_zeros = crc32(table);
    let mut rows: Vec<(u32, u32)> = (0..32)
        .map(|bit| {
            table[last..].copy_from_slice(&(1u32 << bit).to_le_bytes());
            (crc32(table) ^ of_zeros, 1u32 << bit)
        })
        .collect();
    let mut wanted = checksum ^ of_zeros;
    let mut forged = 0u32;
    for bit in 0..32 {
        let Some(at) = rows.iter().position(|(sum, _)| sum >> bit & 1 == 1) else {
            continue;
        };
        let (sum, set) = rows.swap_remove(at);
        for row in &mut rows {
            if row.0 >> bit & 1 == 1 {
                row.0 ^= sum;
                row.1 ^= set;
            }
        }
        if wanted >> bit & 1 == 1 {
            wanted ^= sum;
            forged ^= set;
        }
    }
    table[last..].copy_from_slice(&forged.to_le_bytes());
}
