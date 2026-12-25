use std::collections::BTreeSet;

use debar_platform::input::{InputError, ObjectBytes};

use crate::apple_disk_image::block_table::SECTOR_BYTES;
use crate::apple_disk_image::disk_of_tables::OnTheDisk;
use crate::apple_disk_image::trailer::big_endian_u32;
use crate::file_system_volume::file_system_volume;
use crate::little_endian::Fields;
use crate::object::Object;

const SECTOR: usize = 512;
const SECTOR_SIZES: [u64; 5] = [512, 1024, 2048, 4096, 8192];
const MASTER_BOOT_RECORD_MARK_AT: usize = 510;
const MASTER_BOOT_RECORD_MARK: [u8; 2] = [0x55, 0xaa];
const MASTER_BOOT_RECORD_ENTRIES_AT: usize = 446;
const MASTER_BOOT_RECORD_ENTRY_BYTES: usize = 16;
const KINDS_THAT_HOLD_PARTITIONS: [u8; 3] = [0x05, 0x0f, 0x85];
const KIND_THAT_POINTS_TO_A_GUID_TABLE: u8 = 0xee;
const GUID_HEADER_MARK: &[u8] = b"EFI PART";
const GUID_HEADER_BYTES: usize = 92;
const GUID_ENTRY_BYTES: usize = 48;
const FEWEST_BYTES_BETWEEN_GUID_ENTRIES: u64 = 128;
const APPLE_PARTITION_MARK: &[u8] = b"PM";
const APPLE_PARTITION_ENTRY_BYTES: usize = 16;
const APPLE_DRIVER_MARK: &[u8] = b"ER";
const VOLUME_OF_A_DISC_AT: u64 = 32_769;
const MARKS_OF_A_DISC: [&[u8]; 2] = [b"CD001", b"BEA01"];
const UNITS_FOR_A_PARTITION_LOOKED_UP: u64 = 24;

pub fn every_volume_is_shown_by_a_table(
    disk: &Object<'_>,
    tables: &[OnTheDisk],
) -> Result<bool, InputError> {
    let disk = DiskInTables { disk, tables };
    if disk.volume_at(0, disk.length()) == Volumes::EachShown {
        return Ok(true);
    }
    if disk.is_one_volume()? {
        return Ok(false);
    }
    let volumes = disk
        .volumes_of_the_boot_record()?
        .with(disk.volumes_of_the_guid_tables()?)
        .with(disk.volumes_of_the_apple_maps()?);
    Ok(volumes == Volumes::EachShown)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Volumes {
    NoneFound,
    EachShown,
    NotEachShown,
}

impl Volumes {
    const fn with(self, others: Self) -> Self {
        match (self, others) {
            (Self::NotEachShown, _) | (_, Self::NotEachShown) => Self::NotEachShown,
            (Self::EachShown, _) | (_, Self::EachShown) => Self::EachShown,
            (Self::NoneFound, Self::NoneFound) => Self::NoneFound,
        }
    }
}

struct DiskInTables<'d, 'o> {
    disk: &'d Object<'o>,
    tables: &'d [OnTheDisk],
}

impl DiskInTables<'_, '_> {
    fn length(&self) -> u64 {
        self.disk.length()
    }

    fn read<const BYTES: usize>(&self, at: u64) -> Result<[u8; BYTES], InputError> {
        let mut bytes = [0u8; BYTES];
        let present = usize::try_from(self.length().saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(BYTES);
        if present > 0 {
            self.disk
                .read_at(at, bytes.get_mut(..present).unwrap_or_default())?;
        }
        Ok(bytes)
    }

    fn volume_at(&self, starts_at: u64, length: u64) -> Volumes {
        let ends_at = starts_at.saturating_add(length).min(self.length());
        if starts_at >= ends_at {
            return Volumes::NoneFound;
        }
        let is_shown = self
            .tables
            .partition_point(|table| table.starts_at <= starts_at)
            .checked_sub(1)
            .and_then(|last| self.tables.get(last))
            .is_some_and(|table| table.starts_at == starts_at && table.end() >= ends_at);
        if is_shown {
            Volumes::EachShown
        } else {
            Volumes::NotEachShown
        }
    }

    fn volume_of_sectors(&self, first: u64, count: u64, sector: u64) -> Volumes {
        self.volume_at(first.saturating_mul(sector), count.saturating_mul(sector))
    }

    fn a_partition_is_looked_up(&self) -> Result<(), InputError> {
        self.disk
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PARTITION_LOOKED_UP)
    }

    fn is_one_volume(&self) -> Result<bool, InputError> {
        let mark: [u8; 5] = self.read(VOLUME_OF_A_DISC_AT)?;
        if MARKS_OF_A_DISC.contains(&mark.as_slice()) {
            return Ok(true);
        }
        let start: [u8; SECTOR] = self.read(0)?;
        Ok(file_system_volume(&start, self.disk)?.is_some())
    }

    fn volumes_of_the_boot_record(&self) -> Result<Volumes, InputError> {
        let record: [u8; SECTOR] = self.read(0)?;
        let mut volumes = Volumes::NoneFound;
        let is_marked = record
            .get(MASTER_BOOT_RECORD_MARK_AT..)
            .is_some_and(|mark| mark == MASTER_BOOT_RECORD_MARK);
        if !is_marked {
            return Ok(volumes);
        }
        let entries = record
            .get(MASTER_BOOT_RECORD_ENTRIES_AT..MASTER_BOOT_RECORD_MARK_AT)
            .unwrap_or_default();
        for entry in entries.as_chunks::<MASTER_BOOT_RECORD_ENTRY_BYTES>().0 {
            let kind = entry.get(4).copied().unwrap_or(0);
            let first = u64::from(Fields::of(entry).u32_at(8));
            let count = u64::from(Fields::of(entry).u32_at(12));
            volumes = volumes.with(match kind {
                0 if count == 0 => Volumes::NoneFound,
                KIND_THAT_POINTS_TO_A_GUID_TABLE if self.holds_a_guid_header()? => {
                    Volumes::NoneFound
                }
                KIND_THAT_POINTS_TO_A_GUID_TABLE => Volumes::NotEachShown,
                kind if KINDS_THAT_HOLD_PARTITIONS.contains(&kind) => Volumes::NotEachShown,
                _ => self.volume_of_sectors(first, count, SECTOR_BYTES),
            });
        }
        Ok(volumes)
    }

    fn guid_header(&self, at: u64) -> Result<Option<GuidHeader>, InputError> {
        let bytes: [u8; GUID_HEADER_BYTES] = self.read(at)?;
        Ok(bytes
            .starts_with(GUID_HEADER_MARK)
            .then(|| GuidHeader::of(&bytes)))
    }

    fn holds_a_guid_header(&self) -> Result<bool, InputError> {
        for sector in SECTOR_SIZES {
            if self.guid_header(sector)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn volumes_of_the_guid_tables(&self) -> Result<Volumes, InputError> {
        let mut volumes = Volumes::NoneFound;
        for sector in SECTOR_SIZES {
            let last = self
                .length()
                .checked_div(sector)
                .unwrap_or(0)
                .saturating_sub(1);
            let first = self.guid_header(sector)?;
            let other = first.as_ref().map_or(last, |header| header.other_place);
            for place in BTreeSet::from([1, last, other]) {
                if let Some(header) = self.guid_header(place.saturating_mul(sector))? {
                    volumes = volumes.with(self.volumes_listed_by(&header, sector)?);
                }
                if volumes == Volumes::NotEachShown {
                    return Ok(volumes);
                }
            }
        }
        Ok(volumes)
    }

    fn volumes_listed_by(&self, header: &GuidHeader, sector: u64) -> Result<Volumes, InputError> {
        if header.bytes_between_entries < FEWEST_BYTES_BETWEEN_GUID_ENTRIES {
            return Ok(Volumes::NotEachShown);
        }
        let mut volumes = Volumes::NoneFound;
        for number in 0..header.entries {
            let at = header
                .entries_at
                .saturating_mul(sector)
                .saturating_add(number.saturating_mul(header.bytes_between_entries));
            if at >= self.length() {
                break;
            }
            self.a_partition_is_looked_up()?;
            let entry: [u8; GUID_ENTRY_BYTES] = self.read(at)?;
            let (first, last) = (Fields::of(&entry).u64_at(32), Fields::of(&entry).u64_at(40));
            if (first, last) == (0, 0) {
                continue;
            }
            let count = last.saturating_sub(first).saturating_add(1);
            if last < first {
                return Ok(Volumes::NotEachShown);
            }
            volumes = volumes.with(self.volume_of_sectors(first, count, sector));
            if volumes == Volumes::NotEachShown {
                break;
            }
        }
        Ok(volumes)
    }

    fn volumes_of_the_apple_maps(&self) -> Result<Volumes, InputError> {
        let driver: [u8; 4] = self.read(0)?;
        let said = if driver.starts_with(APPLE_DRIVER_MARK) {
            u64::from(big_endian_u32(&driver, 0) & 0xffff)
        } else {
            0
        };
        let mut volumes = Volumes::NoneFound;
        let mut maps_end_at = 0u64;
        for block in SECTOR_SIZES.into_iter().chain([said]) {
            if block < maps_end_at && block != said {
                continue;
            }
            let map = self.apple_map(block)?;
            volumes = volumes.with(map.volumes);
            if volumes == Volumes::NotEachShown {
                break;
            }
            maps_end_at = maps_end_at.max(map.ends_at);
        }
        Ok(volumes)
    }

    fn apple_map(&self, block: u64) -> Result<AppleMap, InputError> {
        let mut volumes = Volumes::NoneFound;
        let mut number = 1u64;
        let mut entries = 1u64;
        while number <= entries {
            let at = number.saturating_mul(block);
            if at >= self.length() {
                break;
            }
            self.a_partition_is_looked_up()?;
            let entry: [u8; APPLE_PARTITION_ENTRY_BYTES] = self.read(at)?;
            if entry.starts_with(APPLE_PARTITION_MARK) {
                entries = entries.max(u64::from(big_endian_u32(&entry, 4)));
                let first = u64::from(big_endian_u32(&entry, 8));
                let count = u64::from(big_endian_u32(&entry, 12));
                volumes = volumes.with(self.volume_of_sectors(first, count, block));
                if volumes == Volumes::NotEachShown {
                    break;
                }
            }
            number = number.saturating_add(1);
        }
        Ok(AppleMap {
            volumes,
            ends_at: number.saturating_mul(block),
        })
    }
}

struct AppleMap {
    volumes: Volumes,
    ends_at: u64,
}

struct GuidHeader {
    other_place: u64,
    entries_at: u64,
    entries: u64,
    bytes_between_entries: u64,
}

impl GuidHeader {
    fn of(bytes: &[u8]) -> Self {
        let fields = Fields::of(bytes);
        Self {
            other_place: fields.u64_at(32),
            entries_at: fields.u64_at(72),
            entries: u64::from(fields.u32_at(80)),
            bytes_between_entries: u64::from(fields.u32_at(84)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn every_partition_a_map_lists_is_charged_as_it_is_looked_up() {
        const ENTRIES: u32 = 4000;
        let mut disk = vec![0u8; 1024];
        let header = disk.get_mut(SECTOR..).unwrap();
        header
            .get_mut(..8)
            .unwrap()
            .copy_from_slice(GUID_HEADER_MARK);
        for (at, value) in [(72, 2), (80, ENTRIES), (84, 128)] {
            header
                .get_mut(at..at + 4)
                .unwrap()
                .copy_from_slice(&value.to_le_bytes());
        }
        disk.resize(1024 + 128 * usize::try_from(ENTRIES).unwrap(), 0);
        let work = WorkMeter::unlimited();
        let disk = Object::held(disk, work.clone());
        assert!(!every_volume_is_shown_by_a_table(&disk, &[]).unwrap());
        assert!(work.spent() >= u64::from(ENTRIES) * UNITS_FOR_A_PARTITION_LOOKED_UP);
    }
    fn boot_record_listing(kind_of_the_second: u8, sectors_of_the_second: u32) -> Vec<u8> {
        let mut disk = vec![0u8; 8 * SECTOR];
        for (at, kind, first, count) in [
            (446, 0x83, 1u32, 2),
            (462, kind_of_the_second, 4, sectors_of_the_second),
        ] {
            let entry = disk.get_mut(at..).unwrap().first_chunk_mut::<16>().unwrap();
            *entry.get_mut(4).unwrap() = kind;
            entry
                .get_mut(8..12)
                .unwrap()
                .copy_from_slice(&first.to_le_bytes());
            entry
                .get_mut(12..)
                .unwrap()
                .copy_from_slice(&count.to_le_bytes());
        }
        disk.get_mut(MASTER_BOOT_RECORD_MARK_AT..SECTOR)
            .unwrap()
            .copy_from_slice(&MASTER_BOOT_RECORD_MARK);
        disk
    }

    #[test]
    fn a_partition_listed_without_a_kind_is_a_volume_when_it_has_sectors() {
        let first_alone = [OnTheDisk {
            starts_at: 512,
            length: 1024,
        }];
        for (kind, sectors, every_volume_is_shown) in
            [(0, 0, true), (0, 2, false), (0x83, 2, false)]
        {
            let disk = Object::held(boot_record_listing(kind, sectors), WorkMeter::unlimited());
            assert_eq!(
                every_volume_is_shown_by_a_table(&disk, &first_alone).unwrap(),
                every_volume_is_shown,
                "{kind} {sectors}"
            );
        }
    }
}
