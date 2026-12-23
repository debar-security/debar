use debar_platform::input::{InputError, ObjectBytes};

use crate::apple_disk_image::block_table::SECTOR_BYTES;
use crate::apple_disk_image::disk_of_tables::OnTheDisk;
use crate::apple_disk_image::trailer::big_endian_u32;
use crate::file_system_volume::file_system_volume;
use crate::little_endian::Fields;
use crate::object::Object;

const SECTOR: usize = 512;
const MASTER_BOOT_RECORD_MARK_AT: usize = 510;
const MASTER_BOOT_RECORD_MARK: [u8; 2] = [0x55, 0xaa];
const MASTER_BOOT_RECORD_ENTRIES_AT: usize = 446;
const MASTER_BOOT_RECORD_ENTRY_BYTES: usize = 16;
const KINDS_THAT_HOLD_PARTITIONS: [u8; 3] = [0x05, 0x0f, 0x85];
const KIND_THAT_POINTS_TO_A_GUID_TABLE: u8 = 0xee;
const GUID_TABLE_MARK: &[u8] = b"EFI PART";
const LARGER_SECTOR_BYTES: u64 = 4096;
const GUID_TABLE_ENTRY_BYTES: usize = 48;
const FEWEST_BYTES_OF_A_GUID_TABLE_ENTRY: u64 = 128;
const APPLE_PARTITION_MARK: &[u8] = b"PM";
const APPLE_DRIVER_MARK: &[u8] = b"ER";
const VOLUME_OF_A_DISC_AT: u64 = 32_769;
const MARKS_OF_A_DISC: [&[u8]; 2] = [b"CD001", b"BEA01"];
const UNITS_FOR_A_PARTITION_LOOKED_UP: u64 = 24;

pub fn every_volume_is_a_table(
    disk: &Object<'_>,
    tables: &[OnTheDisk],
) -> Result<bool, InputError> {
    let partitioned = Partitioned { disk, tables };
    let mut first = [0u8; SECTOR];
    partitioned.read(0, &mut first)?;
    let mut volume_mark = [0u8; 5];
    partitioned.read(VOLUME_OF_A_DISC_AT, &mut volume_mark)?;
    if file_system_volume(disk)?.is_some() || MARKS_OF_A_DISC.contains(&volume_mark.as_slice()) {
        return Ok(partitioned.is_a_table(0, disk.length()));
    }
    Ok(partitioned.master_boot_record(&first)? && partitioned.apple_partition_map(&first)?)
}

struct Partitioned<'d, 'o> {
    disk: &'d Object<'o>,
    tables: &'d [OnTheDisk],
}

impl Partitioned<'_, '_> {
    fn read(&self, at: u64, into: &mut [u8]) -> Result<(), InputError> {
        let present = usize::try_from(self.disk.length().saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(into.len());
        if present == 0 {
            return Ok(());
        }
        self.disk
            .read_at(at, into.get_mut(..present).unwrap_or_default())
    }

    fn is_a_table(&self, starts_at: u64, length: u64) -> bool {
        let ends_at = starts_at.saturating_add(length).min(self.disk.length());
        if starts_at >= ends_at {
            return true;
        }
        self.tables
            .binary_search_by_key(&starts_at, |table| table.starts_at)
            .ok()
            .and_then(|found| self.tables.get(found))
            .is_some_and(|table| table.end() >= ends_at)
    }

    fn sectors_are_a_table(&self, first: u64, count: u64, sector: u64) -> bool {
        self.is_a_table(first.saturating_mul(sector), count.saturating_mul(sector))
    }

    fn a_partition_is_looked_up(&self) -> Result<(), InputError> {
        self.disk
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PARTITION_LOOKED_UP)
    }

    fn master_boot_record(&self, first: &[u8]) -> Result<bool, InputError> {
        let is_marked = first
            .get(MASTER_BOOT_RECORD_MARK_AT..)
            .is_some_and(|mark| mark == MASTER_BOOT_RECORD_MARK);
        if !is_marked {
            return self.guid_table(false);
        }
        let mut points_to_a_guid_table = false;
        let entries = first
            .get(MASTER_BOOT_RECORD_ENTRIES_AT..MASTER_BOOT_RECORD_MARK_AT)
            .unwrap_or_default();
        for entry in entries.as_chunks::<MASTER_BOOT_RECORD_ENTRY_BYTES>().0 {
            let kind = entry.get(4).copied().unwrap_or(0);
            if kind == KIND_THAT_POINTS_TO_A_GUID_TABLE {
                points_to_a_guid_table = true;
                continue;
            }
            if KINDS_THAT_HOLD_PARTITIONS.contains(&kind) {
                return Ok(false);
            }
            let starts_at = u64::from(Fields::of(entry).u32_at(8));
            let count = u64::from(Fields::of(entry).u32_at(12));
            if kind != 0 && !self.sectors_are_a_table(starts_at, count, SECTOR_BYTES) {
                return Ok(false);
            }
        }
        self.guid_table(points_to_a_guid_table)
    }

    fn guid_table(&self, is_pointed_to: bool) -> Result<bool, InputError> {
        let mut header = [0u8; SECTOR];
        self.read(SECTOR_BYTES, &mut header)?;
        if !header.starts_with(GUID_TABLE_MARK) {
            let mut mark = [0u8; GUID_TABLE_MARK.len()];
            self.read(LARGER_SECTOR_BYTES, &mut mark)?;
            return Ok(!is_pointed_to && mark != GUID_TABLE_MARK);
        }
        let entries_at = wide_at(&header, 72).saturating_mul(SECTOR_BYTES);
        let entry_bytes = u64::from(Fields::of(&header).u32_at(84));
        if entry_bytes < FEWEST_BYTES_OF_A_GUID_TABLE_ENTRY {
            return Ok(false);
        }
        for number in 0..u64::from(Fields::of(&header).u32_at(80)) {
            let at = entries_at.saturating_add(number.saturating_mul(entry_bytes));
            if at >= self.disk.length() {
                break;
            }
            self.a_partition_is_looked_up()?;
            let mut entry = [0u8; GUID_TABLE_ENTRY_BYTES];
            self.read(at, &mut entry)?;
            let (kind, _) = entry.split_at(16);
            let first = wide_at(&entry, 32);
            let last = wide_at(&entry, 40);
            let count = last.saturating_sub(first).saturating_add(1);
            let is_used = kind.iter().any(|byte| *byte != 0);
            if is_used && !self.sectors_are_a_table(first, count, SECTOR_BYTES) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn apple_partition_map(&self, first: &[u8]) -> Result<bool, InputError> {
        let said = if first.starts_with(APPLE_DRIVER_MARK) {
            u64::from(big_endian_u32(first, 0) & 0xffff)
        } else {
            SECTOR_BYTES
        };
        for sector in [SECTOR_BYTES, said] {
            let mut entry = [0u8; 16];
            self.read(sector, &mut entry)?;
            if !entry.starts_with(APPLE_PARTITION_MARK) {
                continue;
            }
            for number in 1..=u64::from(big_endian_u32(&entry, 4)) {
                let at = number.saturating_mul(sector);
                if at >= self.disk.length() {
                    break;
                }
                self.a_partition_is_looked_up()?;
                self.read(at, &mut entry)?;
                let starts_at = u64::from(big_endian_u32(&entry, 8));
                let count = u64::from(big_endian_u32(&entry, 12));
                if entry.starts_with(APPLE_PARTITION_MARK)
                    && !self.sectors_are_a_table(starts_at, count, sector)
                {
                    return Ok(false);
                }
            }
            break;
        }
        Ok(true)
    }
}

fn wide_at(bytes: &[u8], at: usize) -> u64 {
    let fields = Fields::of(bytes);
    let low = u64::from(fields.u32_at(at));
    let high = u64::from(fields.u32_at(at.saturating_add(4)));
    (high << u32::BITS) | low
}
