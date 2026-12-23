use debar_platform::input::{InputError, ObjectBytes as _};

use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

pub const SECTOR_BYTES: u64 = 512;
const ENTRIES_AT: u64 = 446;
const ENTRY_BYTES: usize = 16;
const ENTRIES: usize = 4;
const MARK_AT: usize = ENTRY_BYTES * ENTRIES;
const MARK: &[u8] = &[0x55, 0xaa];
const MARK_IN_THE_FIRST_SECTOR: u64 = 510;
const NOT_BOOTED: u8 = 0x00;
const BOOTED: u8 = 0x80;
const HOLDS_AT: usize = 4;
const FIRST_SECTOR_AT: usize = 8;
const SECTORS_AT: usize = 12;
const UNITS_FOR_A_RECORD: u64 = 16;
pub const NOTHING: u8 = 0x00;
pub const EXTENDED: u8 = 0x05;
const EXTENDED_READ_BY_BLOCKS: u8 = 0x0f;
const EXTENDED_OF_LINUX: u8 = 0x85;
const GUID_TABLE: u8 = 0xee;
const GUID_TABLE_WITH_A_REAL_BOOT_RECORD: u8 = 0xed;
const PARTITIONS_OF_A_CHAINED_RECORD: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    status: u8,
    pub holds: u8,
    pub first: u64,
    pub sectors: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootRecord {
    pub entries: [Entry; ENTRIES],
    pub is_marked: bool,
    pub is_blank: bool,
}

impl Entry {
    fn read_from(entry: &[u8]) -> Self {
        let [status, holds] =
            [0, HOLDS_AT].map(|field| entry.get(field).copied().unwrap_or_default());
        let fields = Fields::of(entry);
        let [first, sectors] =
            [FIRST_SECTOR_AT, SECTORS_AT].map(|field| u64::from(fields.u32_at(field)));
        Self {
            status,
            holds,
            first,
            sectors,
        }
    }

    pub const fn end(&self) -> u64 {
        self.first.saturating_add(self.sectors)
    }

    pub const fn has_a_known_status(&self) -> bool {
        matches!(self.status, NOT_BOOTED | BOOTED)
    }

    pub const fn stands_for_a_guid_table(&self) -> bool {
        matches!(self.holds, GUID_TABLE | GUID_TABLE_WITH_A_REAL_BOOT_RECORD)
    }

    pub const fn is_extended(&self) -> bool {
        matches!(
            self.holds,
            EXTENDED | EXTENDED_READ_BY_BLOCKS | EXTENDED_OF_LINUX
        )
    }

    pub const fn says_nothing(&self) -> bool {
        self.holds == NOTHING && (self.first == 0 || self.sectors == 0)
    }

    const fn lists_a_partition(&self) -> bool {
        self.holds != NOTHING && self.first > 0
    }
}

pub fn first_sector_is_marked(disk: &Object<'_>) -> Result<bool, InputError> {
    if disk.length() < SHORTEST_DISK {
        return Ok(false);
    }
    let mut mark = [0; MARK.len()];
    disk.read_at(MARK_IN_THE_FIRST_SECTOR, &mut mark)?;
    Ok(mark == MARK)
}

impl BootRecord {
    pub fn at_sector(disk: &Object<'_>, sector: u64) -> Result<Option<Self>, InputError> {
        disk.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
        let at = sector.saturating_mul(SECTOR_BYTES);
        if at.saturating_add(SECTOR_BYTES) > disk.length() {
            return Ok(None);
        }
        let bytes = read_within(
            disk,
            at.saturating_add(ENTRIES_AT),
            SECTOR_BYTES.saturating_sub(ENTRIES_AT),
        )?;
        Ok(bytes.map(|bytes| Self {
            entries: std::array::from_fn(|number| {
                let at = number.saturating_mul(ENTRY_BYTES);
                Entry::read_from(bytes.get(at..).unwrap_or_default())
            }),
            is_marked: bytes.get(MARK_AT..) == Some(MARK),
            is_blank: bytes.iter().all(|byte| *byte == 0),
        }))
    }

    pub fn has_known_statuses_where_partitions_are_listed(&self) -> bool {
        self.entries
            .iter()
            .take(PARTITIONS_OF_A_CHAINED_RECORD)
            .all(Entry::has_a_known_status)
    }

    pub fn lists_a_guid_table_first(&self) -> bool {
        self.entries
            .first()
            .is_some_and(Entry::stands_for_a_guid_table)
    }

    pub fn is_believed_on(&self, disk_length: u64) -> bool {
        let unknown_statuses = self
            .entries
            .iter()
            .filter(|entry| !entry.has_a_known_status())
            .count();
        let most_unknown_statuses = self
            .entries
            .iter()
            .filter(|entry| {
                entry.lists_a_partition() && entry.first.saturating_mul(SECTOR_BYTES) < disk_length
            })
            .count()
            .min(1);
        self.is_marked
            && disk_length >= SHORTEST_DISK
            && unknown_statuses <= most_unknown_statuses
            && self.entries.iter().any(Entry::lists_a_partition)
    }

    pub fn lists_the_whole_disk(&self, disk_length: u64) -> bool {
        self.entries.iter().any(|entry| {
            !entry.stands_for_a_guid_table()
                && entry.first == 0
                && (entry.sectors.saturating_mul(SECTOR_BYTES) >= disk_length
                    || (entry.sectors == 0 && entry.holds != NOTHING))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstSector {
    ListsPartitions(BootRecord),
    StandsForAGuidTable,
    IsNoTable,
}

const SHORTEST_DISK: u64 = 1024;

pub fn first_sector_as_the_reference_checks_it(
    disk: &Object<'_>,
) -> Result<FirstSector, InputError> {
    let length = disk.length();
    if !length.is_multiple_of(SECTOR_BYTES) {
        return Ok(FirstSector::IsNoTable);
    }
    let Some(record) = BootRecord::at_sector(disk, 0)? else {
        return Ok(FirstSector::IsNoTable);
    };
    if record.lists_a_guid_table_first() {
        return Ok(FirstSector::StandsForAGuidTable);
    }
    let checks_out = record.is_marked
        && length >= SHORTEST_DISK
        && record.entries.iter().all(|entry| {
            entry.has_a_known_status() && entry.end().saturating_mul(SECTOR_BYTES) <= length
        });
    Ok(if checks_out {
        FirstSector::ListsPartitions(record)
    } else {
        FirstSector::IsNoTable
    })
}

pub const fn first_sector() -> ObjectWindow {
    ObjectWindow {
        offset: 0,
        length: SECTOR_BYTES,
    }
}
