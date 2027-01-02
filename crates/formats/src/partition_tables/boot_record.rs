use debar_platform::input::{InputError, ObjectBytes as _};

use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::linux_kernel;

pub const SECTOR_BYTES: u64 = 512;
pub const ENTRIES_AT: u64 = 446;
const ENTRY_BYTES: usize = 16;
const ENTRIES: usize = 4;
const MARK_AT: usize = ENTRY_BYTES * ENTRIES;
pub const MARK: &[u8] = &[0x55, 0xaa];
pub const MARK_THE_OTHER_WAY_ROUND: &[u8] = &[0xaa, 0x55];
pub const MARK_IN_THE_FIRST_SECTOR: u64 = 510;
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
const ENTRIES_THAT_MUST_START_ON_THE_DISK: usize = 2;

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
    is_marked_the_other_way_round: bool,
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

    fn first_the_other_way_round(&self) -> u64 {
        u32::try_from(self.first).map_or(u64::MAX, |first| u64::from(first.swap_bytes()))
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

    pub const fn lists_no_sector_at_all(&self) -> bool {
        self.holds == NOTHING && self.sectors == 0
    }

    pub const fn window(&self) -> ObjectWindow {
        self.window_behind(0)
    }

    pub const fn window_behind(&self, sector: u64) -> ObjectWindow {
        ObjectWindow {
            offset: sector
                .saturating_add(self.first)
                .saturating_mul(SECTOR_BYTES),
            length: self.sectors.saturating_mul(SECTOR_BYTES),
        }
    }

    const fn lists_no_sector(&self) -> bool {
        self.says_nothing() || self.sectors == 0 && !self.is_extended()
    }

    pub const fn says_something(&self) -> bool {
        !self.says_nothing() && !self.stands_for_a_guid_table()
    }

    const fn lists_a_partition(&self) -> bool {
        self.holds != NOTHING && self.first > 0
    }

    const fn lists_at_most_what_it_stands_in(&self) -> bool {
        self.first == 0
            && (self.says_nothing() || !self.is_extended() && !self.stands_for_a_guid_table())
    }

    const fn starts_on(&self, disk_length: u64) -> bool {
        self.first > 0 && self.first.saturating_mul(SECTOR_BYTES) < disk_length
    }

    const fn lies_on(&self, disk_length: u64, sector_size: u64) -> bool {
        self.first > 0 && self.end().saturating_mul(sector_size) <= disk_length
    }

    const fn has_its_middle_on(&self, disk_length: u64, sector_size: u64) -> bool {
        let twice_its_middle = self.first.saturating_add(self.end());
        twice_its_middle.saturating_mul(sector_size) < disk_length.saturating_mul(2)
    }
}

impl BootRecord {
    pub fn at_sector(disk: &Object<'_>, sector: u64) -> Result<Option<Self>, InputError> {
        Self::at(disk, sector.saturating_mul(SECTOR_BYTES))
    }

    pub fn at(disk: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        disk.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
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
            is_marked_the_other_way_round: bytes.get(MARK_AT..) == Some(MARK_THE_OTHER_WAY_ROUND),
        }))
    }

    pub const fn is_marked_either_way(&self) -> bool {
        self.is_marked || self.is_marked_the_other_way_round
    }

    pub fn is_blank_at(disk: &Object<'_>, at: u64) -> Result<bool, InputError> {
        let sector = read_within(disk, at, SECTOR_BYTES)?;
        Ok(sector.is_some_and(|sector| sector.iter().all(|byte| *byte == 0)))
    }

    pub fn is_code_of_a_linux_kernel_on(&self, disk: &Object<'_>) -> Result<bool, InputError> {
        if !self.entries.iter().all(Entry::has_a_known_status) {
            return linux_kernel::is_marked_in(disk);
        }
        let [others @ .., last] = &self.entries;
        if others.iter().all(Entry::says_nothing) {
            return linux_kernel::states_its_header_where_the_last_entry_is(disk, last);
        }
        self.is_the_header_of_a_kernel_too_short_for_its_last_entry(disk)
    }

    pub fn is_the_header_of_a_kernel_too_short_for_its_last_entry(
        &self,
        disk: &Object<'_>,
    ) -> Result<bool, InputError> {
        let [others @ .., last] = &self.entries;
        if !self.is_marked
            || !others.iter().all(Entry::lists_no_sector)
            || last.lies_on(disk.length(), SECTOR_BYTES)
        {
            return Ok(false);
        }
        linux_kernel::states_its_header_where_the_last_entry_is(disk, last)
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

    pub fn lists_at_most_the_volume_it_starts(&self) -> bool {
        self.entries
            .iter()
            .all(Entry::lists_at_most_what_it_stands_in)
    }

    pub fn is_read_whatever_its_statuses_on(&self, disk_length: u64) -> bool {
        let lists_something_there = |starts_at: fn(&Entry) -> u64| {
            let starts_there =
                |entry: &Entry| starts_at(entry).saturating_mul(SECTOR_BYTES) < disk_length;
            self.entries
                .iter()
                .take(ENTRIES_THAT_MUST_START_ON_THE_DISK)
                .all(starts_there)
                && self
                    .entries
                    .iter()
                    .any(|entry| entry.sectors != 0 && starts_there(entry))
        };
        self.is_marked_either_way() && lists_something_there(|entry| entry.first)
            || self.is_marked_the_other_way_round
                && lists_something_there(Entry::first_the_other_way_round)
    }

    pub fn is_believed_on(&self, disk_length: u64) -> bool {
        let every_status_is_known = self.entries.iter().all(Entry::has_a_known_status);
        self.is_marked
            && disk_length >= SHORTEST_DISK
            && self.entries.iter().any(|entry| {
                !entry.says_nothing() && entry.starts_on(disk_length)
                    || every_status_is_known && entry.lists_a_partition()
            })
    }

    pub fn lists_only_what_lies_on(&self, disk_length: u64, sector_size: u64) -> bool {
        self.entries
            .iter()
            .filter(|entry| entry.says_something())
            .all(|entry| entry.lies_on(disk_length, sector_size))
    }

    pub fn may_be_of_sectors_of(&self, sector_size: u64, disk_length: u64) -> bool {
        let is_there = |entry: &&Entry| entry.has_its_middle_on(disk_length, sector_size);
        let listed = || {
            self.entries
                .iter()
                .filter(|entry| entry.says_something() && entry.starts_on(disk_length))
        };
        listed().any(|entry| is_there(&entry))
            && listed()
                .filter(|entry| entry.lists_a_partition())
                .all(|entry| is_there(&entry))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstSector {
    ListsPartitions(BootRecord),
    StandsForAGuidTable,
    IsNoTable,
}

pub const SHORTEST_DISK: u64 = 1024;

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
