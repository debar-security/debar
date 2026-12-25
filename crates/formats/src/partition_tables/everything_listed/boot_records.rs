use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::boot_record::{BootRecord, Entry, NOTHING, SECTOR_BYTES};
use crate::partition_tables::everything_listed::{
    EverythingListed, InTheDisk, ReadAs, TablesToRead, holds_a_guid_header,
};
use crate::partition_tables::guid_header::SECTOR_SIZES;

const BEHIND_THE_BOOT_RECORD: u64 = 1;

struct ChainOfRecords {
    starts_at: u64,
    next: Option<u64>,
    turned_at: u64,
    steps_to_the_turn: u64,
    steps: u64,
}

struct ReadWithSectorsOf {
    sector_size: u64,
    is_damaged: bool,
    leads_to_a_chained_record: bool,
}

pub fn boot_records_read(
    disk: &Object<'_>,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    let Some(record) = BootRecord::at_sector(disk, 0)? else {
        return Ok(());
    };
    let mut one_is_whole = false;
    for sector_size in SECTOR_SIZES {
        let is_of_larger_sectors = sector_size > SECTOR_BYTES;
        if is_of_larger_sectors && !record.may_be_of_sectors_of(sector_size, disk.length()) {
            continue;
        }
        let mut read = ReadWithSectorsOf {
            sector_size,
            is_damaged: false,
            leads_to_a_chained_record: false,
        };
        read.record(&record, disk, listed)?;
        one_is_whole |= !read.is_damaged
            && (!is_of_larger_sectors
                || read.leads_to_a_chained_record
                    && record.lists_only_what_lies_on(disk.length(), sector_size));
    }
    listed.is_damaged |= !one_is_whole && !record.is_code_of_a_linux_kernel_on(disk)?;
    Ok(())
}

impl ReadWithSectorsOf {
    const fn read_as(&self) -> ReadAs {
        if self.sector_size == SECTOR_BYTES {
            ReadAs::TheTableIsWritten
        } else {
            ReadAs::ItMayBeMeantToo
        }
    }

    fn record(
        &mut self,
        record: &BootRecord,
        disk: &Object<'_>,
        listed: &mut EverythingListed,
    ) -> Result<(), ModuleError> {
        for entry in record.entries {
            if entry.stands_for_a_guid_table() {
                self.is_damaged |= !holds_a_guid_header(disk, TablesToRead::OnTheWholeDisk)?;
                if entry.first > BEHIND_THE_BOOT_RECORD {
                    let window = self.window_of(entry, 0, listed);
                    listed.may_reach_into_a_guid_table.push(window);
                }
            } else if entry.is_extended() {
                self.chain(disk, entry, listed)?;
            } else {
                self.primary_partition(entry, listed)?;
            }
        }
        Ok(())
    }

    fn primary_partition(
        &mut self,
        entry: Entry,
        listed: &mut EverythingListed,
    ) -> Result<(), ModuleError> {
        let window = self.window_of(entry, 0, listed);
        let reaches_the_end = window.end() >= listed.disk_length;
        if self.sector_size > SECTOR_BYTES && reaches_the_end && !entry.says_nothing() {
            self.is_damaged |= window.end() > listed.stated_length;
            listed.may_reach_into_a_guid_table.push(window);
            return Ok(());
        }
        self.partition(entry, 0, listed)
    }

    fn partition(
        &mut self,
        entry: Entry,
        record_at: u64,
        listed: &mut EverythingListed,
    ) -> Result<(), ModuleError> {
        if entry.says_nothing() {
            return Ok(());
        }
        let window = self.window_of(entry, record_at, listed);
        let found = listed.partition_read_as(self.read_as(), window)?;
        self.is_damaged |= found == InTheDisk::NotAllOfIt && entry.holds != NOTHING;
        Ok(())
    }

    fn window_of(&self, entry: Entry, record_at: u64, listed: &EverythingListed) -> ObjectWindow {
        let offset = record_at
            .saturating_add(entry.first)
            .saturating_mul(self.sector_size);
        let length = if entry.sectors == 0 {
            listed.disk_length.saturating_sub(offset).max(1)
        } else {
            entry.sectors.saturating_mul(self.sector_size)
        };
        ObjectWindow { offset, length }
    }

    fn chain(
        &mut self,
        disk: &Object<'_>,
        extended: Entry,
        listed: &mut EverythingListed,
    ) -> Result<(), ModuleError> {
        let mut chain = ChainOfRecords {
            starts_at: extended.first,
            next: Some(extended.first),
            turned_at: extended.first,
            steps_to_the_turn: 1,
            steps: 0,
        };
        while let Some(record_at) = chain.next.take() {
            let Some(record) = self.record_at(disk, record_at)? else {
                self.is_damaged = true;
                return Ok(());
            };
            if !record.is_marked {
                let is_an_empty_chain = record_at == extended.first
                    && BootRecord::is_blank_at(disk, record_at.saturating_mul(self.sector_size))?;
                self.is_damaged |= !is_an_empty_chain;
                return Ok(());
            }
            self.leads_to_a_chained_record = true;
            listed.table(ObjectWindow {
                offset: record_at.saturating_mul(self.sector_size),
                length: SECTOR_BYTES,
            })?;
            for entry in record.entries {
                if !entry.is_extended() {
                    self.partition(entry, record_at, listed)?;
                } else if chain.next.is_some() {
                    self.is_damaged = true;
                } else {
                    chain.next = Some(self.record_linked(disk, extended.first, entry)?);
                }
            }
            self.is_damaged |= chain.has_turned_back();
        }
        Ok(())
    }

    fn record_at(&self, disk: &Object<'_>, sector: u64) -> Result<Option<BootRecord>, InputError> {
        BootRecord::at(disk, sector.saturating_mul(self.sector_size))
    }

    fn record_linked(
        &self,
        disk: &Object<'_>,
        chain_at: u64,
        link: Entry,
    ) -> Result<u64, InputError> {
        let from_the_chain = chain_at.saturating_add(link.first);
        for place in [from_the_chain, link.first] {
            if place != 0
                && place != chain_at
                && self
                    .record_at(disk, place)?
                    .is_some_and(|record| record.is_marked)
            {
                return Ok(place);
            }
        }
        Ok(from_the_chain)
    }
}

impl ChainOfRecords {
    fn has_turned_back(&mut self) -> bool {
        let Some(next) = self.next else {
            return false;
        };
        if next == self.turned_at || next == self.starts_at {
            self.next = None;
            return true;
        }
        self.steps = self.steps.saturating_add(1);
        if self.steps == self.steps_to_the_turn {
            self.turned_at = next;
            self.steps_to_the_turn = self.steps_to_the_turn.saturating_mul(2);
            self.steps = 0;
        }
        false
    }
}
