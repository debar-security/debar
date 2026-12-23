use debar_platform::input::InputError;

use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::boot_record::{BootRecord, Entry, NOTHING, SECTOR_BYTES};
use crate::partition_tables::everything_listed::{
    EverythingListed, InTheDisk, holds_a_guid_header,
};

struct ChainOfRecords {
    starts_at: u64,
    next: Option<u64>,
    turned_at: u64,
    steps_to_the_turn: u64,
    steps: u64,
}

pub fn boot_records_read(
    disk: &Object<'_>,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    let Some(record) = BootRecord::at_sector(disk, 0)? else {
        return Ok(());
    };
    for entry in record.entries {
        if entry.stands_for_a_guid_table() {
            listed.is_damaged |= !holds_a_guid_header(disk)?;
        } else if entry.is_extended() {
            chain_read(disk, entry, listed)?;
        } else {
            partition_read(entry, 0, listed)?;
        }
    }
    Ok(())
}

fn partition_read(
    entry: Entry,
    record_at: u64,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    if entry.says_nothing() {
        return Ok(());
    }
    let offset = record_at
        .saturating_add(entry.first)
        .saturating_mul(SECTOR_BYTES);
    let length = if entry.sectors == 0 {
        listed.disk_length.saturating_sub(offset).max(1)
    } else {
        entry.sectors.saturating_mul(SECTOR_BYTES)
    };
    let found = listed.partition(ObjectWindow { offset, length })?;
    listed.is_damaged |= found == InTheDisk::NotAllOfIt && entry.holds != NOTHING;
    Ok(())
}

fn chain_read(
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
        let Some(record) = BootRecord::at_sector(disk, record_at)? else {
            listed.is_damaged = true;
            return Ok(());
        };
        if !record.is_marked {
            let is_an_empty_chain = record.is_blank && record_at == extended.first;
            listed.is_damaged |= !is_an_empty_chain;
            return Ok(());
        }
        listed.table(ObjectWindow {
            offset: record_at.saturating_mul(SECTOR_BYTES),
            length: SECTOR_BYTES,
        })?;
        for entry in record.entries {
            if !entry.is_extended() {
                partition_read(entry, record_at, listed)?;
            } else if chain.next.is_some() {
                listed.is_damaged = true;
            } else {
                chain.next = Some(record_linked(disk, extended.first, entry)?);
            }
        }
        listed.is_damaged |= chain.has_turned_back();
    }
    Ok(())
}

fn record_linked(disk: &Object<'_>, chain_at: u64, link: Entry) -> Result<u64, InputError> {
    let from_the_chain = chain_at.saturating_add(link.first);
    for place in [from_the_chain, link.first] {
        if place != 0
            && place != chain_at
            && BootRecord::at_sector(disk, place)?.is_some_and(|record| record.is_marked)
        {
            return Ok(place);
        }
    }
    Ok(from_the_chain)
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
