use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::boot_record::{BootRecord, ENTRIES_AT, Entry, NOTHING, SECTOR_BYTES};
use crate::partition_tables::guid_header::SECTOR_SIZES;
use crate::partition_tables::sound_disk::{Found, Tables, is_marked_from};
use crate::partition_tables::tables_marked::holds_a_boot_record_somebody_reads;

const BEHIND_THE_BOOT_RECORD: u64 = 1;
const EVERY_SECTOR_THERE_CAN_BE: u64 = 0xffff_ffff;
const KINDS_THAT_HOLD_A_TABLE_OF_THEIR_OWN: [u8; 7] = [0x63, 0x81, 0x82, 0xa5, 0xa6, 0xa9, 0xbf];

pub fn read(
    disk: &Object<'_>,
    guid_table: Option<&[ObjectWindow]>,
    listed: &mut Tables,
) -> Result<Found, InputError> {
    let Some(record) = BootRecord::at_sector(disk, 0)? else {
        return Ok(Found::NoTable);
    };
    if let Some(partitions) = guid_table {
        let [_, others @ ..] = &record.entries;
        let Some(before_the_second) = before_the_second_guid_header(disk) else {
            return Ok(Found::ATableReadInOtherWays);
        };
        let is_sound = stands_for_the_guid_table(&record, partitions, disk)
            && !lead_elsewhere_with_larger_sectors(&before_the_second, others, partitions)?;
        return Ok(if is_sound {
            Found::NoTable
        } else {
            Found::ATableReadInOtherWays
        });
    }
    if !holds_a_boot_record_somebody_reads(disk, false)? {
        return Ok(Found::NoTable);
    }
    let is_sound = record.is_marked
        && record.entries.iter().all(Entry::has_a_known_status)
        && partitions_read(disk, &record, listed)?
        && !lead_elsewhere_with_larger_sectors(
            disk,
            &record.entries,
            listed.partitions.as_slice(),
        )?;
    Ok(if is_sound {
        Found::ASoundTable
    } else {
        Found::ATableReadInOtherWays
    })
}

fn stands_for_the_guid_table(
    record: &BootRecord,
    partitions: &[ObjectWindow],
    disk: &Object<'_>,
) -> bool {
    let [first, others @ ..] = &record.entries;
    let reaches_the_end = first.sectors == EVERY_SECTOR_THERE_CAN_BE
        || SECTOR_SIZES
            .iter()
            .any(|size| Some(first.end()) == disk.length().checked_div(*size));
    let is_listed_there = |entry: &Entry| {
        entry.says_nothing()
            || is_an_ordinary_partition(entry) && partitions.contains(&entry.window())
    };
    let is_one_table = others.iter().all(Entry::says_nothing) && reaches_the_end;
    let is_the_same_table_twice = first.end() <= sectors_of(disk);
    record.is_marked
        && record.entries.iter().all(Entry::has_a_known_status)
        && first.stands_for_a_guid_table()
        && first.first == BEHIND_THE_BOOT_RECORD
        && (is_one_table || is_the_same_table_twice)
        && others.iter().all(is_listed_there)
}

fn is_an_ordinary_partition(entry: &Entry) -> bool {
    entry.holds != NOTHING
        && entry.sectors > 0
        && !entry.stands_for_a_guid_table()
        && !entry.is_extended()
        && !KINDS_THAT_HOLD_A_TABLE_OF_THEIR_OWN.contains(&entry.holds)
}

fn sectors_of(disk: &Object<'_>) -> u64 {
    disk.length().checked_div(SECTOR_BYTES).unwrap_or_default()
}

fn partitions_read(
    disk: &Object<'_>,
    record: &BootRecord,
    listed: &mut Tables,
) -> Result<bool, InputError> {
    let mut extended = None;
    for entry in record.entries {
        if entry.lists_no_sector_at_all() {
            continue;
        }
        let is_the_volume_it_starts = entry.first == 0 && !entry.is_extended();
        if entry.end() > sectors_of(disk) || entry.stands_for_a_guid_table() {
            return Ok(false);
        }
        if entry.is_extended() && entry.first > 0 && extended.is_none() {
            extended = Some(entry);
        } else if is_the_volume_it_starts || is_an_ordinary_partition(&entry) {
            listed.partition(entry.window());
        } else {
            return Ok(false);
        }
    }
    extended.map_or(Ok(true), |extended| chain_read(disk, &extended, listed))
}

fn chain_read(
    disk: &Object<'_>,
    extended: &Entry,
    listed: &mut Tables,
) -> Result<bool, InputError> {
    let mut at = extended.first;
    loop {
        let Some(record) = BootRecord::at_sector(disk, at)?.filter(|record| record.is_marked)
        else {
            return Ok(false);
        };
        let [partition, link, unused @ ..] = &record.entries;
        if !record.entries.iter().all(Entry::has_a_known_status)
            || !unused.iter().all(Entry::lists_no_sector_at_all)
        {
            return Ok(false);
        }
        listed.window(ObjectWindow {
            offset: at.saturating_mul(SECTOR_BYTES).saturating_add(ENTRIES_AT),
            length: SECTOR_BYTES.saturating_sub(ENTRIES_AT),
        });
        if !partition.lists_no_sector_at_all() {
            let window = partition.window_behind(at);
            let ends_at = at.saturating_add(partition.end());
            if partition.first == 0
                || ends_at > extended.end()
                || !is_an_ordinary_partition(partition)
            {
                return Ok(false);
            }
            listed.partition(window);
        }
        if link.lists_no_sector_at_all() {
            return Ok(true);
        }
        let next = extended.first.saturating_add(link.first);
        let is_read_from_the_start_of_the_disk = link.first > 0
            && link.first != next
            && BootRecord::at_sector(disk, link.first)?.is_some_and(|record| record.is_marked);
        if !link.is_extended()
            || next <= at
            || next >= extended.end()
            || is_read_from_the_start_of_the_disk
        {
            return Ok(false);
        }
        at = next;
    }
}

fn before_the_second_guid_header<'o>(disk: &Object<'o>) -> Option<Object<'o>> {
    let last_sector = SECTOR_SIZES.into_iter().max()?;
    disk.window(0, disk.length().checked_sub(last_sector)?)
}

fn lead_elsewhere_with_larger_sectors(
    disk: &Object<'_>,
    entries: &[Entry],
    partitions: &[ObjectWindow],
) -> Result<bool, InputError> {
    for sector_size in SECTOR_SIZES {
        if sector_size == SECTOR_BYTES {
            continue;
        }
        for entry in entries {
            let start = entry.first.saturating_mul(sector_size);
            let is_a_partitions_start = partitions
                .iter()
                .any(|partition| partition.offset == start);
            if start > 0
                && start < disk.length()
                && !is_a_partitions_start
                && is_marked_from(disk, start)?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
