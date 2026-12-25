use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::everything_listed::{EverythingListed, InTheDisk, TablesToRead};
use crate::partition_tables::guid_header::{ENTRY_BYTES, GuidEntry, GuidHeader, SECTOR_SIZES};
use crate::partition_tables::walk::UNITS_FOR_AN_ENTRY;

struct HeadersFound {
    any: bool,
    one_is_whole: bool,
}

pub fn first_and_last_place_of_a_header(
    disk: &Object<'_>,
    tables: TablesToRead,
    sector_size: u64,
) -> [u64; 2] {
    let last = disk
        .length()
        .checked_div(sector_size)
        .unwrap_or_default()
        .saturating_sub(1);
    let first = match tables {
        TablesToRead::OnTheWholeDisk => 1,
        TablesToRead::AtItsEnd => last,
    };
    [first, last]
}

fn places_of_a_header(
    disk: &Object<'_>,
    tables: TablesToRead,
    sector_size: u64,
) -> Result<[u64; 4], InputError> {
    let stated_by = |place: u64| {
        GuidHeader::at(disk, place.saturating_mul(sector_size))
            .map(|header| header.map_or(place, |header| header.other_place))
    };
    let [first, last] = first_and_last_place_of_a_header(disk, tables, sector_size);
    Ok([first, last, stated_by(first)?, stated_by(last)?])
}

pub fn guid_tables_read(
    disk: &Object<'_>,
    tables: TablesToRead,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    let mut found = HeadersFound {
        any: false,
        one_is_whole: false,
    };
    for sector_size in SECTOR_SIZES {
        let places = places_of_a_header(disk, tables, sector_size)?;
        for (number, place) in places.into_iter().enumerate() {
            if places.iter().take(number).any(|earlier| *earlier == place) {
                continue;
            }
            header_read(disk, place, sector_size, listed, &mut found)?;
        }
        let last_of_the_data_fork = listed
            .data_fork_ends_at
            .and_then(|end| end.checked_div(sector_size)?.checked_sub(1))
            .filter(|place| !places.contains(place));
        if let Some(place) = last_of_the_data_fork {
            header_read(disk, place, sector_size, listed, &mut found)?;
        }
    }
    listed.is_damaged |= found.any && !found.one_is_whole && !listed.leaves_runs_out;
    Ok(())
}

fn header_read(
    disk: &Object<'_>,
    place: u64,
    sector_size: u64,
    listed: &mut EverythingListed,
    found: &mut HeadersFound,
) -> Result<(), ModuleError> {
    let at = place.saturating_mul(sector_size);
    let Some(header) = GuidHeader::at(disk, at)? else {
        return Ok(());
    };
    found.any = true;
    listed.table(ObjectWindow {
        offset: at,
        length: sector_size.min(disk.length().saturating_sub(at)),
    })?;
    let stride = u64::from(header.entry_size);
    let stride_is_read = stride >= ENTRY_BYTES;
    let table_starts_at = header.table_starts_at.saturating_mul(sector_size);
    listed.guid_tables_start_at.extend([at, table_starts_at]);
    let table_length = u64::from(header.entries).saturating_mul(stride);
    let table_is_whole =
        stride_is_read && header.table_is_whole(disk, sector_size, table_length)?;
    let is_whole =
        table_is_whole && header.own_place == place && header.is_whole(disk, at, sector_size)?;
    let mut lists_only_what_is_in_the_disk = false;
    if stride_is_read {
        lists_only_what_is_in_the_disk = entries_read(
            disk,
            &EntriesListed {
                starts_at: table_starts_at,
                stride,
                entries: header.entries,
                sector_size,
            },
            listed,
        )?;
    }
    if !table_is_whole && stride != ENTRY_BYTES {
        entries_read(
            disk,
            &EntriesListed {
                starts_at: table_starts_at,
                stride: ENTRY_BYTES,
                entries: header.entries,
                sector_size,
            },
            listed,
        )?;
    }
    found.one_is_whole |= is_whole && lists_only_what_is_in_the_disk;
    Ok(())
}

struct EntriesListed {
    starts_at: u64,
    stride: u64,
    entries: u32,
    sector_size: u64,
}

fn entries_read(
    disk: &Object<'_>,
    table: &EntriesListed,
    listed: &mut EverythingListed,
) -> Result<bool, ModuleError> {
    let in_the_disk = disk
        .length()
        .saturating_sub(table.starts_at)
        .checked_div(table.stride)
        .unwrap_or_default();
    let entries = u64::from(table.entries).min(in_the_disk);
    if entries == 0 {
        return Ok(table.entries == 0);
    }
    listed.table(ObjectWindow {
        offset: table.starts_at,
        length: entries.saturating_mul(table.stride),
    })?;
    let mut every_range_is_in_the_disk = entries == u64::from(table.entries);
    for number in 0..entries {
        disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
        let at = table
            .starts_at
            .saturating_add(number.saturating_mul(table.stride));
        let Some(entry) = GuidEntry::at(disk, at)? else {
            return Ok(false);
        };
        if entry.first == 0 && entry.last == 0 {
            continue;
        }
        if entry.first > entry.last {
            every_range_is_in_the_disk = false;
            continue;
        }
        every_range_is_in_the_disk &=
            listed.partition(entry.window(table.sector_size))? == InTheDisk::Whole;
    }
    Ok(every_range_is_in_the_disk)
}
