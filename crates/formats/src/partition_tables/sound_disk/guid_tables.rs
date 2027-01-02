use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::everything_listed::{TablesToRead, holds_a_guid_header};
use crate::partition_tables::guid_header::{
    ENTRY_BYTES, GuidEntry, GuidHeader, HEADER_BYTES, SECTOR_SIZES, is_marked_at,
};
use crate::partition_tables::marks::holds_a_guid_table_the_other_way_round;
use crate::partition_tables::sound_disk::{Found, Tables};
use crate::partition_tables::walk::UNITS_FOR_AN_ENTRY;

pub fn read(disk: &Object<'_>, listed: &mut Tables) -> Result<Found, InputError> {
    if holds_a_guid_table_the_other_way_round(disk)? {
        return Ok(Found::ATableReadInOtherWays);
    }
    let mut found = Found::NoTable;
    for sector_size in SECTOR_SIZES {
        let last = last_sector(disk, sector_size);
        let places = [1, last].map(|place| place.saturating_mul(sector_size));
        if !is_marked_at(disk, places[0])? && !is_marked_at(disk, places[1])? {
            continue;
        }
        if found != Found::NoTable || !both_tables_are_sound(disk, sector_size, listed)? {
            return Ok(Found::ATableReadInOtherWays);
        }
        found = Found::ASoundTable;
    }
    Ok(found)
}

pub fn holds_a_guid_table_that_leads_nowhere(disk: &Object<'_>) -> Result<bool, InputError> {
    if holds_a_guid_table_the_other_way_round(disk)?
        || !holds_a_guid_header(disk, TablesToRead::OnTheWholeDisk)?
    {
        return Ok(false);
    }
    for sector_size in SECTOR_SIZES {
        let last = last_sector(disk, sector_size);
        for place in [1, last] {
            let Some(header) = GuidHeader::at(disk, place.saturating_mul(sector_size))? else {
                continue;
            };
            if header.own_place != 1
                || place != 1
                || header.other_place <= last
                || u64::from(header.entry_size) != ENTRY_BYTES
                || !every_entry_starts_behind(disk, &header, sector_size)?
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn last_sector(disk: &Object<'_>, sector_size: u64) -> u64 {
    disk.length()
        .checked_div(sector_size)
        .unwrap_or_default()
        .saturating_sub(1)
}

fn every_entry_starts_behind(
    disk: &Object<'_>,
    header: &GuidHeader,
    sector_size: u64,
) -> Result<bool, InputError> {
    for number in 0..u64::from(header.entries) {
        disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
        let Some(entry) = GuidEntry::at(disk, entry_at(header, number, sector_size))? else {
            return Ok(true);
        };
        let starts_at = entry.first.saturating_mul(sector_size);
        if !entry.says_nothing() && starts_at < disk.length() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn entry_at(header: &GuidHeader, number: u64, sector_size: u64) -> u64 {
    header
        .table_starts_at
        .saturating_mul(sector_size)
        .saturating_add(number.saturating_mul(ENTRY_BYTES))
}

fn both_tables_are_sound(
    disk: &Object<'_>,
    sector_size: u64,
    listed: &mut Tables,
) -> Result<bool, InputError> {
    let last = last_sector(disk, sector_size);
    let [Some(first), Some(copy)] = [
        GuidHeader::at(disk, sector_size)?,
        GuidHeader::at(disk, last.saturating_mul(sector_size))?,
    ] else {
        return Ok(false);
    };
    let as_the_first = GuidHeader {
        checksum: first.checksum,
        own_place: first.own_place,
        other_place: first.other_place,
        table_starts_at: first.table_starts_at,
        ..copy
    };
    if !disk.length().is_multiple_of(sector_size)
        || (first.own_place, first.other_place) != (1, last)
        || (copy.own_place, copy.other_place) != (last, 1)
        || as_the_first != first
        || first.first_usable > first.last_usable
        || first.last_usable >= last
    {
        return Ok(false);
    }
    for (header, place) in [(first, 1), (copy, last)] {
        if !is_sound(disk, &header, place, sector_size, listed)? {
            return Ok(false);
        }
    }
    partitions_read(disk, &first, sector_size, listed)
}

fn is_sound(
    disk: &Object<'_>,
    header: &GuidHeader,
    place: u64,
    sector_size: u64,
    listed: &mut Tables,
) -> Result<bool, InputError> {
    let table = ObjectWindow {
        offset: header.table_starts_at.saturating_mul(sector_size),
        length: u64::from(header.entries).saturating_mul(ENTRY_BYTES),
    };
    if header.size != HEADER_BYTES
        || header.reserved != 0
        || u64::from(header.entry_size) != ENTRY_BYTES
        || header.entries == 0
        || table.length > listed.most_bytes_beside_partitions
        || !header.is_whole(disk, place.saturating_mul(sector_size), sector_size)?
        || !header.table_is_whole(disk, sector_size, table.length)?
    {
        return Ok(false);
    }
    listed.window(ObjectWindow {
        offset: place.saturating_mul(sector_size),
        length: HEADER_BYTES,
    });
    listed.window(table);
    Ok(true)
}

fn partitions_read(
    disk: &Object<'_>,
    header: &GuidHeader,
    sector_size: u64,
    listed: &mut Tables,
) -> Result<bool, InputError> {
    for number in 0..u64::from(header.entries) {
        disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
        let Some(entry) = GuidEntry::at(disk, entry_at(header, number, sector_size))? else {
            return Ok(false);
        };
        if entry.holds_nothing && entry.says_nothing() {
            continue;
        }
        if entry.holds_nothing
            || entry.first == 0
            || entry.first < header.first_usable
            || entry.last > header.last_usable
            || entry.first > entry.last
        {
            return Ok(false);
        }
        listed.partition(entry.window(sector_size));
    }
    Ok(true)
}
