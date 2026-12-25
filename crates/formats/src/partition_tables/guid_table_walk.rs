use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::guid_header::{
    ENTRY_BYTES, GuidEntry, GuidHeader, SECTOR_SIZES_THE_REFERENCE_READS, is_marked_at,
};
use crate::partition_tables::walk::{MOST_PARTITIONS, UNITS_FOR_AN_ENTRY, window_listed};

pub struct GuidTableWalk {
    sector_size: u64,
    table: Option<GuidHeader>,
    then: Option<GuidHeader>,
    next_entry: u32,
}

impl GuidTableWalk {
    pub fn of(disk: &Object<'_>) -> Result<Option<Self>, InputError> {
        let mut marked = None;
        for sector_size in SECTOR_SIZES_THE_REFERENCE_READS {
            if is_marked_at(disk, sector_size)? {
                marked = Some(sector_size);
                break;
            }
        }
        let Some(sector_size) =
            marked.filter(|sector_size| disk.length().is_multiple_of(*sector_size))
        else {
            return Ok(None);
        };
        let first = header_read(disk, sector_size, sector_size)?;
        let last = header_read(disk, disk.length().saturating_sub(sector_size), sector_size)?;
        let (table, then) = match (first, last) {
            (Some(first), Some(last)) if first.table_checksum != last.table_checksum => {
                (first, Some(last))
            }
            (Some(table), _) | (None, Some(table)) => (table, None),
            (None, None) => return Ok(None),
        };
        Ok(Some(Self {
            sector_size,
            table: Some(table),
            then,
            next_entry: 0,
        }))
    }

    pub fn next(&mut self, disk: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        while let Some(table) = self.table {
            if self.next_entry >= table.entries.min(MOST_PARTITIONS) {
                self.table = self.then.take();
                self.next_entry = 0;
                continue;
            }
            disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
            let at = table
                .table_starts_at
                .saturating_mul(self.sector_size)
                .saturating_add(u64::from(self.next_entry).saturating_mul(ENTRY_BYTES));
            self.next_entry = self.next_entry.saturating_add(1);
            let Some(entry) = GuidEntry::at(disk, at)? else {
                self.table = None;
                self.then = None;
                return Ok(None);
            };
            if entry.first == 0
                || entry.first > entry.last
                || entry.first < table.first_usable
                || entry.last > table.last_usable
            {
                continue;
            }
            let window = entry.window(self.sector_size);
            if let Some(window) = window_listed(window.offset, window.length, disk.length()) {
                return Ok(Some(window));
            }
        }
        Ok(None)
    }
}

fn header_read(
    disk: &Object<'_>,
    at: u64,
    sector_size: u64,
) -> Result<Option<GuidHeader>, InputError> {
    let Some(header) = GuidHeader::at(disk, at)? else {
        return Ok(None);
    };
    Ok(header
        .is_read_by_the_reference(disk, at, sector_size)?
        .then_some(header))
}
