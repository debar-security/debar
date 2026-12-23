use debar_platform::input::ObjectBytes as _;

use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::apple_map::{
    BLOCK_HOLDING_A_SECOND_MAP, BLOCKS_SHARED_BY_BOTH_MAPS, DriverMap, MapEntry, SMALLEST_BLOCK,
};
use crate::partition_tables::everything_listed::EverythingListed;
use crate::partition_tables::walk::UNITS_FOR_AN_ENTRY;

pub fn apple_maps_read(
    disk: &Object<'_>,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    let Some(drivers) = DriverMap::of(disk)? else {
        return Ok(());
    };
    let block_size = u64::from(drivers.block_size);
    let of_small_blocks = Map {
        step: SMALLEST_BLOCK,
        shares_blocks_with_another: block_size == BLOCK_HOLDING_A_SECOND_MAP,
        starts_inside_another: false,
    };
    let entries_of_small_blocks = of_small_blocks.read(disk, listed)?;
    if block_size > SMALLEST_BLOCK {
        let of_whole_blocks = Map {
            step: block_size,
            shares_blocks_with_another: false,
            starts_inside_another: entries_of_small_blocks.saturating_mul(SMALLEST_BLOCK)
                >= block_size,
        };
        of_whole_blocks.read(disk, listed)?;
    }
    Ok(())
}

struct Map {
    step: u64,
    shares_blocks_with_another: bool,
    starts_inside_another: bool,
}

impl Map {
    fn read(&self, disk: &Object<'_>, listed: &mut EverythingListed) -> Result<u64, ModuleError> {
        let Some(map) = MapEntry::at(disk, self.step)?.filter(|map| map.is_marked) else {
            return Ok(0);
        };
        let mut entries = u64::from(map.entries);
        let mut number = 1u64;
        while number <= entries {
            disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
            let at = number.saturating_mul(self.step);
            let Some(entry) = MapEntry::at(disk, at)? else {
                listed.is_damaged |= !self.starts_inside_another;
                break;
            };
            let is_past_a_map_that_holds_this_one = self.starts_inside_another && !entry.is_marked;
            if is_past_a_map_that_holds_this_one {
                break;
            }
            listed.table(ObjectWindow {
                offset: at,
                length: self.step.min(disk.length().saturating_sub(at)),
            })?;
            if entry.is_marked {
                entries = entries.max(u64::from(entry.entries));
            }
            if !entry.lists_the_map && entry.blocks > 0 {
                let is_shared = self.shares_blocks_with_another
                    && number.is_multiple_of(BLOCKS_SHARED_BY_BOTH_MAPS);
                partition_read(entry, self.step, is_shared, listed)?;
            }
            number = number.saturating_add(1);
        }
        Ok(entries)
    }
}

fn partition_read(
    entry: MapEntry,
    step: u64,
    is_shared: bool,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    let large = BLOCK_HOLDING_A_SECOND_MAP;
    let readings: &[(u64, u64)] = if is_shared {
        &[(step, step), (step, large), (large, large)]
    } else {
        &[(step, step)]
    };
    let read_with = |(start, length): (u64, u64)| ObjectWindow {
        offset: u64::from(entry.first).saturating_mul(start),
        length: u64::from(entry.blocks).saturating_mul(length),
    };
    let mut one_is_in_the_disk = false;
    for reading in readings.iter().copied() {
        let window = read_with(reading);
        if window.end() <= listed.disk_length {
            listed.partition(window)?;
            one_is_in_the_disk = true;
        }
    }
    if !one_is_in_the_disk {
        listed.is_damaged = true;
        listed.partition(read_with((step, step)))?;
    }
    Ok(())
}
