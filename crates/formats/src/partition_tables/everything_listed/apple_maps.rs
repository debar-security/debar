use debar_platform::input::ObjectBytes as _;

use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::partition_tables::apple_map::{
    BLOCK_HOLDING_A_SECOND_MAP, BLOCKS_SHARED_BY_BOTH_MAPS, BlockSizeStated, MapEntry,
    SMALLEST_BLOCK,
};
use crate::partition_tables::everything_listed::{EverythingListed, InTheDisk};
use crate::partition_tables::walk::UNITS_FOR_AN_ENTRY;

pub fn apple_maps_read(
    disk: &Object<'_>,
    listed: &mut EverythingListed,
) -> Result<(), ModuleError> {
    let stated = BlockSizeStated::on(disk)?;
    let mut smaller_maps_end_at = 0;
    for block_size in stated.block_sizes() {
        let Some(first) = MapEntry::starts_a_map_of(disk, block_size, stated)? else {
            continue;
        };
        let map = Map {
            step: block_size,
            shares_blocks_with_another: block_size == SMALLEST_BLOCK
                && stated.may_hold_a_second_map(),
            starts_inside_another: smaller_maps_end_at >= block_size,
        };
        if map.starts_inside_another && !first.lists_the_map && !stated.is(block_size) {
            continue;
        }
        let entries = map.read(first, disk, listed)?;
        smaller_maps_end_at = smaller_maps_end_at.max(entries.saturating_mul(block_size));
    }
    Ok(())
}

struct Map {
    step: u64,
    shares_blocks_with_another: bool,
    starts_inside_another: bool,
}

impl Map {
    fn read(
        &self,
        first: MapEntry,
        disk: &Object<'_>,
        listed: &mut EverythingListed,
    ) -> Result<u64, ModuleError> {
        let mut entries = u64::from(first.entries);
        let mut number = 1u64;
        loop {
            disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
            let at = number.saturating_mul(self.step);
            let is_counted = number <= entries;
            let Some(entry) = MapEntry::at(disk, at)? else {
                listed.is_damaged |= is_counted && !self.starts_inside_another;
                break;
            };
            if !is_counted && !entry.is_marked() {
                break;
            }
            let is_past_a_map_that_holds_this_one =
                self.starts_inside_another && !entry.is_marked();
            if is_past_a_map_that_holds_this_one {
                break;
            }
            listed.table(ObjectWindow {
                offset: at,
                length: self.step.min(disk.length().saturating_sub(at)),
            })?;
            if entry.is_marked() {
                entries = entries.max(u64::from(entry.entries));
            }
            if !entry.lists_the_map && entry.blocks > 0 {
                let is_shared = self.shares_blocks_with_another
                    && number.is_multiple_of(BLOCKS_SHARED_BY_BOTH_MAPS);
                self.partition_read(entry, is_shared, listed)?;
            }
            number = number.saturating_add(1);
        }
        Ok(entries)
    }

    fn partition_read(
        &self,
        entry: MapEntry,
        is_shared: bool,
        listed: &mut EverythingListed,
    ) -> Result<(), ModuleError> {
        let step = self.step;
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
            if window.end() <= listed.object_length {
                listed.partition(window)?;
                one_is_in_the_disk = true;
            }
        }
        if !one_is_in_the_disk {
            let found = listed.partition(read_with((step, step)))?;
            listed.is_damaged |= found == InTheDisk::NotAllOfIt && !self.starts_inside_another;
        }
        Ok(())
    }
}
