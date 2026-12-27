use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::apple_map::{
    BLOCK_HOLDING_A_SECOND_MAP, BLOCKS_SHARED_BY_BOTH_MAPS, DriverMap, MapEntry, SMALLEST_BLOCK,
};
use crate::partition_tables::walk::{MOST_PARTITIONS, UNITS_FOR_AN_ENTRY, window_listed};

pub struct AppleMapWalk {
    step: u64,
    has_a_map_for_each_block_size: bool,
    entries: u32,
    next_entry: u32,
}

impl AppleMapWalk {
    pub fn of(disk: &Object<'_>) -> Result<Option<Self>, InputError> {
        let Some(drivers) = DriverMap::of(disk)? else {
            return Ok(None);
        };
        if u64::from(drivers.block_size.wrapping_mul(drivers.blocks)) != disk.length() {
            return Ok(None);
        }
        let block_size = u64::from(drivers.block_size);
        let has_a_map_for_each_block_size = block_size == BLOCK_HOLDING_A_SECOND_MAP;
        let step = if has_a_map_for_each_block_size {
            SMALLEST_BLOCK
        } else {
            block_size
        };
        Ok(MapEntry::at(disk, step)?
            .filter(|map| map.is_marked() && map.lists_the_map)
            .map(|map| Self {
                step,
                has_a_map_for_each_block_size,
                entries: map.entries.min(MOST_PARTITIONS),
                next_entry: 2,
            }))
    }

    pub fn next(&mut self, disk: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        while self.next_entry <= self.entries {
            disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
            let number = u64::from(self.next_entry);
            self.next_entry = self.next_entry.saturating_add(1);
            let Some(entry) = MapEntry::at(disk, number.saturating_mul(self.step))? else {
                self.entries = 0;
                return Ok(None);
            };
            if entry.lists_the_map || entry.first == 0 {
                continue;
            }
            let is_listed_in_large_blocks = self.has_a_map_for_each_block_size
                && number.is_multiple_of(BLOCKS_SHARED_BY_BOTH_MAPS)
                && entry.is_listed_in_large_blocks;
            let length = if is_listed_in_large_blocks {
                u64::from(
                    entry
                        .blocks
                        .wrapping_mul(u32::try_from(BLOCK_HOLDING_A_SECOND_MAP).unwrap_or(0)),
                )
            } else {
                u64::from(entry.blocks).saturating_mul(self.step)
            };
            let offset = u64::from(entry.first).saturating_mul(self.step);
            if let Some(window) = window_listed(offset, length, disk.length()) {
                return Ok(Some(window));
            }
        }
        Ok(None)
    }
}
