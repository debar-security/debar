use debar_platform::input::{InputError, ObjectBytes as _};

use crate::charged_list::ChargedList;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::apple_map::{
    BlockSizeStated, MapEntry, starts_a_map_in_either_order,
};
use crate::partition_tables::sound_disk::{Found, Tables, lists_the_same};
use crate::partition_tables::walk::UNITS_FOR_AN_ENTRY;

const BYTES_IN_USE_OF_AN_ENTRY: u64 = 140;

pub fn read(disk: &Object<'_>, listed: &mut Tables) -> Result<Found, InputError> {
    let stated = BlockSizeStated::on(disk)?;
    let mut maps_end_at = 0;
    let mut found = Found::NoTable;
    let mut one_is_of_the_size_stated = false;
    for block_size in stated.block_sizes() {
        if !starts_a_map_in_either_order(disk, block_size, stated)?
            && MapEntry::starts_a_map_of(disk, block_size, stated)?.is_none()
        {
            continue;
        }
        let lists_the_map =
            MapEntry::at(disk, block_size)?.is_some_and(|entry| entry.lists_the_map);
        if block_size < maps_end_at && !lists_the_map && !stated.is(block_size) {
            continue;
        }
        let memory = listed.partitions.memory().clone();
        let of_another_size =
            std::mem::replace(&mut listed.partitions, ChargedList::within(&memory));
        if stated == BlockSizeStated::Nowhere || !map_read(disk, block_size, listed)? {
            return Ok(Found::ATableReadInOtherWays);
        }
        listed
            .partitions
            .sort_by_key(|window| (window.offset, window.length));
        if found != Found::NoTable
            && !lists_the_same(of_another_size.as_slice(), listed.partitions.as_slice())
        {
            return Ok(Found::ATableReadInOtherWays);
        }
        found = Found::ASoundTable;
        one_is_of_the_size_stated |= stated.is(block_size);
        let entries = u64::from(MapEntry::at(disk, block_size)?.map_or(0, |entry| entry.entries));
        maps_end_at = maps_end_at.max(entries.saturating_add(1).saturating_mul(block_size));
    }
    Ok(
        if found == Found::ASoundTable && !one_is_of_the_size_stated {
            Found::ATableReadInOtherWays
        } else {
            found
        },
    )
}

fn map_read(disk: &Object<'_>, block_size: u64, listed: &mut Tables) -> Result<bool, InputError> {
    let blocks = disk.length().checked_div(block_size).unwrap_or_default();
    let Some(first) = MapEntry::at(disk, block_size)?.filter(|entry| entry.lists_the_map) else {
        return Ok(false);
    };
    let entries = u64::from(first.entries);
    if first.first != 1 || entries == 0 {
        return Ok(false);
    }
    for number in 1..=entries {
        disk.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
        let at = number.saturating_mul(block_size);
        let Some(entry) = MapEntry::at(disk, at)? else {
            return Ok(false);
        };
        let end = u64::from(entry.first).saturating_add(u64::from(entry.blocks));
        if !entry.is_marked_as_the_format_says()
            || entry.entries != first.entries
            || entry.lists_the_map != (number == 1)
            || end > blocks
        {
            return Ok(false);
        }
        listed.window(ObjectWindow {
            offset: at,
            length: BYTES_IN_USE_OF_AN_ENTRY,
        });
        if number > 1 {
            if entry.first == 0 || entry.blocks == 0 {
                return Ok(false);
            }
            listed.partition(ObjectWindow {
                offset: u64::from(entry.first).saturating_mul(block_size),
                length: u64::from(entry.blocks).saturating_mul(block_size),
            });
        }
    }
    let behind = entries.saturating_add(1).saturating_mul(block_size);
    Ok(!MapEntry::at(disk, behind)?.is_some_and(|entry| entry.is_marked()))
}
