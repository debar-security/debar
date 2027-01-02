use debar_image::{Arguments, TableCall};

use super::super::key_map::{Added, KeyMap};
use super::super::memory::Pointer;
use super::super::number_set::NumberSet;
use super::super::stored_blocks::StoredBlocks;
use super::super::{ProgramFault, Run, RunStop};
use super::{FAILED, NULL_POINTER, PointerCheck, checked_pointer, integer, word_result};

const NOTHING_IN_IT: u32 = 1;
const SOMETHING_IN_IT: u32 = 0;
const SET_STATE_BYTES: u64 = 96;
const MAP_STATE_BYTES: u64 = 208;
const _: () = assert!(3 * size_of::<Set>() <= 96);
const _: () = assert!(3 * size_of::<Map>() + size_of::<KeyMap>() <= 208);
const SLOT_WORK: u64 = 2;

#[derive(Default)]
pub struct SetsAndMaps {
    blocks: StoredBlocks,
    sets: Vec<Set>,
    maps: Vec<Map>,
}

enum Set {
    Held(NumberSet),
    Finished { held_at_the_end: u32 },
}

enum Map {
    Held(Box<KeyMap>),
    Finished,
    OfANegativeSize,
}

pub fn answered(
    run: &mut Run<'_>,
    call: TableCall,
    arguments: Arguments<'_>,
) -> Result<u64, RunStop> {
    word_result(match call {
        TableCall::MakeNumberSet => make_a_set(run),
        TableCall::AddToNumberSet => add_to_a_set(run, arguments),
        TableCall::RemoveFromNumberSet => remove_from_a_set(run, arguments),
        TableCall::NumberSetHolds => set_holds(run, arguments),
        TableCall::NumberSetIsEmpty => set_is_empty(run, arguments),
        TableCall::FinishNumberSet => finish_a_set(run, arguments),
        TableCall::MakeKeyMap => make_a_map(run, arguments),
        TableCall::AddKey => add_a_key(run, arguments),
        TableCall::SetValueLastAdded => set_the_value_last_added(run, arguments),
        TableCall::RemoveKey => remove_a_key(run, arguments),
        TableCall::FindKey => find_a_key(run, arguments),
        TableCall::LengthOfValueFound => length_of_the_value_found(run, arguments),
        TableCall::ValueFound => return the_value_found(run, arguments),
        TableCall::FinishKeyMap => finish_a_map(run, arguments),
    })
}

const fn a_use_of_what_is_not_held() -> RunStop {
    RunStop::Fault(ProgramFault::OutsideRegion)
}

fn with_tables<T>(
    run: &mut Run<'_>,
    work: impl FnOnce(&mut Run<'_>, &mut SetsAndMaps) -> Result<T, RunStop>,
) -> Result<T, RunStop> {
    run.charge_work(SLOT_WORK)?;
    let mut tables = run.sets_and_maps.take().unwrap_or_default();
    let done = work(run, &mut tables);
    run.sets_and_maps = Some(tables);
    done
}

fn slot<T>(slots: &mut [T], number: u32) -> Option<&mut T> {
    slots.get_mut(usize::try_from(number).ok()?)
}

fn numbered_next<T>(
    run: &mut Run<'_>,
    slots: &mut Vec<T>,
    state_bytes: u64,
    make: impl FnOnce(&mut Run<'_>) -> Result<T, RunStop>,
) -> Result<u32, RunStop> {
    run.memory.hold(state_bytes)?;
    let slot = make(run)?;
    let number = u32::try_from(slots.len()).unwrap_or(FAILED);
    slots.push(slot);
    Ok(number)
}

fn finished_in_place<T>(
    run: &mut Run<'_>,
    slots: &mut Vec<T>,
    number: u32,
    state_bytes: u64,
    finished: T,
) {
    let is_last =
        usize::try_from(number).is_ok_and(|number| number.saturating_add(1) == slots.len());
    if is_last {
        slots.pop();
        run.memory.let_go(state_bytes);
    } else if let Some(slot) = slot(slots, number) {
        *slot = finished;
    }
}

fn make_a_set(run: &mut Run<'_>) -> Result<u32, RunStop> {
    with_tables(run, |run, SetsAndMaps { blocks, sets, .. }| {
        numbered_next(run, sets, SET_STATE_BYTES, |run| {
            NumberSet::new(run, blocks).map(Set::Held)
        })
    })
}

fn in_a_set(
    run: &mut Run<'_>,
    arguments: Arguments<'_>,
    work: impl FnOnce(&mut Run<'_>, &mut StoredBlocks, &mut NumberSet, u32) -> Result<u32, RunStop>,
) -> Result<u32, RunStop> {
    let (number, key) = (integer(run, arguments, 0)?, integer(run, arguments, 1)?);
    with_tables(run, |run, SetsAndMaps { blocks, sets, .. }| {
        match slot(sets, number) {
            None => Ok(FAILED),
            Some(Set::Finished { .. }) => Err(a_use_of_what_is_not_held()),
            Some(Set::Held(set)) => work(run, blocks, set, key),
        }
    })
}

fn add_to_a_set(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    in_a_set(run, arguments, |run, blocks, set, key| {
        set.add(run, blocks, key).map(|()| 0)
    })
}

fn remove_from_a_set(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    in_a_set(run, arguments, |run, _, set, key| {
        Ok(if set.remove(run, key)? { 0 } else { FAILED })
    })
}

fn set_holds(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    in_a_set(run, arguments, |run, _, set, key| {
        set.holds(run, key).map(u32::from)
    })
}

fn set_is_empty(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    with_tables(run, |_, SetsAndMaps { sets, .. }| {
        let held = match slot(sets, number) {
            None => 0,
            Some(Set::Held(set)) => set.count(),
            Some(Set::Finished { held_at_the_end }) => *held_at_the_end,
        };
        Ok(if held == 0 {
            NOTHING_IN_IT
        } else {
            SOMETHING_IN_IT
        })
    })
}

fn finish_a_set(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    with_tables(run, |run, SetsAndMaps { blocks, sets, .. }| {
        let Some(set) = slot(sets, number) else {
            return Ok(FAILED);
        };
        let held_at_the_end = match set {
            Set::Held(set) => set.count(),
            Set::Finished { held_at_the_end } => *held_at_the_end,
        };
        let finished = || Set::Finished { held_at_the_end };
        if let Set::Held(set) = std::mem::replace(set, finished()) {
            set.give_back(run, blocks)?;
        }
        finished_in_place(run, sets, number, SET_STATE_BYTES, finished());
        Ok(0)
    })
}

fn make_a_map(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let (key_bytes, value_bytes) = (integer(run, arguments, 0)?, integer(run, arguments, 1)?);
    if key_bytes == 0 {
        return Ok(FAILED);
    }
    with_tables(run, |run, SetsAndMaps { blocks, maps, .. }| {
        numbered_next(run, maps, MAP_STATE_BYTES, |run| {
            if key_bytes.cast_signed() < 0 || value_bytes.cast_signed() < 0 {
                return Ok(Map::OfANegativeSize);
            }
            let map = KeyMap::new(run, blocks, key_bytes, value_bytes)?;
            Ok(Map::Held(Box::new(map)))
        })
    })
}

struct GivenBytes {
    pointer: Pointer,
    length: u32,
}

fn given_bytes(run: &Run<'_>, arguments: Arguments<'_>) -> Result<(GivenBytes, u32), RunStop> {
    let length = integer(run, arguments, 1)?;
    let pointer = checked_pointer(run, arguments, 0, length, PointerCheck::Length)?;
    Ok((GivenBytes { pointer, length }, integer(run, arguments, 2)?))
}

fn with_a_key(
    run: &mut Run<'_>,
    arguments: Arguments<'_>,
    work: impl FnOnce(&mut Run<'_>, &mut StoredBlocks, &mut KeyMap, Pointer) -> Result<u32, RunStop>,
) -> Result<u32, RunStop> {
    let (key, number) = given_bytes(run, arguments)?;
    with_tables(run, |run, SetsAndMaps { blocks, maps, .. }| {
        match slot(maps, number) {
            Some(Map::OfANegativeSize) => Err(a_use_of_what_is_not_held()),
            Some(Map::Finished) if key.length == 0 => Err(a_use_of_what_is_not_held()),
            None | Some(Map::Finished) => Ok(FAILED),
            Some(Map::Held(map)) if map.key_bytes() != key.length => Ok(FAILED),
            Some(Map::Held(map)) => work(run, blocks, map, key.pointer),
        }
    })
}

fn add_a_key(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    with_a_key(run, arguments, |run, blocks, map, key| {
        Ok(match map.add(run, blocks, key)? {
            Added::New => 1,
            Added::AlreadyThere => 0,
            Added::PastWhatAMapHolds => FAILED,
        })
    })
}

fn remove_a_key(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    with_a_key(run, arguments, |run, blocks, map, key| {
        map.remove(run, blocks, key).map(u32::from)
    })
}

fn find_a_key(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    with_a_key(run, arguments, |run, _, map, key| {
        map.find(run, key).map(u32::from)
    })
}

fn in_a_map<T>(
    run: &mut Run<'_>,
    number: u32,
    otherwise: T,
    work: impl FnOnce(&mut Run<'_>, &mut StoredBlocks, &mut KeyMap) -> Result<T, RunStop>,
) -> Result<T, RunStop> {
    with_tables(run, |run, SetsAndMaps { blocks, maps, .. }| {
        match slot(maps, number) {
            None | Some(Map::Finished) => Ok(otherwise),
            Some(Map::OfANegativeSize) => Err(a_use_of_what_is_not_held()),
            Some(Map::Held(map)) => work(run, blocks, map),
        }
    })
}

fn set_the_value_last_added(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let (value, number) = given_bytes(run, arguments)?;
    in_a_map(run, number, FAILED, |run, blocks, map| {
        let is_set = map.set_value(run, blocks, value.pointer, value.length)?;
        Ok(if is_set { 0 } else { FAILED })
    })
}

fn length_of_the_value_found(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    in_a_map(run, number, FAILED, |run, _, map| {
        Ok(map.length_of_the_value_found(run)?.unwrap_or(FAILED))
    })
}

fn the_value_found(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    let (number, length) = (integer(run, arguments, 0)?, integer(run, arguments, 1)?);
    in_a_map(run, number, NULL_POINTER, |run, _, map| {
        Ok(map
            .lend_the_value_found(run, length)?
            .map_or(NULL_POINTER, |pointer| pointer.0))
    })
}

fn finish_a_map(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    with_tables(run, |run, SetsAndMaps { blocks, maps, .. }| {
        let Some(map) = slot(maps, number) else {
            return Ok(FAILED);
        };
        match std::mem::replace(map, Map::Finished) {
            Map::OfANegativeSize => return Err(a_use_of_what_is_not_held()),
            Map::Held(map) => map.give_back(run, blocks)?,
            Map::Finished => {}
        }
        finished_in_place(run, maps, number, MAP_STATE_BYTES, Map::Finished);
        Ok(0)
    })
}
