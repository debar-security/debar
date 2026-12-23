use std::cmp::Reverse;
use std::collections::BTreeSet;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::ole2::powerpoint_storages::{Record, record_at};

pub const CURRENT_USER_STREAM: &str = "current user";
const CURRENT_USER: u16 = 0x0ff6;
const CURRENT_EDIT_AT: u64 = 16;
const EDIT: u16 = 0x0ff5;
const EARLIER_EDIT_AT: u64 = 8;
const EDIT_FIELDS_BYTES: u64 = 8;
const NO_EARLIER_EDIT: u32 = 0;
const PLACES: u16 = 0x1772;
const PLACE_BYTES: u64 = 4;
const PLACES_IN_A_RUN_SHIFT: u32 = 20;
const PLACES_READ_AT_ONCE: u64 = 4096;
const EDIT_HELD_BYTES: u64 = 64;
const START_BEFORE_THE_1997_FORMAT: [u8; 8] = [3, 0, 0, 0, 0xff, 0xff, 0, 0];

pub struct PlacesListed {
    pub highest_first: ChargedList<u32>,
    pub every_edit_was_followed: bool,
}

pub fn current_edit(current_user: &dyn ObjectBytes) -> Result<Option<u32>, InputError> {
    let Some(start) = read_within(current_user, 0, CURRENT_EDIT_AT.saturating_add(4))? else {
        return Ok(None);
    };
    let fields = Fields::of(&start);
    Ok((fields.u16_at(2) == CURRENT_USER).then(|| fields.u32_at(16)))
}

pub fn is_of_the_format_before_1997(document: &Object<'_>) -> Result<bool, InputError> {
    let length = START_BEFORE_THE_1997_FORMAT.length();
    Ok(
        read_within(document, 0, length)?
            .is_some_and(|start| start == START_BEFORE_THE_1997_FORMAT),
    )
}

pub fn places_listed(
    document: &Object<'_>,
    current_edits: &BTreeSet<u32>,
    memory: &BoundedMemory,
) -> Result<Option<PlacesListed>, InputError> {
    let mut places = ChargedList::within(memory);
    let mut followed = BTreeSet::new();
    let mut room = memory.growing_room();
    let mut every_edit_was_followed = false;
    for current in current_edits {
        let mut at = *current;
        while let Some((earlier, listed)) = edit_at(document, at)? {
            if !followed.insert(at) {
                break;
            }
            if !room.grown_by(EDIT_HELD_BYTES) || !each_place_added(document, &listed, &mut places)?
            {
                return Ok(None);
            }
            if earlier == NO_EARLIER_EDIT {
                every_edit_was_followed = true;
                break;
            }
            if earlier >= at {
                break;
            }
            at = earlier;
        }
    }
    places.sort_by_key(|at| Reverse(*at));
    Ok(Some(PlacesListed {
        highest_first: places,
        every_edit_was_followed,
    }))
}

fn edit_at(document: &Object<'_>, at: u32) -> Result<Option<(u32, Record)>, InputError> {
    let Some(edit) = record_at(document, u64::from(at))?.filter(|record| record.kind == EDIT)
    else {
        return Ok(None);
    };
    let Some(fields) = read_within(
        document,
        edit.body.saturating_add(EARLIER_EDIT_AT),
        EDIT_FIELDS_BYTES,
    )?
    else {
        return Ok(None);
    };
    let fields = Fields::of(&fields);
    let listed = record_at(document, u64::from(fields.u32_at(4)))?;
    Ok(listed
        .filter(|record| record.kind == PLACES)
        .map(|listed| (fields.u32_at(0), listed)))
}

fn each_place_added(
    document: &Object<'_>,
    listed: &Record,
    places: &mut ChargedList<u32>,
) -> Result<bool, InputError> {
    let end = listed
        .body
        .saturating_add(listed.length)
        .min(document.length());
    let mut at = listed.body;
    let mut left_in_the_run = 0u32;
    while at < end {
        let Some(read) = read_within(
            document,
            at,
            end.saturating_sub(at).min(PLACES_READ_AT_ONCE),
        )?
        else {
            return Ok(true);
        };
        for field in read.as_chunks::<4>().0 {
            let field = u32::from_le_bytes(*field);
            if left_in_the_run == 0 {
                left_in_the_run = field >> PLACES_IN_A_RUN_SHIFT;
            } else {
                left_in_the_run = left_in_the_run.saturating_sub(1);
                if !places.pushed(field) {
                    return Ok(false);
                }
            }
        }
        at = at.saturating_add(read.as_slice().length().max(PLACE_BYTES));
    }
    Ok(true)
}
