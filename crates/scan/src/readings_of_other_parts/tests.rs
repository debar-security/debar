#![allow(clippy::unwrap_used)]

use debar_formats::{Accounts, BoundedMemory, ObjectWindow};
use debar_matching::WorkMeter;

use super::{ROOM_FOR_A_PLACE, ReadingsOfOtherParts, UNITS_FOR_A_PLACE};
use crate::report::LayerId;

const PLACES: [ObjectWindow; 2] = [
    ObjectWindow {
        offset: 0,
        length: 10,
    },
    ObjectWindow {
        offset: 20,
        length: 10,
    },
];

fn is_a_reading(room: u64, work: u64) -> bool {
    let accounts = Accounts::kept_apart(
        BoundedMemory::bounded_by(Some(room)),
        WorkMeter::allowing(work),
    );
    ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default())
        .one_read_from(LayerId(0), &PLACES, None, &accounts)
        .is_some()
}

#[test]
fn a_reading_is_kept_only_with_room_and_work_for_each_of_its_places() {
    let room = 2 * ROOM_FOR_A_PLACE;
    let work = 2 * UNITS_FOR_A_PLACE;
    assert!(is_a_reading(room, work));
    assert!(!is_a_reading(room - 1, work));
    assert!(!is_a_reading(room, work - 1));
}
