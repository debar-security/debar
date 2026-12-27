use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use crate::held_bytes::{BoundedMemory, GivesMemoryBack, SpareRoom};

const UNITS_BETWEEN_TWO_AT_FIRST: u64 = 32;
const FIRST_CAPACITY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaceOnAChain {
    pub units_passed: u64,
    pub unit: i32,
}

#[derive(Default)]
pub struct Waymarks(Cell<Option<Rc<PlacesKept>>>);

struct PlacesKept {
    units: RefCell<Vec<i32>>,
    units_between_two: Cell<u64>,
    room: SpareRoom,
}

impl Waymarks {
    pub fn passes(&self, place: PlaceOnAChain, memory: &BoundedMemory) {
        if !place
            .units_passed
            .is_multiple_of(UNITS_BETWEEN_TWO_AT_FIRST)
            || place.units_passed == 0
        {
            return;
        }
        let kept = self.0.take().or_else(|| PlacesKept::none_yet(memory));
        let Some(places) = kept else {
            return;
        };
        if place.units_passed == places.units_passed_at_the_next() {
            places.keep(place.unit);
        }
        self.0.set((!places.hold_none()).then_some(places));
    }

    pub fn last_up_to(&self, units_passed: u64) -> Option<PlaceOnAChain> {
        let places = self.0.take()?;
        let last = places.last_up_to(units_passed);
        self.0.set(Some(places));
        last
    }

    pub fn forget_all(&self) {
        self.0.set(None);
    }
}

impl PlacesKept {
    fn none_yet(memory: &BoundedMemory) -> Option<Rc<Self>> {
        let places = Rc::new_cyclic(|places: &Weak<Self>| Self {
            units: RefCell::new(Vec::new()),
            units_between_two: Cell::new(UNITS_BETWEEN_TWO_AT_FIRST),
            room: memory.spare_room(places.clone()),
        });
        places
            .room
            .grown_by(bytes_beside_the_units())
            .then_some(places)
    }

    fn hold_none(&self) -> bool {
        self.units.borrow().is_empty()
    }

    fn keep(&self, unit: i32) {
        if self.has_room_for_one_more() {
            self.units.borrow_mut().push(unit);
        } else {
            self.keep_every_other_one();
        }
    }

    fn has_room_for_one_more(&self) -> bool {
        let mut units = self.units.borrow_mut();
        if units.len() < units.capacity() {
            return true;
        }
        let more = units.capacity().max(FIRST_CAPACITY);
        if !self.room.grown_by(bytes_of(more)) {
            return false;
        }
        units.reserve_exact(more);
        true
    }

    fn last_up_to(&self, units_passed: u64) -> Option<PlaceOnAChain> {
        let units = self.units.borrow();
        let between_two = self.units_between_two.get();
        let marks_passed = units_passed.checked_div(between_two)?.min(count_of(&units));
        let index = usize::try_from(marks_passed.checked_sub(1)?).ok()?;
        Some(PlaceOnAChain {
            units_passed: marks_passed.saturating_mul(between_two),
            unit: *units.get(index)?,
        })
    }

    fn units_passed_at_the_next(&self) -> u64 {
        count_of(&self.units.borrow())
            .saturating_add(1)
            .saturating_mul(self.units_between_two.get())
    }

    fn keep_every_other_one(&self) {
        let mut is_kept = true;
        self.units.borrow_mut().retain(|_| {
            is_kept = !is_kept;
            is_kept
        });
        self.units_between_two
            .set(self.units_between_two.get().saturating_mul(2));
    }
}

impl GivesMemoryBack for PlacesKept {
    fn give_half_back(&self) {
        self.keep_every_other_one();
        let mut units = self.units.borrow_mut();
        let kept = units.capacity() / 2;
        if kept < FIRST_CAPACITY {
            *units = Vec::new();
        } else {
            units.shrink_to(kept);
        }
        self.room
            .shrunk_to(bytes_beside_the_units().saturating_add(bytes_of(units.capacity())));
    }
}

fn bytes_beside_the_units() -> u64 {
    const COUNTS_OF_WHO_HOLDS_THEM: usize = 2 * size_of::<usize>();
    u64::try_from(size_of::<PlacesKept>().saturating_add(COUNTS_OF_WHO_HOLDS_THEM))
        .unwrap_or(u64::MAX)
}

fn bytes_of(units: usize) -> u64 {
    u64::try_from(units.saturating_mul(size_of::<i32>())).unwrap_or(u64::MAX)
}

fn count_of(units: &[i32]) -> u64 {
    u64::try_from(units.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    const UNITS_OF_THE_CHAIN: u64 = 100_000;

    fn place(units_passed: u64) -> PlaceOnAChain {
        PlaceOnAChain {
            units_passed,
            unit: i32::try_from(units_passed * 3).unwrap(),
        }
    }

    fn farthest_from_a_waymark(memory: &BoundedMemory) -> u64 {
        let waymarks = Waymarks::default();
        for _ in 0..2 {
            for units_passed in 0..UNITS_OF_THE_CHAIN {
                waymarks.passes(place(units_passed), memory);
            }
        }
        (0..UNITS_OF_THE_CHAIN)
            .map(|wanted| {
                let nearest = waymarks.last_up_to(wanted).unwrap_or_else(|| place(0));
                assert_eq!(nearest, place(nearest.units_passed));
                wanted.checked_sub(nearest.units_passed).unwrap()
            })
            .max()
            .unwrap()
    }

    #[test]
    fn every_place_passed_lies_close_behind_a_waymark_however_long_the_chain() {
        let farthest = farthest_from_a_waymark(&BoundedMemory::bounded_by(None));

        assert!(farthest < UNITS_BETWEEN_TWO_AT_FIRST, "{farthest}");
    }

    #[test]
    fn waymarks_lie_farther_apart_where_the_memory_holds_fewer_and_still_reach_the_whole_chain() {
        let room_for_64 = bytes_beside_the_units() + 64 * 4;

        let farthest = farthest_from_a_waymark(&BoundedMemory::bounded_by(Some(room_for_64)));

        assert!(farthest <= UNITS_OF_THE_CHAIN / 16, "{farthest}");
    }

    #[test]
    fn no_place_is_kept_where_there_is_no_memory() {
        let memory = BoundedMemory::bounded_by(Some(0));

        assert_eq!(farthest_from_a_waymark(&memory), UNITS_OF_THE_CHAIN - 1);
    }

    #[test]
    fn waymarks_give_their_memory_back_to_whatever_needs_it_and_still_lead_to_the_right_places() {
        const ROOM: u64 = 16 * 1024;
        const LIST_OF_THOSE_LENT_TO: u64 = 128;
        let memory = BoundedMemory::bounded_by(Some(ROOM));
        let waymarks = Waymarks::default();
        (0..UNITS_OF_THE_CHAIN).for_each(|passed| waymarks.passes(place(passed), &memory));
        assert!(memory.spare_held() > 0 && memory.held() == 0);

        for needed in (0..=ROOM).step_by(256) {
            let room = memory.room_for(needed);

            assert!(room.is_some(), "{needed} bytes were refused");
            let beyond = (memory.held() + memory.spare_held()).saturating_sub(ROOM);
            assert!(
                beyond <= bytes_beside_the_units() + LIST_OF_THOSE_LENT_TO,
                "{needed}: {beyond}"
            );
            for wanted in (0..UNITS_OF_THE_CHAIN).step_by(997) {
                let nearest = waymarks.last_up_to(wanted).unwrap_or_else(|| place(0));
                assert!(nearest.units_passed <= wanted);
                assert_eq!(nearest, place(nearest.units_passed));
            }
        }
        let _everything = memory.room_for(ROOM);
        (0..UNITS_OF_THE_CHAIN).for_each(|passed| waymarks.passes(place(passed), &memory));
        assert_eq!(memory.spare_held(), 0);
    }
}
