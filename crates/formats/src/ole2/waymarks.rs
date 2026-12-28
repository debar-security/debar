use std::cell::Cell;

use crate::held_bytes::BoundedMemory;
use crate::lent_places::{Holder, PlaceOnAChain};

#[derive(Default)]
pub struct Waymarks(Cell<Option<Holder>>);

impl Waymarks {
    pub fn passes(&self, place: PlaceOnAChain, memory: &BoundedMemory) {
        let still_held = self
            .0
            .get()
            .and_then(|holder| memory.place_passed(holder, place));
        self.0
            .set(still_held.or_else(|| memory.lend_places_from(place)));
    }

    pub fn last_up_to(&self, units_passed: u64, memory: &BoundedMemory) -> Option<PlaceOnAChain> {
        memory.last_place_up_to(self.0.get()?, units_passed)
    }

    pub fn forget_all(&self, memory: &BoundedMemory) {
        if let Some(holder) = self.0.take() {
            memory.places_returned_by(holder);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    const UNITS_OF_THE_CHAIN: u64 = 100_000;
    const BYTES_BESIDE_THE_PLACES: u64 = 64;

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
                let nearest = waymarks
                    .last_up_to(wanted, memory)
                    .unwrap_or_else(|| place(0));
                assert_eq!(nearest, place(nearest.units_passed));
                wanted.checked_sub(nearest.units_passed).unwrap()
            })
            .max()
            .unwrap()
    }

    #[test]
    fn every_place_passed_lies_close_behind_a_waymark_however_long_the_chain() {
        let farthest = farthest_from_a_waymark(&BoundedMemory::bounded_by(None));

        assert!(farthest < 32, "{farthest}");
    }

    #[test]
    fn waymarks_lie_farther_apart_where_the_memory_holds_fewer_and_still_reach_the_whole_chain() {
        let room_for_64 = 64 * 4 + BYTES_BESIDE_THE_PLACES;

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
        let memory = BoundedMemory::bounded_by(Some(ROOM));
        let waymarks = Waymarks::default();
        (0..UNITS_OF_THE_CHAIN).for_each(|passed| waymarks.passes(place(passed), &memory));
        assert!(memory.lent() > 0 && memory.held() == 0);

        for needed in (0..=ROOM).step_by(256) {
            let room = memory.room_for(needed);

            assert!(room.is_some(), "{needed} bytes were refused");
            assert!(memory.held() + memory.lent() <= ROOM, "{needed}");
            for wanted in (0..UNITS_OF_THE_CHAIN).step_by(997) {
                let nearest = waymarks
                    .last_up_to(wanted, &memory)
                    .unwrap_or_else(|| place(0));
                assert!(nearest.units_passed <= wanted);
                assert_eq!(nearest, place(nearest.units_passed));
            }
        }
        let _everything = memory.room_for(ROOM);
        (0..UNITS_OF_THE_CHAIN).for_each(|passed| waymarks.passes(place(passed), &memory));
        assert_eq!(memory.lent(), 0);
    }

    #[test]
    fn all_that_is_held_for_each_of_many_holders_is_counted() {
        const HOLDERS: u64 = 100;
        const LEAST_BYTES_FOR_A_HOLDER: u64 = 48;
        let memory = BoundedMemory::bounded_by(None);
        let holders: Vec<Waymarks> = (0..HOLDERS).map(|_| Waymarks::default()).collect();
        for waymarks in &holders {
            waymarks.passes(place(32), &memory);
        }

        assert!(memory.lent() >= HOLDERS * LEAST_BYTES_FOR_A_HOLDER);

        for waymarks in &holders {
            waymarks.forget_all(&memory);
        }
        assert_eq!(memory.lent(), 0);
    }

    fn drawn(state: &mut u64, below: u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state % below
    }

    #[test]
    fn what_is_lent_never_passes_the_bound_nor_refuses_what_is_needed_however_many_hold_it() {
        const DOCUMENTS: u64 = 400;
        const STEPS: usize = 200;
        const MOST_HOLDERS: usize = 40;
        let mut taken_back = 0;
        for document in 1..=DOCUMENTS {
            let mut state = document * 0x9e37_79b9;
            let most = [0, 200, 1_000, 4_096, 20_000, 300_000][as_index(document % 6)];
            let memory = BoundedMemory::bounded_by(Some(most));
            let mut needed = Vec::new();
            let mut streams: Vec<(Waymarks, u64)> = Vec::new();
            for _ in 0..STEPS {
                let lent_before = memory.lent();
                match drawn(&mut state, 6) {
                    0 | 1 => {
                        let bytes = drawn(&mut state, most / 3 + 2);
                        let fits = memory.held() + bytes <= most;
                        let room = memory.room_for(bytes);
                        assert_eq!(room.is_some(), fits);
                        needed.extend(room);
                        taken_back += u64::from(memory.lent() < lent_before);
                    }
                    2 if !needed.is_empty() => {
                        let at = as_index(drawn(&mut state, needed.len().try_into().unwrap()));
                        needed.swap_remove(at);
                    }
                    3 if !streams.is_empty() => {
                        let at = as_index(drawn(&mut state, streams.len().try_into().unwrap()));
                        streams.swap_remove(at).0.forget_all(&memory);
                    }
                    _ => {
                        if streams.len() < MOST_HOLDERS {
                            streams.push((Waymarks::default(), 0));
                        }
                        let at = as_index(drawn(&mut state, streams.len().try_into().unwrap()));
                        let (waymarks, reached) = &mut streams[at];
                        let to = *reached + drawn(&mut state, 5_000);
                        (*reached..to).for_each(|passed| waymarks.passes(place(passed), &memory));
                        *reached = to;
                    }
                }
                assert!(memory.held() + memory.lent() <= most);
                for (waymarks, reached) in &streams {
                    let wanted = drawn(&mut state, reached + 1);
                    if let Some(nearest) = waymarks.last_up_to(wanted, &memory) {
                        assert!(nearest.units_passed <= wanted);
                        assert_eq!(nearest, place(nearest.units_passed));
                    }
                }
            }
            for (waymarks, _) in streams {
                waymarks.forget_all(&memory);
            }
            assert_eq!(memory.lent(), 0);
        }
        assert!(taken_back > DOCUMENTS, "{taken_back}");
    }

    fn as_index(number: u64) -> usize {
        usize::try_from(number).unwrap()
    }
}
