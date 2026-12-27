use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;

const UNITS_BETWEEN_TWO_AT_FIRST: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaceOnAChain {
    pub units_passed: u64,
    pub unit: i32,
}

pub struct Waymarks {
    units: ChargedList<i32>,
    units_between_two: u64,
}

impl Waymarks {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            units: ChargedList::within(memory),
            units_between_two: UNITS_BETWEEN_TWO_AT_FIRST,
        }
    }

    pub fn passes(&mut self, place: PlaceOnAChain) {
        if place.units_passed != self.units_passed_at_the_next() {
            return;
        }
        if !self.units.pushed(place.unit) {
            self.keep_every_other_one();
        }
    }

    pub fn last_up_to(&self, units_passed: u64) -> Option<PlaceOnAChain> {
        let marks_passed = units_passed
            .checked_div(self.units_between_two)?
            .min(count_of(self.units.as_slice()));
        let index = usize::try_from(marks_passed.checked_sub(1)?).ok()?;
        Some(PlaceOnAChain {
            units_passed: marks_passed.saturating_mul(self.units_between_two),
            unit: *self.units.as_slice().get(index)?,
        })
    }

    fn units_passed_at_the_next(&self) -> u64 {
        count_of(self.units.as_slice())
            .saturating_add(1)
            .saturating_mul(self.units_between_two)
    }

    fn keep_every_other_one(&mut self) {
        let mut is_kept = true;
        self.units.retain(|_| {
            is_kept = !is_kept;
            is_kept
        });
        self.units_between_two = self.units_between_two.saturating_mul(2);
    }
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
        let mut waymarks = Waymarks::none_yet(memory);
        for _ in 0..2 {
            for units_passed in 0..UNITS_OF_THE_CHAIN {
                waymarks.passes(place(units_passed));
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
        const ROOM_FOR_64: u64 = 64 * 4;

        let farthest = farthest_from_a_waymark(&BoundedMemory::bounded_by(Some(ROOM_FOR_64)));

        assert!(farthest <= UNITS_OF_THE_CHAIN / 16, "{farthest}");
    }

    #[test]
    fn no_place_is_kept_where_there_is_no_memory() {
        let memory = BoundedMemory::bounded_by(Some(0));

        assert_eq!(farthest_from_a_waymark(&memory), UNITS_OF_THE_CHAIN - 1);
    }
}
