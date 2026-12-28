use std::num::NonZeroU64;

const UNITS_BETWEEN_TWO_AT_FIRST: u64 = 32;
const FIRST_CAPACITY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaceOnAChain {
    pub units_passed: u64,
    pub unit: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Holder(NonZeroU64);

#[derive(Debug)]
struct PlacesKept {
    holder: Holder,
    held_within: Option<u64>,
    units_between_two: u64,
    units: Vec<i32>,
}

#[derive(Debug, Default)]
pub struct PlacesLent {
    to: Vec<PlacesKept>,
    holders_so_far: u64,
    bytes_of_units: u64,
    least_held_within: Option<u64>,
}

impl PlacesLent {
    pub fn bytes(&self) -> u64 {
        self.bytes_of_units
            .saturating_add(bytes_of::<PlacesKept>(self.to.capacity()))
    }

    pub const fn least_held_within(&self) -> Option<u64> {
        self.least_held_within
    }

    fn note_the_least_held_within(&mut self) {
        self.least_held_within = self.to.iter().filter_map(|places| places.held_within).min();
    }

    pub fn lent_to_another(
        &mut self,
        first: PlaceOnAChain,
        held_within: Option<u64>,
        room: u64,
    ) -> Option<Holder> {
        if first.units_passed != UNITS_BETWEEN_TWO_AT_FIRST {
            return None;
        }
        let more = if self.to.len() == self.to.capacity() {
            self.to.capacity().max(1)
        } else {
            0
        };
        let bytes_of_the_units = bytes_of::<i32>(FIRST_CAPACITY);
        let needed = bytes_of::<PlacesKept>(more).saturating_add(bytes_of_the_units);
        if self.bytes().saturating_add(needed) > room {
            return None;
        }
        self.holders_so_far = self.holders_so_far.saturating_add(1);
        let holder = Holder(NonZeroU64::new(self.holders_so_far)?);
        let mut units = Vec::with_capacity(FIRST_CAPACITY);
        units.push(first.unit);
        self.to.reserve_exact(more);
        self.bytes_of_units = self
            .bytes_of_units
            .saturating_add(bytes_of::<i32>(units.capacity()));
        self.to.push(PlacesKept {
            holder,
            held_within,
            units_between_two: UNITS_BETWEEN_TWO_AT_FIRST,
            units,
        });
        self.note_the_least_held_within();
        Some(holder)
    }

    pub fn passes(&mut self, holder: Holder, place: PlaceOnAChain, room: u64) {
        let left = room.saturating_sub(self.bytes());
        let Some(places) = self.position(holder).and_then(|at| self.to.get_mut(at)) else {
            return;
        };
        if place.units_passed != places.units_passed_at_the_next() {
            return;
        }
        let capacity = places.units.capacity();
        if places.units.len() == capacity {
            if bytes_of::<i32>(capacity) > left {
                places.keep_every_other_one();
                return;
            }
            places.units.reserve_exact(capacity);
            let more = places.units.capacity().saturating_sub(capacity);
            self.bytes_of_units = self.bytes_of_units.saturating_add(bytes_of::<i32>(more));
        }
        places.units.push(place.unit);
    }

    pub fn last_up_to(&self, holder: Holder, units_passed: u64) -> Option<PlaceOnAChain> {
        self.to
            .get(self.position(holder)?)?
            .last_up_to(units_passed)
    }

    pub fn still_lent_to(&self, holder: Holder) -> bool {
        self.position(holder).is_some()
    }

    pub fn returned_by(&mut self, holder: Holder) {
        if let Some(at) = self.position(holder) {
            let places = self.to.remove(at);
            self.bytes_of_units = self
                .bytes_of_units
                .saturating_sub(bytes_of::<i32>(places.units.capacity()));
            if self.to.len() <= self.to.capacity() / 4 {
                self.to.shrink_to(self.to.len().saturating_mul(2));
            }
            self.note_the_least_held_within();
        }
    }

    pub fn take_back_what_does_not_fit_beside(&mut self, needed: u64) {
        while self.does_not_fit_beside(needed) {
            for at in 0..self.to.len() {
                let lent = self.bytes();
                let Some(places) = self.to.get_mut(at) else {
                    continue;
                };
                if !places.fit(needed.saturating_add(lent)) {
                    let before = places.units.capacity();
                    places.give_half_back();
                    let given = before.saturating_sub(places.units.capacity());
                    self.bytes_of_units =
                        self.bytes_of_units.saturating_sub(bytes_of::<i32>(given));
                }
            }
            self.to.retain(|places| !places.units.is_empty());
            self.to.shrink_to_fit();
        }
        self.note_the_least_held_within();
    }

    fn does_not_fit_beside(&self, needed: u64) -> bool {
        let held = needed.saturating_add(self.bytes());
        self.to.iter().any(|places| !places.fit(held))
    }

    fn position(&self, holder: Holder) -> Option<usize> {
        self.to
            .binary_search_by_key(&holder, |places| places.holder)
            .ok()
    }
}

impl PlacesKept {
    fn fit(&self, held: u64) -> bool {
        self.held_within.is_none_or(|most| held <= most)
    }

    fn last_up_to(&self, units_passed: u64) -> Option<PlaceOnAChain> {
        let marks_passed = units_passed
            .checked_div(self.units_between_two)?
            .min(count_of(&self.units));
        let index = usize::try_from(marks_passed.checked_sub(1)?).ok()?;
        Some(PlaceOnAChain {
            units_passed: marks_passed.saturating_mul(self.units_between_two),
            unit: *self.units.get(index)?,
        })
    }

    fn units_passed_at_the_next(&self) -> u64 {
        count_of(&self.units)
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

    fn give_half_back(&mut self) {
        self.keep_every_other_one();
        let kept = self.units.capacity() / 2;
        if kept < FIRST_CAPACITY {
            self.units = Vec::new();
        } else {
            self.units.shrink_to(kept);
        }
    }
}

pub const fn is_kept(units_passed: u64) -> bool {
    units_passed > 0 && units_passed.is_multiple_of(UNITS_BETWEEN_TWO_AT_FIRST)
}

fn bytes_of<T>(count: usize) -> u64 {
    u64::try_from(count.saturating_mul(size_of::<T>())).unwrap_or(u64::MAX)
}

fn count_of(units: &[i32]) -> u64 {
    u64::try_from(units.len()).unwrap_or(u64::MAX)
}
