use std::collections::BTreeMap;

use debar_formats::{Accounts, GrowingRoom, Limit, ObjectWindow};

use crate::report::{LayerId, LimitEvent};

const ROOM_FOR_A_PLACE: u64 = 128;
const ROOM_FOR_A_COVERING: u64 = 64;
const UNITS_FOR_A_PLACE: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadingId(usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PlaceOfAPart {
    container: LayerId,
    offset: u64,
    length: u64,
}

impl PlaceOfAPart {
    pub(crate) fn read_from(container: LayerId, windows: &[ObjectWindow]) -> Option<Self> {
        let [ObjectWindow { offset, length }] = *windows else {
            return None;
        };
        Some(Self {
            container,
            offset,
            length,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CoveringId(usize);

struct Reading {
    inside: Option<ReadingId>,
    places_not_scanned: usize,
    places_covered: usize,
    covered_by: Option<CoveringId>,
}

struct Covering {
    inside: Option<CoveringId>,
    was_scanned: bool,
    something_was_named: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WhereInTheTree {
    pub(crate) reading: Option<ReadingId>,
    pub(crate) covering: Option<CoveringId>,
}

struct HeldBack {
    reading: ReadingId,
    covering: Option<CoveringId>,
    event: LimitEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueueAtTheEnd {
    WasEmptied,
    StillHeldObjects,
}

pub(crate) struct ReadingsOfOtherParts {
    readings: Vec<Reading>,
    places_not_scanned: BTreeMap<PlaceOfAPart, ReadingId>,
    coverings: Vec<Covering>,
    held_back: Vec<HeldBack>,
    room: GrowingRoom,
}

impl ReadingsOfOtherParts {
    pub(crate) fn kept_in(accounts: &Accounts) -> Self {
        Self {
            readings: Vec::new(),
            places_not_scanned: BTreeMap::new(),
            coverings: Vec::new(),
            held_back: Vec::new(),
            room: accounts.memory().growing_room(),
        }
    }

    pub(crate) fn one_read_from(
        &mut self,
        container: LayerId,
        windows: &[ObjectWindow],
        inside: Option<ReadingId>,
        accounts: &Accounts,
    ) -> Option<ReadingId> {
        if windows.is_empty() {
            return None;
        }
        let places = u64::try_from(windows.len()).unwrap_or(u64::MAX);
        accounts
            .work()
            .charge_within_the_budget(places.saturating_mul(UNITS_FOR_A_PLACE))
            .ok()?;
        if !self.room.grown_by(places.saturating_mul(ROOM_FOR_A_PLACE)) {
            return None;
        }
        let reading = ReadingId(self.readings.len());
        let mut each_place_is_named_once = true;
        for window in windows {
            let place = PlaceOfAPart {
                container,
                offset: window.offset,
                length: window.length,
            };
            each_place_is_named_once &= self.places_not_scanned.insert(place, reading).is_none();
        }
        self.readings.push(Reading {
            inside,
            places_not_scanned: windows.len(),
            places_covered: 0,
            covered_by: None,
        });
        each_place_is_named_once.then_some(reading)
    }

    pub(crate) fn scanned_by_itself(&mut self, place: PlaceOfAPart) {
        if let Some(ReadingId(reading)) = self.places_not_scanned.remove(&place)
            && let Some(reading) = self.readings.get_mut(reading)
        {
            reading.places_not_scanned = reading.places_not_scanned.saturating_sub(1);
        }
    }

    pub(crate) fn one_covering_the_readings_in(
        &mut self,
        container: LayerId,
        windows: &[ObjectWindow],
        inside: Option<CoveringId>,
        accounts: &Accounts,
    ) -> Option<CoveringId> {
        let [covered] = *windows else {
            return None;
        };
        let covering = CoveringId(self.coverings.len());
        let place_at = |offset: u64, length: u64| PlaceOfAPart {
            container,
            offset,
            length,
        };
        let places = place_at(covered.offset, 0)..=place_at(covered.end(), 0);
        let mut covers_a_place = false;
        for (place, ReadingId(reading)) in self.places_not_scanned.range(places) {
            accounts
                .work()
                .charge_within_the_budget(UNITS_FOR_A_PLACE)
                .ok()?;
            if place.offset.saturating_add(place.length) <= covered.end()
                && let Some(reading) = self.readings.get_mut(*reading)
            {
                if reading.covered_by != Some(covering) {
                    reading.covered_by = Some(covering);
                    reading.places_covered = 0;
                }
                reading.places_covered = reading.places_covered.saturating_add(1);
                covers_a_place = true;
            }
        }
        if !covers_a_place || !self.room.grown_by(ROOM_FOR_A_COVERING) {
            return None;
        }
        self.coverings.push(Covering {
            inside,
            was_scanned: false,
            something_was_named: false,
        });
        Some(covering)
    }

    pub(crate) fn covering_part_scanned(&mut self, CoveringId(covering): CoveringId) {
        if let Some(covering) = self.coverings.get_mut(covering) {
            covering.was_scanned = true;
        }
    }

    pub(crate) fn something_named_in(&mut self, covering: Option<CoveringId>) {
        if let Some(CoveringId(covering)) = covering
            && let Some(covering) = self.coverings.get_mut(covering)
        {
            covering.something_was_named = true;
        }
    }

    pub(crate) fn holds_back(&mut self, found_in: WhereInTheTree, event: LimitEvent) -> bool {
        let Some(reading) = found_in
            .reading
            .filter(|_| matches!(event.limit, Limit::DamagedStructure | Limit::MissingVolume))
        else {
            return false;
        };
        if !self
            .held_back
            .iter()
            .any(|held| held.reading == reading && held.event == event)
        {
            self.held_back.push(HeldBack {
                reading,
                covering: found_in.covering,
                event,
            });
        }
        true
    }

    pub(crate) fn held_back_to_name(&mut self, queue: QueueAtTheEnd) -> Vec<LimitEvent> {
        let read_whole = self.coverings_read_whole(queue);
        std::mem::take(&mut self.held_back)
            .into_iter()
            .filter(|held| {
                !self.is_settled(held, &|CoveringId(at)| read_whole.get(at) == Some(&true))
            })
            .map(|held| held.event)
            .collect()
    }

    fn coverings_read_whole(&self, queue: QueueAtTheEnd) -> Vec<bool> {
        let mut read_whole: Vec<bool> = self
            .coverings
            .iter()
            .map(|covering| {
                queue == QueueAtTheEnd::WasEmptied
                    && covering.was_scanned
                    && !covering.something_was_named
            })
            .collect();
        let mut held_in: BTreeMap<CoveringId, Vec<&HeldBack>> = BTreeMap::new();
        for held in &self.held_back {
            if let Some(covering) = held.covering {
                held_in.entry(covering).or_default().push(held);
            }
        }
        for (at, covering) in self.coverings.iter().enumerate().rev() {
            let deeper = |other: CoveringId| {
                other > CoveringId(at) && read_whole.get(other.0) == Some(&true)
            };
            let names_nothing = held_in
                .get(&CoveringId(at))
                .is_none_or(|held| held.iter().all(|held| self.is_settled(held, &deeper)));
            let is_whole = names_nothing && read_whole.get(at) == Some(&true);
            for at in [Some(CoveringId(at)), covering.inside]
                .into_iter()
                .flatten()
            {
                if !is_whole && let Some(whole) = read_whole.get_mut(at.0) {
                    *whole = false;
                }
            }
        }
        read_whole
    }

    fn is_settled(&self, held: &HeldBack, is_read_whole: &dyn Fn(CoveringId) -> bool) -> bool {
        let mut around = Some(held.reading);
        while let Some(ReadingId(at)) = around {
            let Some(reading) = self.readings.get(at) else {
                return false;
            };
            let is_covered = reading.places_covered >= reading.places_not_scanned
                && reading.covered_by.is_some_and(is_read_whole);
            let was_scanned_by_other_parts =
                held.event.limit == Limit::DamagedStructure && reading.places_not_scanned == 0;
            if is_covered || was_scanned_by_other_parts {
                return true;
            }
            around = reading.inside;
        }
        false
    }
}

#[cfg(test)]
mod tests;
