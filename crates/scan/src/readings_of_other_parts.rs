use std::collections::BTreeMap;

use debar_formats::{Accounts, GrowingRoom, ObjectWindow};

use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};
use crate::report::{LayerId, LimitEvent};

const ROOM_FOR_A_PLACE: u64 = 128;
const UNITS_FOR_A_PLACE: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadingId(usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PlaceInAContainer {
    container: LayerId,
    offset: u64,
    length: u64,
}

impl PlaceInAContainer {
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

struct Reading {
    inside: Option<ReadingId>,
    places_not_scanned: usize,
}

const DAMAGE_HELD_BACK_BYTES: u64 = ROOM_A_GROWN_LIST_TAKES * widened(size_of::<DamageHeldBack>());

struct DamageHeldBack {
    reading: ReadingId,
    damage: LimitEvent,
}

pub(crate) struct ReadingsOfOtherParts {
    readings: Vec<Reading>,
    places_not_scanned: BTreeMap<PlaceInAContainer, ReadingId>,
    held_back: Vec<DamageHeldBack>,
    room: GrowingRoom,
}

impl ReadingsOfOtherParts {
    pub(crate) fn kept_in(accounts: &Accounts) -> Self {
        Self {
            readings: Vec::new(),
            places_not_scanned: BTreeMap::new(),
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
            let place = PlaceInAContainer {
                container,
                offset: window.offset,
                length: window.length,
            };
            each_place_is_named_once &= self.places_not_scanned.insert(place, reading).is_none();
        }
        self.readings.push(Reading {
            inside,
            places_not_scanned: windows.len(),
        });
        each_place_is_named_once.then_some(reading)
    }

    pub(crate) fn scanned_by_itself(&mut self, place: PlaceInAContainer) {
        if let Some(ReadingId(reading)) = self.places_not_scanned.remove(&place)
            && let Some(reading) = self.readings.get_mut(reading)
        {
            reading.places_not_scanned = reading.places_not_scanned.saturating_sub(1);
        }
    }

    pub(crate) fn holds_back(&mut self, reading: ReadingId, damage: LimitEvent) -> bool {
        if self
            .held_back
            .iter()
            .any(|held| held.reading == reading && held.damage == damage)
        {
            return true;
        }
        let has_room = self.room.grown_by(DAMAGE_HELD_BACK_BYTES);
        if has_room {
            self.held_back.push(DamageHeldBack { reading, damage });
        }
        has_room
    }

    pub(crate) fn damage_to_name(&mut self) -> Vec<LimitEvent> {
        let held_back = std::mem::take(&mut self.held_back);
        held_back
            .into_iter()
            .filter(|held| !self.all_of_it_was_scanned_by_other_parts(held.reading))
            .map(|held| held.damage)
            .collect()
    }

    fn all_of_it_was_scanned_by_other_parts(&self, reading: ReadingId) -> bool {
        let mut around = Some(reading);
        while let Some(ReadingId(at)) = around {
            let Some(reading) = self.readings.get(at) else {
                return false;
            };
            if reading.places_not_scanned == 0 {
                return true;
            }
            around = reading.inside;
        }
        false
    }
}

#[cfg(test)]
mod tests;
