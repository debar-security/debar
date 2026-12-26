use std::collections::BTreeMap;

use debar_formats::{Accounts, GrowingRoom, ObjectWindow};

use crate::report::LayerId;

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

pub(crate) struct ReadingsOfOtherParts {
    readings: Vec<Reading>,
    places_not_scanned: BTreeMap<PlaceInAContainer, ReadingId>,
    room: GrowingRoom,
}

impl ReadingsOfOtherParts {
    pub(crate) fn kept_in(accounts: &Accounts) -> Self {
        Self {
            readings: Vec::new(),
            places_not_scanned: BTreeMap::new(),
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

    pub(crate) fn all_of_it_was_scanned_by_other_parts(&self, reading: ReadingId) -> bool {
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
