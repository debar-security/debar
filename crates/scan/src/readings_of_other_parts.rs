use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use debar_formats::{Accounts, BoundedMemory, GrowingRoom, ObjectWindow, ReadBy};
use debar_image::ObjectKind;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WhereAPartBegins {
    pub(crate) container: LayerId,
    pub(crate) offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ObjectBegun {
    pub(crate) begins: WhereAPartBegins,
    pub(crate) kind: ObjectKind,
}

impl ObjectBegun {
    const fn first_of(begins: WhereAPartBegins) -> Self {
        Self {
            begins,
            kind: ObjectKind::Untyped,
        }
    }
}

struct Reading {
    inside: Option<ReadingId>,
    of: ReadingOf,
}

enum ReadingOf {
    PlacesNotAllScanned(usize),
    AnObjectReadPastItsPart(ObjectBegun),
    APartTheReferenceAloneReads(WhereAPartBegins),
    AMarkInAPart { a_part_was_scanned_around_it: bool },
}

struct MarkToSettle {
    container: LayerId,
    lies: Range<u64>,
    reading: ReadingId,
}

pub(crate) struct ReadingsOfOtherParts {
    readings: Vec<Reading>,
    places_not_scanned: BTreeMap<PlaceInAContainer, ReadingId>,
    begun_and_scanned: BTreeSet<ObjectBegun>,
    scanned_as_the_reference_alone_reads: BTreeSet<ObjectBegun>,
    read_alike: BTreeSet<ObjectBegun>,
    marks_to_settle: Vec<MarkToSettle>,
    room: GrowingRoom,
    room_for_those_begun: GrowingRoom,
}

impl ReadingsOfOtherParts {
    pub(crate) fn kept_in(accounts: &Accounts, containers: &BoundedMemory) -> Self {
        Self {
            readings: Vec::new(),
            places_not_scanned: BTreeMap::new(),
            begun_and_scanned: BTreeSet::new(),
            scanned_as_the_reference_alone_reads: BTreeSet::new(),
            read_alike: BTreeSet::new(),
            marks_to_settle: Vec::new(),
            room: accounts.memory().growing_room(),
            room_for_those_begun: containers.growing_room(),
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
            of: ReadingOf::PlacesNotAllScanned(windows.len()),
        });
        each_place_is_named_once.then_some(reading)
    }

    pub(crate) fn scanned_by_itself(&mut self, place: PlaceInAContainer) {
        if let Some(ReadingId(reading)) = self.places_not_scanned.remove(&place)
            && let Some(reading) = self.readings.get_mut(reading)
            && let ReadingOf::PlacesNotAllScanned(left) = &mut reading.of
        {
            *left = left.saturating_sub(1);
        }
    }

    pub(crate) fn one_of_an_object_found_where_it_begins(
        &mut self,
        object: ObjectBegun,
        inside: Option<ReadingId>,
        accounts: &Accounts,
    ) -> Option<ReadingId> {
        self.one_more(ReadingOf::AnObjectReadPastItsPart(object), inside, accounts)
    }

    pub(crate) fn one_of_a_part_the_reference_alone_reads(
        &mut self,
        begins: WhereAPartBegins,
        inside: Option<ReadingId>,
        accounts: &Accounts,
    ) -> Option<ReadingId> {
        self.one_more(
            ReadingOf::APartTheReferenceAloneReads(begins),
            inside,
            accounts,
        )
    }

    pub(crate) fn one_of_a_mark_that_may_lie_in_a_part(
        &mut self,
        container: LayerId,
        lies: Range<u64>,
        inside: Option<ReadingId>,
        accounts: &Accounts,
    ) -> Option<ReadingId> {
        if !self.room.grown_by(ROOM_FOR_A_PLACE) {
            return None;
        }
        let unsettled = ReadingOf::AMarkInAPart {
            a_part_was_scanned_around_it: false,
        };
        let reading = self.one_more(unsettled, inside, accounts)?;
        self.marks_to_settle.push(MarkToSettle {
            container,
            lies,
            reading,
        });
        Some(reading)
    }

    pub(crate) fn marks_settled_in(
        &mut self,
        container: LayerId,
        a_part_was_scanned_around: impl Fn(&Range<u64>) -> bool,
    ) {
        let readings = &mut self.readings;
        self.marks_to_settle.retain(|mark| {
            if mark.container != container {
                return true;
            }
            let ReadingId(at) = mark.reading;
            if let Some(reading) = readings.get_mut(at) {
                reading.of = ReadingOf::AMarkInAPart {
                    a_part_was_scanned_around_it: a_part_was_scanned_around(&mark.lies),
                };
            }
            false
        });
    }

    pub(crate) fn is_of_an_object_read_past_its_part(&self, reading: ReadingId) -> bool {
        let mut around = Some(reading);
        while let Some(reading) = around.and_then(|ReadingId(at)| self.readings.get(at)) {
            if matches!(reading.of, ReadingOf::AnObjectReadPastItsPart(_)) {
                return true;
            }
            around = reading.inside;
        }
        false
    }

    fn one_more(
        &mut self,
        of: ReadingOf,
        inside: Option<ReadingId>,
        accounts: &Accounts,
    ) -> Option<ReadingId> {
        accounts
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PLACE)
            .ok()?;
        if !self.room.grown_by(ROOM_FOR_A_PLACE) {
            return None;
        }
        let reading = ReadingId(self.readings.len());
        self.readings.push(Reading { inside, of });
        Some(reading)
    }

    pub(crate) fn begun_and_scanned_by_itself(
        &mut self,
        object: ObjectBegun,
        read_by: ReadBy,
        accounts: &Accounts,
    ) {
        if accounts
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PLACE)
            .is_ok()
            && self
                .room_for_those_begun
                .grown_by(ROOM_FOR_A_PLACE.saturating_mul(2))
        {
            match read_by {
                ReadBy::TheFormat => self.begun_and_scanned.insert(object),
                ReadBy::TheReferenceAlone => {
                    self.scanned_as_the_reference_alone_reads.insert(object)
                }
            };
        }
    }

    pub(crate) fn the_format_reads_alike_what_begins_at(&mut self, begins: WhereAPartBegins) {
        let first = ObjectBegun::first_of(begins);
        let alike = self
            .scanned_as_the_reference_alone_reads
            .range(first..)
            .take_while(|object| object.begins == begins);
        self.read_alike.extend(alike);
    }

    pub(crate) fn all_of_it_was_scanned_by_other_parts(&self, reading: ReadingId) -> bool {
        let mut around = Some(reading);
        while let Some(ReadingId(at)) = around {
            let Some(reading) = self.readings.get(at) else {
                return false;
            };
            let is_answered = match &reading.of {
                ReadingOf::PlacesNotAllScanned(left) => *left == 0,
                ReadingOf::AnObjectReadPastItsPart(object) => {
                    self.begun_and_scanned.contains(object) || self.read_alike.contains(object)
                }
                ReadingOf::APartTheReferenceAloneReads(begins) => self
                    .begun_and_scanned
                    .range(ObjectBegun::first_of(*begins)..)
                    .next()
                    .is_some_and(|object| object.begins == *begins),
                ReadingOf::AMarkInAPart {
                    a_part_was_scanned_around_it,
                } => *a_part_was_scanned_around_it,
            };
            if is_answered {
                return true;
            }
            around = reading.inside;
        }
        false
    }
}

#[cfg(test)]
mod tests;
