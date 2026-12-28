use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use debar_formats::{Accounts, BoundedMemory, GrowingRoom, ObjectWindow, ReadBy};
use debar_image::ObjectKind;

use crate::report::LayerId;

const ROOM_FOR_A_PLACE: u64 = 128;
const UNITS_FOR_A_PLACE: u64 = 32;
const UNITS_FOR_FINDING_AN_OBJECT_HELD_WHOLE: u64 = 32;
const PARTS_IN_THE_ROOM_OF_CONTAINERS: NonZeroU64 = NonZeroU64::new(4).unwrap();
const EITHER_READING: [ReadBy; 2] = [ReadBy::TheFormat, ReadBy::TheReferenceAlone];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

    const fn begins(self) -> WhereAPartBegins {
        WhereAPartBegins {
            container: self.container,
            offset: self.offset,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WhereAPartBegins {
    pub(crate) container: LayerId,
    pub(crate) offset: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ReadFromAContainer(Option<WhereItWasRead>);

#[derive(Debug, Clone, Copy)]
struct WhereItWasRead {
    first: PlaceInAContainer,
    how: HowItWasRead,
}

#[derive(Debug, Clone, Copy)]
enum HowItWasRead {
    OnePlace,
    Part(ReadBy),
    PartInOnePlace(ReadBy),
}

impl ReadFromAContainer {
    pub(crate) fn read_from(
        place: Option<PlaceInAContainer>,
        begins: Option<(WhereAPartBegins, ReadBy)>,
    ) -> Self {
        let read = match (place, begins) {
            (None, None) => return Self(None),
            (None, Some((WhereAPartBegins { container, offset }, read_by))) => WhereItWasRead {
                first: PlaceInAContainer {
                    container,
                    offset,
                    length: 0,
                },
                how: HowItWasRead::Part(read_by),
            },
            (Some(first), Some((begins, read_by))) if first.begins() == begins => WhereItWasRead {
                first,
                how: HowItWasRead::PartInOnePlace(read_by),
            },
            (Some(first), _) => WhereItWasRead {
                first,
                how: HowItWasRead::OnePlace,
            },
        };
        Self(Some(read))
    }

    pub(crate) fn place(self) -> Option<PlaceInAContainer> {
        self.0.and_then(|read| match read.how {
            HowItWasRead::OnePlace | HowItWasRead::PartInOnePlace(_) => Some(read.first),
            HowItWasRead::Part(_) => None,
        })
    }

    pub(crate) fn begins(self) -> Option<(WhereAPartBegins, ReadBy)> {
        self.0.and_then(|read| match read.how {
            HowItWasRead::Part(read_by) | HowItWasRead::PartInOnePlace(read_by) => {
                Some((read.first.begins(), read_by))
            }
            HowItWasRead::OnePlace => None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ObjectBegun {
    pub(crate) begins: WhereAPartBegins,
    pub(crate) kind: ObjectKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ObjectMarked {
    pub(crate) begun: ObjectBegun,
    pub(crate) mark_ends_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PartRead {
    pub(crate) begins: WhereAPartBegins,
    pub(crate) read_by: ReadBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ObjectHeldWhole {
    pub(crate) starts_at: u64,
    pub(crate) kind: ObjectKind,
}

#[derive(Debug, Clone, Copy, Default)]
struct PartsBegun {
    bytes: u64,
    begun: u32,
    scanned: u32,
}

#[derive(Debug, Clone, Copy)]
struct StretchOfAPart {
    ends_at: u64,
    into_the_part: u64,
}

struct WhereObjectsAreHeldWhole(Vec<(ObjectBegun, u64)>);

struct Reading {
    inside: Option<ReadingId>,
    of: ReadingOf,
}

enum ReadingOf {
    PlacesNotAllScanned(usize),
    AnObjectReadPastItsPart {
        object: ObjectBegun,
        may_be_answered_for: bool,
    },
    APartTheReferenceAloneReads(WhereAPartBegins),
    AMarkInAPart(ObjectMarked),
}

pub(crate) struct ReadingsOfOtherParts {
    readings: Vec<Reading>,
    places_not_scanned: BTreeMap<PlaceInAContainer, ReadingId>,
    begun: BTreeMap<PartRead, PartsBegun>,
    every_part_begun_is_kept: bool,
    read_alike: BTreeSet<WhereAPartBegins>,
    stretches: BTreeMap<(PartRead, u64), StretchOfAPart>,
    held_whole: BTreeMap<(PartRead, ObjectHeldWhole), u64>,
    passed_over: BTreeSet<(ReadingId, ObjectMarked)>,
    room: GrowingRoom,
    room_for_parts: GrowingRoom,
}

impl ReadingsOfOtherParts {
    pub(crate) fn kept_in(accounts: &Accounts, containers: &BoundedMemory) -> Self {
        Self {
            readings: Vec::new(),
            places_not_scanned: BTreeMap::new(),
            begun: BTreeMap::new(),
            every_part_begun_is_kept: true,
            read_alike: BTreeSet::new(),
            stretches: BTreeMap::new(),
            held_whole: BTreeMap::new(),
            passed_over: BTreeSet::new(),
            room: accounts.memory().growing_room(),
            room_for_parts: containers
                .up_to_one_part_in(PARTS_IN_THE_ROOM_OF_CONTAINERS)
                .growing_room(),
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
        self.one_more(
            ReadingOf::AnObjectReadPastItsPart {
                object,
                may_be_answered_for: true,
            },
            inside,
            accounts,
        )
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
        mark: ObjectMarked,
        inside: Option<ReadingId>,
        accounts: &Accounts,
    ) -> Option<ReadingId> {
        self.one_more(ReadingOf::AMarkInAPart(mark), inside, accounts)
    }

    pub(crate) fn passed_over_a_mark(
        &mut self,
        reading: ReadingId,
        mark: ObjectMarked,
        accounts: &Accounts,
    ) {
        if is_charged_for_one(accounts) && self.room.grown_by(ROOM_FOR_A_PLACE) {
            self.passed_over.insert((reading, mark));
        } else {
            self.is_answered_for_by_nothing(reading);
        }
    }

    pub(crate) fn is_answered_for_by_nothing(&mut self, ReadingId(at): ReadingId) {
        if let Some(Reading {
            of:
                ReadingOf::AnObjectReadPastItsPart {
                    may_be_answered_for,
                    ..
                },
            ..
        }) = self.readings.get_mut(at)
        {
            *may_be_answered_for = false;
        }
    }

    pub(crate) fn is_of_an_object_read_past_its_part(&self, reading: ReadingId) -> bool {
        let mut around = Some(reading);
        while let Some(reading) = around.and_then(|ReadingId(at)| self.readings.get(at)) {
            if matches!(reading.of, ReadingOf::AnObjectReadPastItsPart { .. }) {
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
        if !is_charged_for_one(accounts) || !self.room.grown_by(ROOM_FOR_A_PLACE) {
            return None;
        }
        let reading = ReadingId(self.readings.len());
        self.readings.push(Reading { inside, of });
        Some(reading)
    }

    fn has_room_for_one_of_a_part(&mut self, accounts: &Accounts) -> bool {
        is_charged_for_one(accounts) && self.room_for_parts.grown_by(ROOM_FOR_A_PLACE)
    }

    pub(crate) fn a_part_begins(
        &mut self,
        part: PartRead,
        in_the_order_read: &[ObjectWindow],
        accounts: &Accounts,
    ) {
        let bytes = in_the_order_read
            .iter()
            .fold(0u64, |bytes, window| bytes.saturating_add(window.length));
        if !self.has_room_for_one_of_a_part(accounts) {
            self.every_part_begun_is_kept = false;
            return;
        }
        let there = self.begun.entry(part).or_default();
        there.bytes = bytes;
        there.begun = there.begun.saturating_add(1);
    }

    pub(crate) fn a_part_was_scanned(&mut self, part: PartRead) {
        if let Some(there) = self.begun.get_mut(&part) {
            there.scanned = there.scanned.saturating_add(1);
        }
    }

    fn alone_there(&self, part: PartRead) -> Option<PartsBegun> {
        self.begun
            .get(&part)
            .filter(|there| there.begun == 1 && self.every_part_begun_is_kept)
            .copied()
    }

    fn each_part_there_was_scanned(&self, part: PartRead) -> bool {
        self.begun
            .get(&part)
            .is_some_and(|there| self.every_part_begun_is_kept && there.scanned >= there.begun)
    }

    pub(crate) fn the_format_reads_alike_what_begins_at(
        &mut self,
        begins: WhereAPartBegins,
        accounts: &Accounts,
    ) {
        if self.has_room_for_one_of_a_part(accounts) {
            self.read_alike.insert(begins);
        }
    }

    pub(crate) fn holds_whole(
        &mut self,
        part: PartRead,
        object: ObjectHeldWhole,
        length: u64,
        accounts: &Accounts,
    ) {
        if self.alone_there(part).is_some()
            && accounts
                .work()
                .charge_within_the_budget(UNITS_FOR_FINDING_AN_OBJECT_HELD_WHOLE)
                .is_ok()
            && self.has_room_for_one_of_a_part(accounts)
        {
            self.held_whole.insert((part, object), length);
        }
    }

    pub(crate) fn reads_as_many_bytes_as(&self, part: PartRead, length: u64) -> bool {
        self.alone_there(part)
            .is_some_and(|there| there.bytes == length)
    }

    pub(crate) fn holds_an_object_whole(&self, part: PartRead) -> bool {
        self.objects_held_whole_by(part, 0).next().is_some()
    }

    fn objects_held_whole_by(
        &self,
        part: PartRead,
        from: u64,
    ) -> impl Iterator<Item = (&ObjectHeldWhole, u64)> {
        let first = ObjectHeldWhole {
            starts_at: from,
            kind: ObjectKind::Untyped,
        };
        self.held_whole
            .range((part, first)..)
            .take_while(move |((of, _), _)| *of == part)
            .map(|((_, object), length)| (object, *length))
    }

    pub(crate) fn lies_in(
        &mut self,
        part: PartRead,
        in_the_order_read: &[ObjectWindow],
        accounts: &Accounts,
    ) {
        let mut into_the_part = 0u64;
        let mut started: Option<(u64, StretchOfAPart)> = None;
        for window in in_the_order_read {
            let ends_at = window.offset.saturating_add(window.length);
            match &mut started {
                Some((_, stretch)) if stretch.ends_at == window.offset => stretch.ends_at = ends_at,
                before => {
                    let next = StretchOfAPart {
                        ends_at,
                        into_the_part,
                    };
                    if let Some((starts_at, stretch)) = before.replace((window.offset, next))
                        && !self.stretch_kept(part, starts_at, stretch, accounts)
                    {
                        return;
                    }
                }
            }
            into_the_part = into_the_part.saturating_add(window.length);
        }
        if let Some((starts_at, stretch)) = started {
            self.stretch_kept(part, starts_at, stretch, accounts);
        }
    }

    fn stretch_kept(
        &mut self,
        part: PartRead,
        starts_at: u64,
        stretch: StretchOfAPart,
        accounts: &Accounts,
    ) -> bool {
        let has_room = self.has_room_for_one_of_a_part(accounts);
        if has_room {
            self.stretches.insert((part, starts_at), stretch);
        }
        has_room
    }

    fn how_far_into(&self, part: PartRead, mark: ObjectMarked) -> Option<u64> {
        let sought = mark.begun.begins;
        let ((_, starts_at), stretch) = self
            .stretches
            .range((part, 0)..=(part, sought.offset))
            .next_back()?;
        let into_the_stretch = sought.offset.checked_sub(*starts_at)?;
        (sought.container == part.begins.container && mark.mark_ends_at <= stretch.ends_at)
            .then(|| stretch.into_the_part.saturating_add(into_the_stretch))
    }

    fn where_objects_are_held_whole(&self) -> WhereObjectsAreHeldWhole {
        let mut held = Vec::with_capacity(self.held_whole.len());
        for ((part, starts_at), stretch) in &self.stretches {
            if self.alone_there(*part).is_none()
                || !self.is_read_by_the_format_too(part.begins, part.read_by)
            {
                continue;
            }
            let length = stretch.ends_at.saturating_sub(*starts_at);
            let ends_into_the_part = stretch.into_the_part.saturating_add(length);
            for (object, _) in self
                .objects_held_whole_by(*part, stretch.into_the_part)
                .take_while(|(object, _)| object.starts_at < ends_into_the_part)
            {
                let into_the_stretch = object.starts_at.saturating_sub(stretch.into_the_part);
                let begun = ObjectBegun {
                    begins: WhereAPartBegins {
                        container: part.begins.container,
                        offset: starts_at.saturating_add(into_the_stretch),
                    },
                    kind: object.kind,
                };
                held.push((begun, stretch.ends_at));
            }
        }
        held.sort_unstable();
        WhereObjectsAreHeldWhole(held)
    }

    fn is_read_by_the_format_too(&self, begins: WhereAPartBegins, read_by: ReadBy) -> bool {
        match read_by {
            ReadBy::TheFormat => true,
            ReadBy::TheReferenceAlone => self.read_alike.contains(&begins),
        }
    }

    fn length_held_whole(&self, part: PartRead, object: ObjectHeldWhole) -> Option<u64> {
        self.alone_there(part)?;
        self.held_whole.get(&(part, object)).copied()
    }

    fn a_part_answers_for(
        &self,
        reading: ReadingId,
        object: ObjectBegun,
        held_whole: &WhereObjectsAreHeldWhole,
    ) -> bool {
        EITHER_READING.into_iter().any(|read_by| {
            let part = PartRead {
                begins: object.begins,
                read_by,
            };
            let begun = ObjectHeldWhole {
                starts_at: 0,
                kind: object.kind,
            };
            let Some(length) = self.length_held_whole(part, begun) else {
                return false;
            };
            self.is_read_by_the_format_too(object.begins, read_by)
                && self.marks_passed_over_by(reading).all(|mark| {
                    let lies_in_the_object = self
                        .how_far_into(part, mark)
                        .is_some_and(|into_the_part| into_the_part < length);
                    lies_in_the_object || held_whole.holds(mark)
                })
        })
    }

    fn marks_passed_over_by(&self, reading: ReadingId) -> impl Iterator<Item = ObjectMarked> {
        let first = ObjectMarked {
            begun: ObjectBegun {
                begins: WhereAPartBegins {
                    container: LayerId(0),
                    offset: 0,
                },
                kind: ObjectKind::Untyped,
            },
            mark_ends_at: 0,
        };
        self.passed_over
            .range((reading, first)..)
            .take_while(move |(by, _)| *by == reading)
            .map(|(_, mark)| *mark)
    }

    pub(crate) fn answered_by_other_parts(&self) -> ReadingsAnswered {
        let held_whole = self.where_objects_are_held_whole();
        let mut answered = Vec::with_capacity(self.readings.len());
        for (at, reading) in self.readings.iter().enumerate() {
            let what_is_around_is = reading
                .inside
                .and_then(|ReadingId(around)| answered.get(around).copied())
                .unwrap_or(false);
            let is_answered = what_is_around_is
                || match &reading.of {
                    ReadingOf::PlacesNotAllScanned(left) => *left == 0,
                    ReadingOf::AnObjectReadPastItsPart {
                        object,
                        may_be_answered_for,
                    } => {
                        *may_be_answered_for
                            && self.a_part_answers_for(ReadingId(at), *object, &held_whole)
                    }
                    ReadingOf::APartTheReferenceAloneReads(begins) => self
                        .each_part_there_was_scanned(PartRead {
                            begins: *begins,
                            read_by: ReadBy::TheFormat,
                        }),
                    ReadingOf::AMarkInAPart(mark) => held_whole.holds(*mark),
                };
            answered.push(is_answered);
        }
        ReadingsAnswered(answered)
    }
}

impl WhereObjectsAreHeldWhole {
    fn holds(&self, mark: ObjectMarked) -> bool {
        let behind_those_there = self.0.partition_point(|(begun, _)| *begun <= mark.begun);
        behind_those_there
            .checked_sub(1)
            .and_then(|last| self.0.get(last))
            .is_some_and(|(begun, ends_at)| *begun == mark.begun && mark.mark_ends_at <= *ends_at)
    }
}

pub(crate) struct ReadingsAnswered(Vec<bool>);

impl ReadingsAnswered {
    pub(crate) fn holds(&self, ReadingId(at): ReadingId) -> bool {
        self.0.get(at).copied().unwrap_or(false)
    }
}

fn is_charged_for_one(accounts: &Accounts) -> bool {
    accounts
        .work()
        .charge_within_the_budget(UNITS_FOR_A_PLACE)
        .is_ok()
}

#[cfg(test)]
mod tests;
