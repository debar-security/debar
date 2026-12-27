use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{BoundedMemory, ChargedRoom, GrowingRoom, Limit, ProducedBytesHeld};
use debar_platform::terminal::acted_on_by_a_terminal;

use crate::detection_name::DetectionName;
use crate::evidence::{Alerting, Repeats};
use crate::limits_reached::{LIMIT_REACHED_BYTES, LimitsReached};
use crate::not_scanned::{ContentNotScanned, NotScannedCause, WhatWasNotScanned};
use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};
use crate::report::{LayerId, LimitEvent, MadeOrder, ObjectFact, OmittedContent, Reported};
use crate::settings::Matching;

const REPEATS_LEAVE_ONE_OF: u64 = 2;
const BESIDE_AN_ALLOCATION_BYTES: u64 = 16;
const COUNTS_OF_ITS_SHARERS_BYTES: u64 = widened(2 * size_of::<usize>());
const LISTED_WHILE_SCANNING_AND_ONCE_AS_THE_RESULT: u64 = ROOM_A_GROWN_LIST_TAKES + 1;
const DETECTION_LISTED_BYTES: u64 =
    LISTED_WHILE_SCANNING_AND_ONCE_AS_THE_RESULT * widened(size_of::<Reported>());
const NAME_IN_A_SET_BYTES: u64 =
    ROOM_A_GROWN_LIST_TAKES * widened(size_of::<DetectionName>()) + BESIDE_AN_ALLOCATION_BYTES;
const WRITTEN_AROUND_A_NAME_BYTES: u64 = 12;
const PLACES_OF_THE_WRITTEN_RESULT: u64 = 2 * ROOM_A_GROWN_LIST_TAKES;
const ESCAPED_TERMINAL_CHARACTER_BYTES: u64 = 12;
const ESCAPED_QUOTE_OR_BACKSLASH_BYTES: u64 = 2;
const FINDING_IN_THE_RESULT_BYTES: u64 = 512;
const LIMIT_LISTED_BYTES: u64 =
    LIMIT_REACHED_BYTES + BESIDE_AN_ALLOCATION_BYTES + FINDING_IN_THE_RESULT_BYTES;
const NOT_SCANNED_LISTED_BYTES: u64 =
    ROOM_A_GROWN_LIST_TAKES * widened(size_of::<ContentNotScanned>()) + FINDING_IN_THE_RESULT_BYTES;
const NAMED_ONCE_WHILE_WRITTEN_BYTES: u64 = ROOM_A_GROWN_LIST_TAKES * widened(size_of::<&str>());
const FACT_LISTED_BYTES: u64 = ROOM_A_GROWN_LIST_TAKES * widened(size_of::<ObjectFact>());

#[derive(Debug, Clone, Copy)]
pub(crate) struct MadeAt {
    pub(crate) layer: LayerId,
    pub(crate) object: LayerId,
    pub(crate) made: MadeOrder,
}

#[derive(Debug)]
struct MadeSinceThePass {
    strong: BTreeSet<DetectionName>,
    potentially_unwanted: BTreeSet<DetectionName>,
    room: GrowingRoom,
}

impl MadeSinceThePass {
    const fn of(&self, alerting: Alerting) -> &BTreeSet<DetectionName> {
        match alerting {
            Alerting::Strong => &self.strong,
            Alerting::PotentiallyUnwanted => &self.potentially_unwanted,
        }
    }

    const fn of_mut(&mut self, alerting: Alerting) -> &mut BTreeSet<DetectionName> {
        match alerting {
            Alerting::Strong => &mut self.strong,
            Alerting::PotentiallyUnwanted => &mut self.potentially_unwanted,
        }
    }
}

pub(crate) struct ResultsHeld {
    matching: Matching,
    held: ProducedBytesHeld,
    most: Option<u64>,
    memory: BoundedMemory,
    room: GrowingRoom,
    strong: Vec<Reported>,
    potentially_unwanted: Vec<Reported>,
    names: BTreeSet<DetectionName>,
    made_since_the_pass: BTreeMap<LayerId, MadeSinceThePass>,
    limits: LimitsReached,
    facts: Vec<ObjectFact>,
    not_scanned: Vec<ContentNotScanned>,
    some_content_was_not_scanned: bool,
    some_found_no_room: bool,
}

pub(crate) struct Results {
    pub(crate) strong: Vec<Reported>,
    pub(crate) potentially_unwanted: Vec<Reported>,
    pub(crate) limits: Vec<LimitEvent>,
    pub(crate) facts: Vec<ObjectFact>,
    pub(crate) not_scanned: Vec<ContentNotScanned>,
}

impl ResultsHeld {
    pub(crate) fn within(most: Option<u64>, matching: Matching) -> Self {
        let held = ProducedBytesHeld::default();
        let memory = most.map_or_else(
            || BoundedMemory::bounded_by(None),
            |most| BoundedMemory::sharing(&held, most),
        );
        Self {
            matching,
            held,
            most,
            room: memory.growing_room(),
            memory,
            strong: Vec::new(),
            potentially_unwanted: Vec::new(),
            names: BTreeSet::new(),
            made_since_the_pass: BTreeMap::new(),
            limits: LimitsReached::default(),
            facts: Vec::new(),
            not_scanned: Vec::new(),
            some_content_was_not_scanned: false,
            some_found_no_room: false,
        }
    }

    pub(crate) fn room_left(&self) -> Option<u64> {
        self.most.map(|most| most.saturating_sub(self.held.bytes()))
    }

    pub(crate) fn charged_with(&self, bytes: u64) -> ChargedRoom {
        ChargedRoom::charged_to(&self.held, bytes)
    }

    pub(crate) fn room_for(&self, bytes: u64) -> Option<GrowingRoom> {
        let mut room = self.memory.growing_room();
        room.grown_by(bytes).then_some(room)
    }

    pub(crate) const fn limits(&self) -> &LimitsReached {
        &self.limits
    }

    pub(crate) const fn some_content_was_not_scanned(&self) -> bool {
        self.some_content_was_not_scanned
    }

    pub(crate) const fn something_found_no_room(&mut self) {
        self.some_found_no_room = true;
    }

    pub(crate) fn list_a_detection(
        &mut self,
        name: &str,
        alerting: Alerting,
        repeats: Repeats,
        at: MadeAt,
    ) {
        let has_room = match self.matching {
            Matching::FirstMatch => self.latest_listed(name, alerting, at),
            Matching::EveryMatch => match repeats {
                Repeats::EachTime => self.each_listed(name, alerting, at),
                Repeats::OnceUntilTheNextPass => {
                    self.listed_once_until_the_next_pass(name, alerting, at)
                }
            },
        };
        self.some_found_no_room |= !has_room;
    }

    fn latest_listed(&mut self, name: &str, alerting: Alerting, at: MadeAt) -> bool {
        if alerting == Alerting::PotentiallyUnwanted {
            self.forget_the_unwanted_since(at.layer);
        }
        let bytes = DETECTION_LISTED_BYTES.saturating_add(name_bytes(name));
        let has_room = self.room.grown_by(bytes);
        if has_room {
            self.push(alerting, DetectionName::from(name), at);
        }
        has_room
    }

    fn each_listed(&mut self, name: &str, alerting: Alerting, at: MadeAt) -> bool {
        self.shared_name_with_room_beside_it(name, 0)
            .map(|name| self.push(alerting, name, at))
            .is_some()
    }

    fn listed_once_until_the_next_pass(
        &mut self,
        name: &str,
        alerting: Alerting,
        at: MadeAt,
    ) -> bool {
        if self
            .made_since_the_pass
            .get(&at.layer)
            .is_some_and(|made| made.of(alerting).contains(name))
        {
            return true;
        }
        let Some(name) = self.shared_name_with_room_beside_it(name, NAME_IN_A_SET_BYTES) else {
            return false;
        };
        let memory = &self.memory;
        let made = self
            .made_since_the_pass
            .entry(at.layer)
            .or_insert_with(|| MadeSinceThePass {
                strong: BTreeSet::new(),
                potentially_unwanted: BTreeSet::new(),
                room: memory.growing_room(),
            });
        let has_room = made.room.grown_by(NAME_IN_A_SET_BYTES);
        if has_room {
            made.of_mut(alerting).insert(name.clone());
        }
        self.push(alerting, name, at);
        has_room
    }

    fn shared_name_with_room_beside_it(
        &mut self,
        name: &str,
        beside_it: u64,
    ) -> Option<DetectionName> {
        let known = self.names.get(name).cloned();
        let listed = DETECTION_LISTED_BYTES.saturating_add(match &known {
            Some(_) => 0,
            None => name_bytes(name),
        });
        let with_what_is_beside_it = listed.saturating_add(beside_it);
        let fits = match &known {
            Some(_) => self.a_repeat_has_room(with_what_is_beside_it),
            None => self
                .room_left()
                .is_none_or(|left| with_what_is_beside_it <= left),
        };
        if !fits || !self.room.grown_by(listed) {
            return None;
        }
        Some(known.unwrap_or_else(|| {
            let shared = DetectionName::from(name);
            self.names.insert(shared.clone());
            shared
        }))
    }

    fn a_repeat_has_room(&self, bytes: u64) -> bool {
        self.most.is_none_or(|most| {
            self.held.bytes().saturating_add(bytes) <= most / REPEATS_LEAVE_ONE_OF
        })
    }

    fn push(&mut self, alerting: Alerting, name: DetectionName, at: MadeAt) {
        let MadeAt {
            layer,
            object,
            made,
        } = at;
        let listed = match alerting {
            Alerting::Strong => &mut self.strong,
            Alerting::PotentiallyUnwanted => &mut self.potentially_unwanted,
        };
        listed.push(Reported {
            name,
            layer,
            object,
            made,
        });
    }

    pub(crate) fn forget_the_unwanted_since(&mut self, layer: LayerId) {
        while let Some(forgotten) = self
            .potentially_unwanted
            .pop_if(|listed| listed.layer >= layer)
        {
            let bytes = match self.matching {
                Matching::FirstMatch => {
                    DETECTION_LISTED_BYTES.saturating_add(name_bytes(&forgotten.name))
                }
                Matching::EveryMatch => DETECTION_LISTED_BYTES,
            };
            self.room
                .shrunk_to(self.room.charged().saturating_sub(bytes));
        }
    }

    pub(crate) fn popped(&mut self, layer: LayerId, trusted: bool, into: LayerId) {
        self.next_pass_of(layer);
        if self.potentially_unwanted.is_empty() {
            return;
        }
        if trusted {
            self.forget_the_unwanted_since(layer);
        } else if self.matching == Matching::FirstMatch
            && let Some(latest) = self
                .potentially_unwanted
                .pop_if(|listed| listed.layer >= into)
        {
            self.forget_the_unwanted_since(into);
            self.potentially_unwanted.push(latest);
        }
    }

    #[inline]
    pub(crate) fn next_pass_of(&mut self, layer: LayerId) {
        if !self.made_since_the_pass.is_empty() {
            self.made_since_the_pass.remove(&layer);
        }
    }

    pub(crate) fn list_a_limit(&mut self, reached: LimitEvent) {
        if self.limits.holds(reached) {
            return;
        }
        let has_room = !self.limits.holds_one_telling_the_same_as(reached)
            || (self.a_repeat_has_room(LIMIT_LISTED_BYTES)
                && self.room.grown_by(LIMIT_LISTED_BYTES));
        if has_room {
            self.limits.add(reached);
        } else {
            self.some_found_no_room = true;
        }
    }

    pub(crate) fn list_a_fact(&mut self, found: ObjectFact) {
        if self.facts.contains(&found) {
            return;
        }
        if self.a_repeat_has_room(FACT_LISTED_BYTES) && self.room.grown_by(FACT_LISTED_BYTES) {
            self.facts.push(found);
        } else {
            self.some_found_no_room = true;
        }
    }

    pub(crate) fn tell_of_content_not_scanned(
        &self,
        what: &WhatWasNotScanned,
        cause: NotScannedCause,
    ) -> bool {
        self.not_scanned
            .iter()
            .any(|listed| listed.what == *what && listed.cause == cause)
    }

    pub(crate) fn list_content_not_scanned(&mut self, left: ContentNotScanned) {
        self.some_content_was_not_scanned = true;
        if self.tell_of_content_not_scanned(&left.what, left.cause) {
            return;
        }
        let has_room = match &left.what {
            WhatWasNotScanned::SignatureProgram(program) => self
                .room
                .grown_by(NOT_SCANNED_LISTED_BYTES.saturating_add(name_bytes(program))),
            WhatWasNotScanned::Content(_) | WhatWasNotScanned::Fact(_) => true,
        };
        if has_room {
            self.not_scanned.push(left);
        } else {
            self.some_found_no_room = true;
        }
    }

    pub(crate) fn told(self) -> Results {
        let mut limits = self.limits.in_the_order_reached();
        if self.some_found_no_room {
            limits.push(LimitEvent {
                limit: Limit::ResultsMemory,
                layer: LayerId(0),
                declined_trust_only: false,
                omitted: OmittedContent::Listing,
            });
        }
        Results {
            strong: self.strong,
            potentially_unwanted: self.potentially_unwanted,
            limits,
            facts: self.facts,
            not_scanned: self.not_scanned,
        }
    }
}

fn name_bytes(name: &str) -> u64 {
    let written = name
        .chars()
        .map(|character| match character {
            '"' | '\\' => ESCAPED_QUOTE_OR_BACKSLASH_BYTES,
            escaped if acted_on_by_a_terminal(escaped) => ESCAPED_TERMINAL_CHARACTER_BYTES,
            plain => widened(plain.len_utf8()),
        })
        .fold(WRITTEN_AROUND_A_NAME_BYTES, u64::saturating_add);
    widened(name.len())
        .saturating_add(COUNTS_OF_ITS_SHARERS_BYTES)
        .saturating_add(BESIDE_AN_ALLOCATION_BYTES)
        .saturating_add(2 * NAME_IN_A_SET_BYTES)
        .saturating_add(NAMED_ONCE_WHILE_WRITTEN_BYTES)
        .saturating_add(PLACES_OF_THE_WRITTEN_RESULT.saturating_mul(written))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAYER: LayerId = LayerId(3);
    const NAME: &str = "Test.Section";

    fn told_again(results: &mut ResultsHeld) {
        let at = MadeAt {
            layer: LAYER,
            object: LAYER,
            made: MadeOrder(0),
        };
        results.list_a_detection(NAME, Alerting::Strong, Repeats::OnceUntilTheNextPass, at);
    }

    #[test]
    fn a_name_told_once_in_a_pass_is_told_again_in_the_next_and_its_room_is_given_back() {
        const ROOM: u64 = 10_000;
        let mut results = ResultsHeld::within(Some(ROOM), Matching::EveryMatch);

        told_again(&mut results);
        told_again(&mut results);
        assert_eq!(results.strong.len(), 1);

        let while_the_name_is_held = results.room_left().unwrap();
        results.next_pass_of(LAYER);
        assert_eq!(
            results.room_left().unwrap(),
            while_the_name_is_held.saturating_add(NAME_IN_A_SET_BYTES)
        );

        told_again(&mut results);
        assert_eq!(results.strong.len(), 2);
    }
}
