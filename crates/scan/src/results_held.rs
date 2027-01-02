use std::cmp::Ordering;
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

#[derive(Default)]
struct DetectionsListed {
    strong: Vec<Reported>,
    potentially_unwanted: Vec<Reported>,
}

impl DetectionsListed {
    const fn of_mut(&mut self, alerting: Alerting) -> &mut Vec<Reported> {
        match alerting {
            Alerting::Strong => &mut self.strong,
            Alerting::PotentiallyUnwanted => &mut self.potentially_unwanted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listing {
    ForTheResult,
    OnceRequiredContentIsScanned,
}

pub(crate) struct ResultsHeld {
    matching: Matching,
    held: ProducedBytesHeld,
    most: Option<u64>,
    memory: BoundedMemory,
    room: GrowingRoom,
    listing: Listing,
    for_the_result: DetectionsListed,
    waiting_for_required_content: DetectionsListed,
    names: BTreeSet<DetectionName>,
    made_since_the_pass: BTreeMap<LayerId, MadeSinceThePass>,
    limits: LimitsReached,
    facts: Vec<ObjectFact>,
    not_scanned: Vec<ContentNotScanned>,
    places_not_scanned_by_what: Vec<usize>,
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
            listing: Listing::ForTheResult,
            for_the_result: DetectionsListed::default(),
            waiting_for_required_content: DetectionsListed::default(),
            names: BTreeSet::new(),
            made_since_the_pass: BTreeMap::new(),
            limits: LimitsReached::default(),
            facts: Vec::new(),
            not_scanned: Vec::new(),
            places_not_scanned_by_what: Vec::new(),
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
            self.forget_the_unwanted_listed_now_since(at.layer);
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
        self.listed_now().of_mut(alerting).push(Reported {
            name,
            layer,
            object,
            made,
        });
    }

    const fn listed_now(&mut self) -> &mut DetectionsListed {
        match self.listing {
            Listing::ForTheResult => &mut self.for_the_result,
            Listing::OnceRequiredContentIsScanned => &mut self.waiting_for_required_content,
        }
    }

    pub(crate) const fn list_once_required_content_is_scanned(&mut self) {
        self.listing = Listing::OnceRequiredContentIsScanned;
    }

    pub(crate) fn list_for_the_result(&mut self) {
        if self.matching == Matching::FirstMatch {
            self.keep_the_latest_unwanted_since(LayerId(0));
        }
        self.listing = Listing::ForTheResult;
    }

    pub(crate) fn forget_the_unwanted_since(&mut self, layer: LayerId) {
        self.forget_the_unwanted_listed_now_since(layer);
        let listing = std::mem::replace(&mut self.listing, Listing::ForTheResult);
        self.forget_the_unwanted_listed_now_since(layer);
        self.listing = listing;
    }

    fn forget_the_unwanted_listed_now_since(&mut self, layer: LayerId) {
        while let Some(forgotten) = self
            .listed_now()
            .potentially_unwanted
            .pop_if(|listed| listed.layer >= layer)
        {
            self.give_back_the_room_of(&forgotten);
        }
    }

    fn give_back_the_room_of(&mut self, forgotten: &Reported) {
        let bytes = match self.matching {
            Matching::FirstMatch => {
                DETECTION_LISTED_BYTES.saturating_add(name_bytes(&forgotten.name))
            }
            Matching::EveryMatch => DETECTION_LISTED_BYTES,
        };
        self.room
            .shrunk_to(self.room.charged().saturating_sub(bytes));
    }

    pub(crate) fn popped(&mut self, layer: LayerId, trusted: bool, into: LayerId) {
        self.next_pass_of(layer);
        if self.listed_now().potentially_unwanted.is_empty() {
            return;
        }
        if trusted {
            self.forget_the_unwanted_listed_now_since(layer);
        } else if self.matching == Matching::FirstMatch {
            self.keep_the_latest_unwanted_since(into);
        }
    }

    fn keep_the_latest_unwanted_since(&mut self, layer: LayerId) {
        if let Some(latest) = self
            .listed_now()
            .potentially_unwanted
            .pop_if(|listed| listed.layer >= layer)
        {
            self.forget_the_unwanted_listed_now_since(layer);
            self.listed_now().potentially_unwanted.push(latest);
        }
    }

    pub(crate) fn make_those_waiting_known(&mut self) {
        let waiting = std::mem::take(&mut self.waiting_for_required_content);
        let known = &mut self.for_the_result;
        followed_by(&mut known.strong, waiting.strong);
        followed_by(
            &mut known.potentially_unwanted,
            waiting.potentially_unwanted,
        );
    }

    pub(crate) fn forget_those_waiting(&mut self) {
        let waiting = std::mem::take(&mut self.waiting_for_required_content);
        for forgotten in waiting
            .strong
            .into_iter()
            .chain(waiting.potentially_unwanted)
        {
            self.give_back_the_room_of(&forgotten);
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
        self.place_not_scanned(what, cause).is_ok()
    }

    fn place_not_scanned(
        &self,
        what: &WhatWasNotScanned,
        cause: NotScannedCause,
    ) -> Result<usize, usize> {
        self.places_not_scanned_by_what.binary_search_by(|place| {
            match self.not_scanned.get(*place) {
                Some(listed) => (&listed.what, listed.cause).cmp(&(what, cause)),
                None => Ordering::Greater,
            }
        })
    }

    pub(crate) fn list_content_not_scanned(&mut self, left: ContentNotScanned) {
        self.some_content_was_not_scanned = true;
        let Err(place_by_what) = self.place_not_scanned(&left.what, left.cause) else {
            return;
        };
        let has_room = match &left.what {
            WhatWasNotScanned::SignatureProgram(program) => self
                .room
                .grown_by(NOT_SCANNED_LISTED_BYTES.saturating_add(name_bytes(program))),
            WhatWasNotScanned::Content(_) | WhatWasNotScanned::Fact(_) => true,
        };
        if has_room {
            self.places_not_scanned_by_what
                .insert(place_by_what, self.not_scanned.len());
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
            strong: self.for_the_result.strong,
            potentially_unwanted: self.for_the_result.potentially_unwanted,
            limits,
            facts: self.facts,
            not_scanned: self.not_scanned,
        }
    }
}

fn followed_by(listed: &mut Vec<Reported>, mut others: Vec<Reported>) {
    if listed.is_empty() {
        *listed = others;
    } else {
        listed.reserve_exact(others.len());
        listed.append(&mut others);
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
        assert_eq!(results.for_the_result.strong.len(), 1);

        let while_the_name_is_held = results.room_left().unwrap();
        results.next_pass_of(LAYER);
        assert_eq!(
            results.room_left().unwrap(),
            while_the_name_is_held.saturating_add(NAME_IN_A_SET_BYTES)
        );

        told_again(&mut results);
        assert_eq!(results.for_the_result.strong.len(), 2);
    }

    fn made_in(results: &mut ResultsHeld, name: &str, alerting: Alerting) {
        let at = MadeAt {
            layer: LAYER,
            object: LAYER,
            made: MadeOrder(0),
        };
        results.list_a_detection(name, alerting, Repeats::EachTime, at);
    }

    fn names(listed: &[Reported]) -> Vec<&str> {
        listed.iter().map(|reported| &*reported.name).collect()
    }

    #[test]
    fn what_waits_for_required_content_is_told_after_what_is_known() {
        for matching in [Matching::EveryMatch, Matching::FirstMatch] {
            let mut results = ResultsHeld::within(None, matching);
            results.list_once_required_content_is_scanned();
            made_in(&mut results, "Waits", Alerting::Strong);
            made_in(
                &mut results,
                "Waits.Unwanted",
                Alerting::PotentiallyUnwanted,
            );
            results.list_for_the_result();
            made_in(&mut results, "Known", Alerting::Strong);
            assert_eq!(names(&results.for_the_result.strong), ["Known"]);

            results.make_those_waiting_known();
            let told = results.told();
            assert_eq!(names(&told.strong), ["Known", "Waits"]);
            assert_eq!(names(&told.potentially_unwanted), ["Waits.Unwanted"]);
            assert_eq!(told.limits, []);
        }
    }

    #[test]
    fn what_waits_takes_of_the_room_and_gives_it_back_when_it_is_forgotten() {
        for matching in [Matching::EveryMatch, Matching::FirstMatch] {
            let mut results = ResultsHeld::within(Some(10_000), matching);
            made_in(&mut results, "Same", Alerting::Strong);
            let before = results.room_left();
            results.list_once_required_content_is_scanned();
            made_in(&mut results, "Same", Alerting::Strong);
            made_in(&mut results, "Same", Alerting::PotentiallyUnwanted);
            assert!(results.room_left() < before);

            results.list_for_the_result();
            results.forget_those_waiting();
            assert_eq!(results.room_left(), before);
            assert_eq!(names(&results.told().strong), ["Same"]);
        }
    }

    #[test]
    fn what_waits_and_finds_no_room_is_named() {
        let mut results = ResultsHeld::within(Some(1), Matching::EveryMatch);
        results.list_once_required_content_is_scanned();
        made_in(&mut results, "Waits", Alerting::Strong);
        results.list_for_the_result();
        results.make_those_waiting_known();
        let told = results.told();
        assert_eq!(names(&told.strong), Vec::<&str>::new());
        let limits: Vec<Limit> = told.limits.iter().map(|reached| reached.limit).collect();
        assert_eq!(limits, [Limit::ResultsMemory]);
    }

    #[test]
    fn trust_met_while_alerts_wait_forgets_the_unwanted_that_wait_and_those_known() {
        let mut results = ResultsHeld::within(None, Matching::EveryMatch);
        made_in(&mut results, "Known", Alerting::PotentiallyUnwanted);
        results.list_once_required_content_is_scanned();
        made_in(&mut results, "Waits", Alerting::PotentiallyUnwanted);
        results.forget_the_unwanted_since(LAYER);
        results.list_for_the_result();

        results.make_those_waiting_known();
        let told = results.told();
        assert_eq!(names(&told.potentially_unwanted), Vec::<&str>::new());
    }
}
