use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::rc::Rc;

use debar_image::ByteSet;
use debar_platform::input::InputError;
use regex_automata::Anchored;
use regex_automata::nfa::thompson::{DenseTransitions, NFA, State, Transition};
use regex_automata::util::look::Look;
use regex_automata::util::primitives::StateID;

use crate::expression_search::{ExpressionSearchFailure, SearchedBytes, SearchedFor};
use crate::searched_work::SearchedWork;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const VISITS_BETWEEN_CHARGES: u64 = 4_096;

#[derive(Clone, Copy)]
struct Thread {
    step: u32,
    start: usize,
}

#[derive(Clone, Copy)]
struct Place {
    at: usize,
    before: Option<u8>,
    next: Option<u8>,
}

const BITS_IN_A_WORD: u8 = 64;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct BytesHeld([u64; 4]);

impl BytesHeld {
    fn by(ranges: &[Transition]) -> Self {
        let mut held = Self::default();
        for (first_in_the_word, word) in [0u8, 64, 128, 192].into_iter().zip(&mut held.0) {
            let last_in_the_word = first_in_the_word.saturating_add(BITS_IN_A_WORD - 1);
            for range in ranges {
                let first = range.start.max(first_in_the_word);
                let last = range.end.min(last_in_the_word);
                if first <= last {
                    let count = u32::from(last.saturating_sub(first)).saturating_add(1);
                    let run = u64::MAX >> u64::BITS.saturating_sub(count);
                    *word |= run << first.saturating_sub(first_in_the_word);
                }
            }
        }
        held
    }

    fn add(&mut self, others: Self) {
        for (word, other) in self.0.iter_mut().zip(others.0) {
            *word |= other;
        }
    }

    #[inline]
    fn holds(&self, byte: u8) -> bool {
        self.0
            .get(usize::from(byte / BITS_IN_A_WORD))
            .is_some_and(|word| word >> (byte % BITS_IN_A_WORD) & 1 == 1)
    }
}

#[derive(Clone, Copy)]
enum Step {
    OverBytesBetween { first: u8, last: u8, next: u32 },
    OverBytesInTheSet { set: u32, next: u32 },
    OverBytesInAList { first: u32, count: u32 },
    IfItHolds { look: Look, next: u32 },
    EitherOf { first: u32, second: u32 },
    OneOf { first: u32, count: u32 },
    On { next: u32 },
    Nowhere,
    ToAMatch,
}

impl Step {
    #[inline]
    const fn is_over_a_byte(&self) -> bool {
        matches!(
            self,
            Self::OverBytesBetween { .. }
                | Self::OverBytesInTheSet { .. }
                | Self::OverBytesInAList { .. }
        )
    }
}

#[derive(Default)]
struct Steps {
    numbered: Vec<Step>,
    sets: Vec<BytesHeld>,
    ranges: Vec<Transition>,
    choices: Vec<u32>,
}

impl Steps {
    fn of(expression: &NFA) -> Self {
        let mut steps = Self::default();
        for state in expression.states() {
            let step = steps.step_of(state);
            steps.numbered.push(step);
        }
        steps
    }

    fn step_of(&mut self, state: &State) -> Step {
        match state {
            State::ByteRange { trans } => Step::OverBytesBetween {
                first: trans.start,
                last: trans.end,
                next: trans.next.as_u32(),
            },
            State::Sparse(transitions) => self.over_one_of(&transitions.transitions),
            State::Dense(transitions) => self.over_one_of(&ranges_of(transitions)),
            State::Look { look, next } => Step::IfItHolds {
                look: *look,
                next: next.as_u32(),
            },
            State::Union { alternates } => {
                let first = as_number(self.choices.len());
                self.choices.extend(alternates.iter().map(StateID::as_u32));
                Step::OneOf {
                    first,
                    count: as_number(alternates.len()),
                }
            }
            State::BinaryUnion { alt1, alt2 } => Step::EitherOf {
                first: alt1.as_u32(),
                second: alt2.as_u32(),
            },
            State::Capture { next, .. } => Step::On {
                next: next.as_u32(),
            },
            State::Fail => Step::Nowhere,
            State::Match { .. } => Step::ToAMatch,
        }
    }

    fn over_one_of(&mut self, ranges: &[Transition]) -> Step {
        let Some(next) = ranges.first().map(|range| range.next) else {
            return Step::Nowhere;
        };
        if ranges.iter().any(|range| range.next != next) {
            let first = as_number(self.ranges.len());
            self.ranges.extend(ranges);
            return Step::OverBytesInAList {
                first,
                count: as_number(ranges.len()),
            };
        }
        let set = BytesHeld::by(ranges);
        if self.sets.last() != Some(&set) {
            self.sets.push(set);
        }
        Step::OverBytesInTheSet {
            set: as_number(self.sets.len().saturating_sub(1)),
            next: next.as_u32(),
        }
    }

    #[inline]
    fn step(&self, number: u32) -> Step {
        self.numbered
            .get(as_index(number))
            .copied()
            .unwrap_or(Step::Nowhere)
    }

    fn list(&self, first: u32, count: u32) -> &[Transition] {
        self.ranges
            .get(as_index(first)..)
            .and_then(|from| from.get(..as_index(count)))
            .unwrap_or_default()
    }

    fn choices(&self, first: u32, count: u32) -> &[u32] {
        self.choices
            .get(as_index(first)..)
            .and_then(|from| from.get(..as_index(count)))
            .unwrap_or_default()
    }

    #[inline]
    fn over(&self, step: Step, byte: u8) -> Option<u32> {
        match step {
            Step::OverBytesBetween { first, last, next } => {
                (first <= byte && byte <= last).then_some(next)
            }
            Step::OverBytesInTheSet { set, next } => self
                .sets
                .get(as_index(set))
                .is_some_and(|set| set.holds(byte))
                .then_some(next),
            Step::OverBytesInAList { first, count } => self
                .list(first, count)
                .iter()
                .find(|range| range.matches_byte(byte))
                .map(|range| range.next.as_u32()),
            Step::IfItHolds { .. }
            | Step::EitherOf { .. }
            | Step::OneOf { .. }
            | Step::On { .. }
            | Step::Nowhere
            | Step::ToAMatch => None,
        }
    }
}

fn as_number(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(u32::MAX)
}

fn as_index(number: u32) -> usize {
    usize::try_from(number).unwrap_or(usize::MAX)
}

#[derive(Clone, Default)]
pub(crate) struct StepsShared(Rc<OnceCell<Rc<Steps>>>);

pub(crate) struct ThreadSearch {
    steps: Rc<Steps>,
    begins_at: u32,
    only_at_the_start: bool,
    waiting: Vec<Thread>,
    live: Vec<Thread>,
    branches: Vec<u32>,
    visited_at: Vec<u32>,
    place_number: u32,
    may_start: Option<WantedBytes>,
}

struct Walk {
    from: usize,
    anchored: bool,
    searched_for: SearchedFor,
    matched: Option<(usize, usize)>,
    positions: u64,
    visits: u64,
    passed: u64,
    is_over: bool,
}

impl Walk {
    fn starts_a_thread_at(&self, at: usize) -> bool {
        self.matched.is_none() && (!self.anchored || at == self.from)
    }

    fn done_since_last_asked(&mut self) -> ExpressionWork {
        ExpressionWork::ThreadsWalked {
            positions: std::mem::take(&mut self.positions),
            visits: std::mem::take(&mut self.visits),
            units_passing_over: std::mem::take(&mut self.passed),
        }
    }
}

impl ThreadSearch {
    pub(crate) fn of(expression: &NFA) -> Self {
        Self::sharing(&StepsShared::default(), expression)
    }

    pub(crate) fn sharing(shared: &StepsShared, expression: &NFA) -> Self {
        let steps = Rc::clone(shared.0.get_or_init(|| Rc::new(Steps::of(expression))));
        let begins_at = expression.start_anchored();
        Self {
            may_start: bytes_a_match_may_start_with(expression),
            visited_at: vec![0; steps.numbered.len()],
            steps,
            begins_at: begins_at.as_u32(),
            only_at_the_start: expression.is_always_start_anchored(),
            waiting: Vec::new(),
            live: Vec::new(),
            branches: Vec::new(),
            place_number: 0,
        }
    }

    #[cfg(test)]
    pub(crate) const fn number_places_from(&mut self, number: u32) {
        self.place_number = number;
    }

    pub(crate) async fn search(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        anchored: Anchored,
        searched_for: SearchedFor,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let mut before = match from.checked_sub(1) {
            Some(before) => subject.byte(before)?,
            None => None,
        };
        let mut walk = Walk {
            from,
            anchored: anchored == Anchored::Yes || self.only_at_the_start,
            searched_for,
            matched: None,
            positions: 0,
            visits: 0,
            passed: 0,
            is_over: false,
        };
        self.waiting.clear();
        let mut at = from;
        let mut refused = None;
        loop {
            subject.visit_forward(at, |bytes| {
                let walked =
                    self.walked_through(&mut walk, (&mut at, &mut before), bytes, searched);
                match walked {
                    Ok(()) if walk.is_over || searched.turn_is_over() => ControlFlow::Break(()),
                    Ok(()) => ControlFlow::Continue(()),
                    Err(refusal) => {
                        refused = Some(refusal);
                        ControlFlow::Break(())
                    }
                }
            })?;
            if let Some(refusal) = refused.take() {
                return Err(ExpressionSearchFailure::Input(refusal));
            }
            if walk.is_over || !searched.turn_is_over() {
                break;
            }
            searched.next_turn().await;
        }
        if !walk.is_over {
            let next = None;
            self.stand_at(&mut walk, Place { at, before, next });
            searched.expression_worked(walk.done_since_last_asked())?;
        }
        Ok(walk.matched)
    }

    fn walked_through(
        &mut self,
        walk: &mut Walk,
        (at, before): (&mut usize, &mut Option<u8>),
        bytes: &[u8],
        searched: &SearchedWork<'_>,
    ) -> Result<(), InputError> {
        let begun_at = *at;
        let mut ahead = bytes;
        while let Some((next, rest)) = ahead.split_first() {
            if self.waiting.is_empty() {
                if !walk.starts_a_thread_at(*at) {
                    walk.is_over = true;
                    break;
                }
                if !walk.anchored
                    && let Some(may_start) = self.may_start
                {
                    let passed = may_start.first_in(ahead).unwrap_or(ahead.len());
                    if let Some(last_passed) = passed.checked_sub(1) {
                        *before = ahead.get(last_passed).copied();
                        *at = at.saturating_add(passed);
                        ahead = ahead.get(passed..).unwrap_or_default();
                        walk.positions = walk.positions.saturating_add(1);
                        walk.passed = walk.passed.saturating_add(
                            u64::try_from(
                                passed.div_ceil(may_start.bytes_passed_over_for_a_unit()),
                            )
                            .unwrap_or(u64::MAX),
                        );
                        continue;
                    }
                }
            }
            let place = Place {
                at: *at,
                before: *before,
                next: Some(*next),
            };
            self.stand_at(walk, place);
            if walk.is_over {
                break;
            }
            self.step_over(*next, &mut walk.visits);
            *before = Some(*next);
            *at = at.saturating_add(1);
            ahead = rest;
            if walk.visits >= VISITS_BETWEEN_CHARGES {
                searched.expression_worked(walk.done_since_last_asked())?;
                if searched.turn_is_over() {
                    break;
                }
            }
        }
        searched.searched(at.saturating_sub(begun_at))?;
        searched.expression_worked(walk.done_since_last_asked())
    }

    fn stand_at(&mut self, walk: &mut Walk, place: Place) {
        self.live.clear();
        self.place_number = self.place_number.checked_add(1).unwrap_or_else(|| {
            self.visited_at.fill(0);
            1
        });
        walk.positions = walk.positions.saturating_add(1);
        let waiting = std::mem::take(&mut self.waiting);
        let mut matched_from = None;
        for thread in &waiting {
            if self.stands_before_a_byte(*thread) {
                walk.visits = walk.visits.saturating_add(1);
                continue;
            }
            if self.reaches_a_match(*thread, place, &mut walk.visits) {
                matched_from = Some(thread.start);
                break;
            }
        }
        self.waiting = waiting;
        self.waiting.clear();
        if matched_from.is_none() && walk.starts_a_thread_at(place.at) {
            let thread = Thread {
                step: self.begins_at,
                start: place.at,
            };
            if self.reaches_a_match(thread, place, &mut walk.visits) {
                matched_from = Some(place.at);
            }
        }
        if let Some(start) = matched_from {
            walk.matched = Some((start, place.at));
            walk.is_over = walk.searched_for == SearchedFor::AnyMatch;
        }
    }

    #[inline]
    fn stands_before_a_byte(&mut self, thread: Thread) -> bool {
        let index = as_index(thread.step);
        if !self
            .steps
            .numbered
            .get(index)
            .is_some_and(Step::is_over_a_byte)
        {
            return false;
        }
        if let Some(visited_at) = self.visited_at.get_mut(index)
            && *visited_at != self.place_number
        {
            *visited_at = self.place_number;
            self.live.push(thread);
        }
        true
    }

    fn reaches_a_match(&mut self, thread: Thread, place: Place, visits: &mut u64) -> bool {
        let mut number = thread.step;
        self.branches.clear();
        loop {
            *visits = visits.saturating_add(1);
            let next = match self.visited_at.get_mut(as_index(number)) {
                Some(visited_at) if *visited_at != self.place_number => {
                    *visited_at = self.place_number;
                    match self.steps.step(number) {
                        Step::OverBytesBetween { .. }
                        | Step::OverBytesInTheSet { .. }
                        | Step::OverBytesInAList { .. } => {
                            self.live.push(Thread {
                                step: number,
                                start: thread.start,
                            });
                            None
                        }
                        Step::EitherOf { first, second } => {
                            self.branches.push(second);
                            Some(first)
                        }
                        Step::OneOf { first, count } => {
                            let choices = self.steps.choices(first, count);
                            self.branches.extend(choices.iter().skip(1).rev());
                            choices.first().copied()
                        }
                        Step::On { next } => Some(next),
                        Step::IfItHolds { look, next } => holds(look, place).then_some(next),
                        Step::Nowhere => None,
                        Step::ToAMatch => return true,
                    }
                }
                Some(_) | None => None,
            };
            let Some(next) = next.or_else(|| self.branches.pop()) else {
                return false;
            };
            number = next;
        }
    }

    fn step_over(&mut self, byte: u8, visits: &mut u64) {
        for thread in &self.live {
            let step = self.steps.step(thread.step);
            if let Step::OverBytesInAList { count, .. } = step {
                *visits = visits.saturating_add(u64::from(count));
            }
            if let Some(step) = self.steps.over(step, byte) {
                self.waiting.push(Thread { step, ..*thread });
            }
        }
    }
}

pub(crate) fn bytes_a_match_may_start_with(expression: &NFA) -> Option<WantedBytes> {
    let mut visited = BTreeSet::new();
    let mut to_visit = vec![expression.start_anchored()];
    let mut may_start = BytesHeld::default();
    while let Some(state) = to_visit.pop() {
        if !visited.insert(state) {
            continue;
        }
        match expression.state(state) {
            State::Match { .. } => return None,
            State::Fail => {}
            State::Look { next, .. } | State::Capture { next, .. } => to_visit.push(*next),
            State::Union { alternates } => to_visit.extend(alternates.iter()),
            State::BinaryUnion { alt1, alt2 } => to_visit.extend([*alt1, *alt2]),
            State::ByteRange { trans } => may_start.add(BytesHeld::by(&[*trans])),
            State::Sparse(transitions) => {
                may_start.add(BytesHeld::by(&transitions.transitions));
            }
            State::Dense(transitions) => may_start.add(BytesHeld::by(&ranges_of(transitions))),
        }
    }
    Some(WantedBytes::in_the_set(&ByteSet::of(
        (0..=u8::MAX).filter(|byte| may_start.holds(*byte)),
    )))
}

fn ranges_of(transitions: &DenseTransitions) -> Vec<Transition> {
    (0..=u8::MAX)
        .filter_map(|byte| {
            Some(Transition {
                start: byte,
                end: byte,
                next: transitions.matches_byte(byte)?,
            })
        })
        .collect()
}

fn holds(look: Look, place: Place) -> bool {
    let is_in_a_word =
        |byte: Option<u8>| byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    let (before, next) = (place.before, place.next);
    let (word_before, word_next) = (is_in_a_word(before), is_in_a_word(next));
    match look {
        Look::Start => before.is_none(),
        Look::End => next.is_none(),
        Look::StartLF => matches!(before, None | Some(b'\n')),
        Look::EndLF => matches!(next, None | Some(b'\n')),
        Look::StartCRLF => {
            matches!(before, None | Some(b'\n')) || (before == Some(b'\r') && next != Some(b'\n'))
        }
        Look::EndCRLF => {
            matches!(next, None | Some(b'\r')) || (next == Some(b'\n') && before != Some(b'\r'))
        }
        Look::WordAscii | Look::WordUnicode => word_before != word_next,
        Look::WordAsciiNegate | Look::WordUnicodeNegate => word_before == word_next,
        Look::WordStartAscii | Look::WordStartUnicode => !word_before && word_next,
        Look::WordEndAscii | Look::WordEndUnicode => word_before && !word_next,
        Look::WordStartHalfAscii | Look::WordStartHalfUnicode => !word_before,
        Look::WordEndHalfAscii | Look::WordEndHalfUnicode => !word_next,
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use regex_automata::nfa::thompson::Transition;
    use regex_automata::util::look::{LookMatcher, LookSet};
    use regex_automata::util::primitives::StateID;

    use super::{BytesHeld, Place, holds};

    #[test]
    fn what_a_look_asks_for_holds_where_the_library_says_it_does() {
        const BYTES: [u8; 6] = *b"\r\na_. ";
        let library = LookMatcher::new();
        let mut told = 0usize;
        for number in 0..216usize {
            let object = [36, 6, 1].map(|places| BYTES[number / places % 6]);
            for at in 0..=object.len() {
                let place = Place {
                    at,
                    before: at.checked_sub(1).map(|before| object[before]),
                    next: object.get(at).copied(),
                };
                for look in LookSet::full()
                    .iter()
                    .filter(|look| !LookSet::singleton(*look).contains_word_unicode())
                {
                    told += 1;
                    assert_eq!(
                        holds(look, place),
                        library.matches(look, &object, at),
                        "{look:?} at {at} of {object:?}"
                    );
                }
            }
        }
        assert!(told > 8_000);
    }

    #[test]
    fn a_set_holds_the_bytes_of_its_ranges_and_no_other() {
        let ranges =
            [(0, 0), (60, 70), (127, 128), (191, 192), (250, 255)].map(|(start, end)| Transition {
                start,
                end,
                next: StateID::ZERO,
            });
        let set = BytesHeld::by(&ranges);

        for byte in 0..=u8::MAX {
            assert_eq!(
                set.holds(byte),
                ranges.iter().any(|range| range.matches_byte(byte)),
                "{byte}"
            );
        }
    }
}
