use std::ops::ControlFlow;

use debar_image::ByteSet;
use debar_platform::input::InputError;
use regex_automata::Anchored;
use regex_automata::nfa::thompson::{NFA, State};
use regex_automata::util::look::Look;
use regex_automata::util::primitives::StateID;

use crate::expression_search::{ExpressionSearchFailure, SearchedBytes, SearchedFor};
use crate::searched_work::SearchedWork;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const VISITS_BETWEEN_CHARGES: u64 = 4_096;

#[derive(Clone, Copy)]
struct Thread {
    state: StateID,
    start: usize,
}

#[derive(Clone, Copy)]
struct Place {
    at: usize,
    before: Option<u8>,
    next: Option<u8>,
}

#[derive(Clone, Copy)]
enum Stepping {
    OverBytesBetween { first: u8, last: u8, next: StateID },
    OverBytesInAList,
    WithoutAByte,
}

pub(crate) struct ThreadSearch {
    stepping: Vec<Stepping>,
    waiting: Vec<Thread>,
    live: Vec<Thread>,
    branches: Vec<StateID>,
    visited_at: Vec<u32>,
    place_number: u32,
    may_start: Option<WantedBytes>,
    work_done: u64,
}

struct Walk {
    from: usize,
    anchored: bool,
    searched_for: SearchedFor,
    matched: Option<(usize, usize)>,
    positions: u64,
    visits: u64,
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
        }
    }
}

impl ThreadSearch {
    pub(crate) fn of(expression: &NFA) -> Self {
        Self {
            stepping: expression.states().iter().map(stepping_of).collect(),
            waiting: Vec::new(),
            live: Vec::new(),
            branches: Vec::new(),
            visited_at: vec![0; expression.states().len()],
            place_number: 0,
            may_start: bytes_a_match_may_start_with(expression)
                .map(|bytes| WantedBytes::in_the_set(&bytes)),
            work_done: 0,
        }
    }

    pub(crate) const fn work_done(&self) -> u64 {
        self.work_done
    }

    pub(crate) const fn forget_the_work_done(&mut self) {
        self.work_done = 0;
    }

    pub(crate) fn search(
        &mut self,
        expression: &NFA,
        subject: &mut impl SearchedBytes,
        from: usize,
        anchored: Anchored,
        searched_for: SearchedFor,
        searched: &mut SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let mut before = match from.checked_sub(1) {
            Some(before) => subject.byte(before)?,
            None => None,
        };
        let mut walk = Walk {
            from,
            anchored: anchored == Anchored::Yes || expression.is_always_start_anchored(),
            searched_for,
            matched: None,
            positions: 0,
            visits: 0,
            is_over: false,
        };
        self.waiting.clear();
        let mut at = from;
        let mut refused = None;
        subject.visit_forward(from, |bytes| {
            let walked = self.walked_through(
                expression,
                &mut walk,
                (&mut at, &mut before),
                bytes,
                searched,
            );
            match walked {
                Ok(()) if walk.is_over => ControlFlow::Break(()),
                Ok(()) => ControlFlow::Continue(()),
                Err(refusal) => {
                    refused = Some(refusal);
                    ControlFlow::Break(())
                }
            }
        })?;
        if let Some(refusal) = refused {
            return Err(ExpressionSearchFailure::Input(refusal));
        }
        if !walk.is_over {
            let next = None;
            self.stand_at(expression, &mut walk, Place { at, before, next });
            searched.expression_worked(walk.done_since_last_asked())?;
        }
        Ok(walk.matched)
    }

    fn walked_through(
        &mut self,
        expression: &NFA,
        walk: &mut Walk,
        (at, before): (&mut usize, &mut Option<u8>),
        bytes: &[u8],
        searched: &mut SearchedWork<'_>,
    ) -> Result<(), InputError> {
        searched.searched(bytes.len())?;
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
                        continue;
                    }
                }
            }
            let place = Place {
                at: *at,
                before: *before,
                next: Some(*next),
            };
            self.stand_at(expression, walk, place);
            if walk.is_over {
                break;
            }
            self.step_over(expression, *next);
            *before = Some(*next);
            *at = at.saturating_add(1);
            ahead = rest;
            if walk.visits >= VISITS_BETWEEN_CHARGES {
                searched.expression_worked(walk.done_since_last_asked())?;
            }
        }
        searched.expression_worked(walk.done_since_last_asked())
    }

    fn stand_at(&mut self, expression: &NFA, walk: &mut Walk, place: Place) {
        self.live.clear();
        self.place_number = self.place_number.checked_add(1).unwrap_or_else(|| {
            self.visited_at.fill(0);
            1
        });
        walk.positions = walk.positions.saturating_add(1);
        self.work_done = self
            .work_done
            .saturating_add(1)
            .saturating_add(u64::try_from(self.waiting.len()).unwrap_or(u64::MAX));
        let waiting = std::mem::take(&mut self.waiting);
        let mut matched_from = None;
        let mut visited_steppers = 0u64;
        for thread in &waiting {
            visited_steppers = visited_steppers.saturating_add(1);
            if self.takes_its_place(*thread) {
                continue;
            }
            if self.reaches_a_match(expression, *thread, place, &mut walk.visits) {
                matched_from = Some(thread.start);
                break;
            }
        }
        walk.visits = walk.visits.saturating_add(visited_steppers);
        self.waiting = waiting;
        self.waiting.clear();
        if matched_from.is_none() && walk.starts_a_thread_at(place.at) {
            let thread = Thread {
                state: expression.start_anchored(),
                start: place.at,
            };
            if self.reaches_a_match(expression, thread, place, &mut walk.visits) {
                matched_from = Some(place.at);
            }
        }
        if let Some(start) = matched_from {
            walk.matched = Some((start, place.at));
            walk.is_over = walk.searched_for == SearchedFor::AnyMatch;
        }
    }

    #[inline]
    fn takes_its_place(&mut self, thread: Thread) -> bool {
        let state = thread.state.as_usize();
        if matches!(
            self.stepping.get(state),
            None | Some(Stepping::WithoutAByte)
        ) {
            return false;
        }
        if let Some(visited_at) = self.visited_at.get_mut(state)
            && *visited_at != self.place_number
        {
            *visited_at = self.place_number;
            self.live.push(thread);
        }
        true
    }

    fn reaches_a_match(
        &mut self,
        expression: &NFA,
        thread: Thread,
        place: Place,
        visits: &mut u64,
    ) -> bool {
        self.branches.clear();
        self.branches.push(thread.state);
        while let Some(branch) = self.branches.pop() {
            let mut state = branch;
            while let Some(visited_at) = self
                .visited_at
                .get_mut(state.as_usize())
                .filter(|visited_at| **visited_at != self.place_number)
            {
                *visited_at = self.place_number;
                *visits = visits.saturating_add(1);
                match expression.state(state) {
                    State::ByteRange { .. } | State::Sparse(_) | State::Dense(_) => {
                        self.live.push(Thread { state, ..thread });
                        break;
                    }
                    State::Look { look, next } if holds(*look, place) => state = *next,
                    State::Look { .. } | State::Fail => break,
                    State::Union { alternates } => {
                        let Some((first, others)) = alternates.split_first() else {
                            break;
                        };
                        self.branches.extend(others.iter().rev());
                        state = *first;
                    }
                    State::BinaryUnion { alt1, alt2 } => {
                        self.branches.push(*alt2);
                        state = *alt1;
                    }
                    State::Capture { next, .. } => state = *next,
                    State::Match { .. } => return true,
                }
            }
        }
        false
    }

    fn step_over(&mut self, expression: &NFA, byte: u8) {
        for thread in &self.live {
            let next = match self.stepping.get(thread.state.as_usize()) {
                Some(Stepping::OverBytesBetween { first, last, next }) => {
                    (*first <= byte && byte <= *last).then_some(*next)
                }
                Some(Stepping::OverBytesInAList) => {
                    over_a_list(expression.state(thread.state), byte)
                }
                None | Some(Stepping::WithoutAByte) => None,
            };
            if let Some(state) = next {
                self.waiting.push(Thread { state, ..*thread });
            }
        }
    }
}

fn stepping_of(state: &State) -> Stepping {
    match state {
        State::ByteRange { trans } => Stepping::OverBytesBetween {
            first: trans.start,
            last: trans.end,
            next: trans.next,
        },
        State::Sparse(_) | State::Dense(_) => Stepping::OverBytesInAList,
        State::Look { .. }
        | State::Union { .. }
        | State::BinaryUnion { .. }
        | State::Capture { .. }
        | State::Fail
        | State::Match { .. } => Stepping::WithoutAByte,
    }
}

fn over_a_list(state: &State, byte: u8) -> Option<StateID> {
    match state {
        State::Sparse(transitions) => transitions.matches_byte(byte),
        State::Dense(transitions) => transitions.matches_byte(byte),
        State::ByteRange { trans } => trans.matches_byte(byte).then_some(trans.next),
        State::Look { .. }
        | State::Union { .. }
        | State::BinaryUnion { .. }
        | State::Capture { .. }
        | State::Fail
        | State::Match { .. } => None,
    }
}

fn bytes_a_match_may_start_with(expression: &NFA) -> Option<ByteSet> {
    let mut visited = vec![false; expression.states().len()];
    let mut to_visit = vec![expression.start_anchored()];
    let mut bytes = [false; 256];
    while let Some(state) = to_visit.pop() {
        let Some(visited) = visited.get_mut(state.as_usize()).filter(|seen| !**seen) else {
            continue;
        };
        *visited = true;
        match expression.state(state) {
            State::Match { .. } => return None,
            State::Fail => {}
            State::Look { next, .. } | State::Capture { next, .. } => to_visit.push(*next),
            State::Union { alternates } => to_visit.extend(alternates.iter()),
            State::BinaryUnion { alt1, alt2 } => to_visit.extend([*alt1, *alt2]),
            stepping @ (State::ByteRange { .. } | State::Sparse(_) | State::Dense(_)) => {
                for (byte, may_start) in (0..=u8::MAX).zip(&mut bytes) {
                    *may_start |= over_a_list(stepping, byte).is_some();
                }
            }
        }
    }
    Some(ByteSet::of(
        (0..=u8::MAX)
            .zip(bytes)
            .filter_map(|(byte, may_start)| may_start.then_some(byte)),
    ))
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
