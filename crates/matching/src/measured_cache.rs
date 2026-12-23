use std::collections::BTreeMap;

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::nfa::thompson::{NFA, State};
use regex_automata::util::start;

use crate::steps_met::StepsMet;

const BYTES_KEPT_BESIDE_A_STATE: usize = 2 * size_of::<&[u8]>() + size_of::<LazyStateID>();

const TIMES_CLEARED_BEFORE_STATES_ARE_TOO_MANY: usize = 4;
const WORK_OF_ANY_FIRST_TRY: u64 = 500_000;
const WORK_OF_A_FIRST_TRY_FOR_AN_OBJECT_BYTE: u64 = 4;
const WORK_OF_MAKING_ANY_STATE: u64 = 27;
const WORK_OF_THREADS_AT_ANY_PLACE: u64 = 1;
const END_OF_INPUT: u32 = u32::MAX;

struct Grown {
    states: u64,
    cleared: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateMade {
    pub of_states: u64,
    pub ranges_compared: u64,
}

pub(crate) struct StateReached {
    pub state: LazyStateID,
    pub made: Option<StateMade>,
}

pub(crate) struct MeasuredCache {
    cache: Cache,
    states_in: BTreeMap<LazyStateID, u64>,
    states_in_a_start: u64,
    after_a_tagged_state: StepsMet,
    steps_taken: u64,
    transitions_made: u64,
    work_of_making: u64,
    work_left: u64,
    needs_more_than_it_holds: bool,
    never_makes_too_many: bool,
    makes_too_many: bool,
    ranges_of_a_state: u64,
}

fn ranges_of_an_average_state(expression: &NFA) -> u64 {
    let (states, ranges) = expression
        .states()
        .iter()
        .filter_map(|state| match state {
            State::Sparse(transitions) => Some(transitions.transitions.len()),
            State::ByteRange { .. } => Some(1),
            _ => None,
        })
        .fold((0usize, 0usize), |(states, all), ranges| {
            (states.saturating_add(1), all.saturating_add(ranges))
        });
    u64::try_from(ranges.checked_div(states).unwrap_or(0)).unwrap_or(u64::MAX)
}

fn needs_more_than_a_cache_holds(automaton: &DFA) -> bool {
    let config = automaton.get_config();
    config
        .get_minimum_cache_capacity(automaton.get_nfa())
        .is_ok_and(|needed| needed > config.get_cache_capacity())
}

impl MeasuredCache {
    pub(crate) fn of(automaton: &DFA) -> Self {
        let needs_more_than_it_holds = needs_more_than_a_cache_holds(automaton);
        Self {
            cache: automaton.create_cache(),
            states_in: BTreeMap::new(),
            states_in_a_start: 0,
            after_a_tagged_state: StepsMet::default(),
            steps_taken: 0,
            transitions_made: 0,
            work_of_making: 0,
            work_left: u64::MAX,
            needs_more_than_it_holds,
            never_makes_too_many: false,
            makes_too_many: needs_more_than_it_holds,
            ranges_of_a_state: ranges_of_an_average_state(automaton.get_nfa()),
        }
    }

    pub(crate) fn of_a_first_try(automaton: &DFA, object_length: usize) -> Self {
        let for_the_object = u64::try_from(object_length)
            .unwrap_or(u64::MAX)
            .saturating_mul(WORK_OF_A_FIRST_TRY_FOR_AN_OBJECT_BYTE);
        Self {
            work_left: WORK_OF_ANY_FIRST_TRY.saturating_add(for_the_object),
            ..Self::of(automaton)
        }
    }

    #[cfg(test)]
    pub(crate) fn go_on_however_many_states_it_makes(&mut self) {
        self.never_makes_too_many = true;
    }

    #[cfg(test)]
    pub(crate) fn times_cleared(&self) -> usize {
        self.cache.clear_count()
    }

    pub(crate) fn start(
        &mut self,
        automaton: &DFA,
        config: &start::Config,
    ) -> Option<StateReached> {
        let (state, grown) =
            self.growing(automaton, |cache| automaton.start_state(cache, config).ok())?;
        self.states_in_a_start = self.states_in_a_start.max(grown.states);
        Some(StateReached {
            state,
            made: (grown.states > 0).then_some(StateMade {
                of_states: grown.states,
                ranges_compared: 0,
            }),
        })
    }

    #[inline]
    pub(crate) fn known_steps(
        &mut self,
        automaton: &DFA,
        from: LazyStateID,
        byte_after: impl Fn(usize) -> Option<u8>,
    ) -> (usize, LazyStateID) {
        let mut state = from;
        let mut steps = 0usize;
        while !state.is_tagged()
            && let Some(byte) = byte_after(steps)
        {
            let next = automaton.next_state_untagged(&self.cache, state, byte);
            if next.is_tagged() {
                break;
            }
            state = next;
            steps = steps.saturating_add(1);
        }
        self.steps_taken = self
            .steps_taken
            .saturating_add(u64::try_from(steps).unwrap_or(u64::MAX));
        (steps, state)
    }

    #[inline]
    pub(crate) fn known_next(
        &mut self,
        automaton: &DFA,
        state: LazyStateID,
        byte: u8,
    ) -> Option<LazyStateID> {
        self.steps_taken = self.steps_taken.saturating_add(1);
        if state.is_tagged() {
            let class = u32::from(automaton.byte_classes().get(byte));
            return self.after_a_tagged_state.after(state, class);
        }
        let next = automaton.next_state_untagged(&self.cache, state, byte);
        (!next.is_unknown()).then_some(next)
    }

    pub(crate) fn next(
        &mut self,
        automaton: &DFA,
        state: LazyStateID,
        byte: u8,
    ) -> Option<StateReached> {
        self.steps_taken = self.steps_taken.saturating_add(1);
        if self.makes_too_many {
            return None;
        }
        let class = u32::from(automaton.byte_classes().get(byte));
        self.left(automaton, (state, class), |cache| {
            automaton.next_state(cache, state, byte).ok()
        })
    }

    pub(crate) fn end_of_input(
        &mut self,
        automaton: &DFA,
        state: LazyStateID,
    ) -> Option<StateReached> {
        let class = END_OF_INPUT;
        if let Some(known) = self.after_a_tagged_state.after(state, class) {
            return Some(StateReached {
                state: known,
                made: None,
            });
        }
        self.left(automaton, (state, class), |cache| {
            automaton.next_eoi_state(cache, state).ok()
        })
    }

    pub(crate) const fn search_begun(&mut self) {
        self.makes_too_many = self.needs_more_than_it_holds;
    }

    pub(crate) const fn makes_too_many(&self) -> bool {
        self.makes_too_many
    }

    fn note_the_cache_cleared(&mut self) {
        let steps = std::mem::take(&mut self.steps_taken);
        let made = std::mem::take(&mut self.transitions_made);
        let work = std::mem::take(&mut self.work_of_making);
        let threads_at_a_place = work
            .checked_div(made.saturating_mul(2))
            .unwrap_or(0)
            .saturating_add(WORK_OF_THREADS_AT_ANY_PLACE);
        let work_of_threads = steps.saturating_mul(threads_at_a_place);
        self.makes_too_many |= !self.never_makes_too_many
            && self.cache.clear_count() >= TIMES_CLEARED_BEFORE_STATES_ARE_TOO_MANY
            && work.saturating_add(made.saturating_mul(WORK_OF_MAKING_ANY_STATE)) > work_of_threads;
    }

    fn left(
        &mut self,
        automaton: &DFA,
        (from, class): (LazyStateID, u32),
        make: impl FnOnce(&mut Cache) -> Option<LazyStateID>,
    ) -> Option<StateReached> {
        let left = self.states_held_in(from);
        let (state, grown) = self.growing(automaton, make)?;
        if grown.states > 0 {
            self.states_in.insert(state, grown.states);
        }
        if !grown.cleared && (from.is_tagged() || class == END_OF_INPUT) {
            self.after_a_tagged_state.meet(from, class, state);
        }
        let made_of = left.saturating_add(self.states_held_in(state));
        self.transitions_made = self.transitions_made.saturating_add(1);
        self.work_of_making = self.work_of_making.saturating_add(made_of);
        self.work_left = self
            .work_left
            .saturating_sub(made_of.saturating_add(WORK_OF_MAKING_ANY_STATE));
        self.makes_too_many |= self.work_left == 0;
        Some(StateReached {
            state,
            made: Some(StateMade {
                of_states: made_of,
                ranges_compared: left.saturating_mul(self.ranges_of_a_state),
            }),
        })
    }

    fn states_held_in(&self, state: LazyStateID) -> u64 {
        if state.is_dead() {
            return 0;
        }
        self.states_in
            .get(&state)
            .copied()
            .unwrap_or(self.states_in_a_start)
    }

    fn growing(
        &mut self,
        automaton: &DFA,
        make: impl FnOnce(&mut Cache) -> Option<LazyStateID>,
    ) -> Option<(LazyStateID, Grown)> {
        let (times_cleared, held) = (self.cache.clear_count(), self.cache.memory_usage());
        let state = make(&mut self.cache)?;
        let cleared = self.cache.clear_count() != times_cleared;
        let states = if cleared {
            self.note_the_cache_cleared();
            self.states_in.clear();
            self.after_a_tagged_state.clear();
            automaton.get_nfa().states().len()
        } else {
            let transitions = size_of::<LazyStateID>()
                .checked_shl(u32::try_from(automaton.byte_classes().stride2()).unwrap_or(u32::MAX))
                .unwrap_or(usize::MAX);
            self.cache
                .memory_usage()
                .saturating_sub(held)
                .saturating_sub(transitions)
                .saturating_sub(BYTES_KEPT_BESIDE_A_STATE)
        };
        Some((
            state,
            Grown {
                states: u64::try_from(states).unwrap_or(u64::MAX),
                cleared,
            },
        ))
    }
}
