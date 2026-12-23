use std::collections::BTreeMap;
use std::hash::{Hash as _, Hasher};

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::util::start;

const BYTES_KEPT_BESIDE_A_STATE: usize = 2 * size_of::<&[u8]>() + size_of::<LazyStateID>();

const STATES_MADE_BETWEEN_LOOKS: u64 = 128;
const FEWEST_STEPS_FOR_A_STATE_MADE: u64 = 8;
const FIRST_MOST_WORK_OF_MAKING: u64 = 100_000;
const WORK_OF_MAKING_ANY_STATE: u64 = 27;
const PLACES_FOR_STEPS_LATELY_MET: usize = 256;
const END_OF_INPUT: u32 = u32::MAX;

struct Grown {
    states: u64,
    cleared: bool,
}

#[derive(Default)]
struct NumberOf(u32);

impl Hasher for NumberOf {
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_u32(u32::from(*byte));
        }
    }

    #[inline]
    fn write_u32(&mut self, number: u32) {
        self.0 = self.0.rotate_left(5) ^ number;
    }

    #[inline]
    fn finish(&self) -> u64 {
        u64::from(self.0)
    }
}

#[inline]
fn place_of(state: LazyStateID, class: u32) -> usize {
    let mut number = NumberOf::default();
    state.hash(&mut number);
    let mixed = (number.0 >> 1) ^ (number.0 >> 8) ^ class;
    usize::try_from(mixed).unwrap_or(0) % PLACES_FOR_STEPS_LATELY_MET
}

pub(crate) struct StateReached {
    pub state: LazyStateID,
    pub made_of_states: Option<u64>,
}

pub(crate) struct MeasuredCache {
    cache: Cache,
    states_in: BTreeMap<LazyStateID, u64>,
    states_in_a_start: u64,
    after_a_tagged_state: BTreeMap<(LazyStateID, u32), LazyStateID>,
    lately_met: [Option<(LazyStateID, u32, LazyStateID)>; PLACES_FOR_STEPS_LATELY_MET],
    steps_known: u64,
    states_made: u64,
    fewest_steps_for_a_state: u64,
    work_of_making: u64,
    most_work_of_making: u64,
    makes_too_many: bool,
}

impl MeasuredCache {
    pub(crate) fn of(automaton: &DFA) -> Self {
        Self {
            cache: automaton.create_cache(),
            states_in: BTreeMap::new(),
            states_in_a_start: 0,
            after_a_tagged_state: BTreeMap::new(),
            lately_met: [None; PLACES_FOR_STEPS_LATELY_MET],
            steps_known: 0,
            states_made: 0,
            fewest_steps_for_a_state: FEWEST_STEPS_FOR_A_STATE_MADE,
            work_of_making: 0,
            most_work_of_making: FIRST_MOST_WORK_OF_MAKING,
            makes_too_many: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn go_on_however_many_states_it_makes(&mut self) {
        self.fewest_steps_for_a_state = 0;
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
            made_of_states: (grown.states > 0).then_some(grown.states),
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
        self.steps_known = self
            .steps_known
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
        self.steps_known = self.steps_known.saturating_add(1);
        if state.is_tagged() {
            let class = u32::from(automaton.byte_classes().get(byte));
            return self.after_a_tagged(state, class);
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
        self.note_a_state_made();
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
        if let Some(known) = self.after_a_tagged_state.get(&(state, class)) {
            return Some(StateReached {
                state: *known,
                made_of_states: None,
            });
        }
        self.left(automaton, (state, class), |cache| {
            automaton.next_eoi_state(cache, state).ok()
        })
    }

    #[inline]
    fn after_a_tagged(&mut self, state: LazyStateID, class: u32) -> Option<LazyStateID> {
        let place = place_of(state, class);
        if let Some((met, met_class, next)) = self.lately_met.get(place).copied().flatten()
            && met == state
            && met_class == class
        {
            return Some(next);
        }
        let next = self.after_a_tagged_state.get(&(state, class)).copied()?;
        if let Some(met) = self.lately_met.get_mut(place) {
            *met = Some((state, class, next));
        }
        Some(next)
    }

    pub(crate) const fn most_work_of_making(&self) -> u64 {
        self.most_work_of_making
    }

    pub(crate) const fn try_again(&mut self) {
        self.makes_too_many = false;
        self.steps_known = 0;
        self.states_made = 0;
        self.work_of_making = 0;
        self.most_work_of_making = self.most_work_of_making.saturating_mul(2);
    }

    pub(crate) const fn makes_too_many(&self) -> bool {
        self.makes_too_many
    }

    fn note_a_state_made(&mut self) {
        self.states_made = self.states_made.saturating_add(1);
        if self.states_made < STATES_MADE_BETWEEN_LOOKS {
            return;
        }
        let steps = std::mem::take(&mut self.steps_known);
        let made = std::mem::take(&mut self.states_made);
        self.makes_too_many = steps < made.saturating_mul(self.fewest_steps_for_a_state)
            && self.work_of_making > self.most_work_of_making;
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
            self.after_a_tagged_state.insert((from, class), state);
        }
        let made_of = left.saturating_add(self.states_held_in(state));
        self.work_of_making = self
            .work_of_making
            .saturating_add(made_of)
            .saturating_add(WORK_OF_MAKING_ANY_STATE);
        Some(StateReached {
            state,
            made_of_states: Some(made_of),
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
            self.states_in.clear();
            self.after_a_tagged_state.clear();
            self.lately_met.fill(None);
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
