use std::collections::BTreeMap;

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::util::start;

const BYTES_KEPT_BESIDE_A_STATE: usize = 2 * size_of::<&[u8]>() + size_of::<LazyStateID>();

const END_OF_INPUT: u32 = u32::MAX;

struct Grown {
    states: u64,
    cleared: bool,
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
}

impl MeasuredCache {
    pub(crate) fn of(automaton: &DFA) -> Self {
        Self {
            cache: automaton.create_cache(),
            states_in: BTreeMap::new(),
            states_in_a_start: 0,
            after_a_tagged_state: BTreeMap::new(),
        }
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
    pub(crate) fn known_next(
        &self,
        automaton: &DFA,
        state: LazyStateID,
        byte: u8,
    ) -> Option<LazyStateID> {
        if state.is_tagged() {
            let class = u32::from(automaton.byte_classes().get(byte));
            return self.after_a_tagged_state.get(&(state, class)).copied();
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
        let reached = self.states_held_in(state);
        Some(StateReached {
            state,
            made_of_states: Some(left.saturating_add(reached)),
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
