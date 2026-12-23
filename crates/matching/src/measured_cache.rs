use std::collections::{BTreeMap, BTreeSet};

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::util::start;

const BYTES_KEPT_BESIDE_A_STATE: usize = 2 * size_of::<&[u8]>() + size_of::<LazyStateID>();

pub(crate) struct StateReached {
    pub state: LazyStateID,
    pub made_of_states: Option<u64>,
}

pub(crate) struct MeasuredCache {
    cache: Cache,
    states_in: BTreeMap<LazyStateID, u64>,
    states_in_a_start: u64,
    left_a_tagged_state: BTreeSet<(LazyStateID, usize)>,
}

impl MeasuredCache {
    pub(crate) fn of(automaton: &DFA) -> Self {
        Self {
            cache: automaton.create_cache(),
            states_in: BTreeMap::new(),
            states_in_a_start: 0,
            left_a_tagged_state: BTreeSet::new(),
        }
    }

    pub(crate) fn start(
        &mut self,
        automaton: &DFA,
        config: &start::Config,
    ) -> Option<StateReached> {
        let (state, grown) =
            self.growing(automaton, |cache| automaton.start_state(cache, config).ok())?;
        self.states_in_a_start = self.states_in_a_start.max(grown);
        Some(StateReached {
            state,
            made_of_states: (grown > 0).then_some(grown),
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
            return None;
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
        let class = usize::from(automaton.byte_classes().get(byte));
        self.left(automaton, (state, class), |cache| {
            automaton.next_state(cache, state, byte).ok()
        })
    }

    pub(crate) fn end_of_input(
        &mut self,
        automaton: &DFA,
        state: LazyStateID,
    ) -> Option<StateReached> {
        let class = automaton.byte_classes().eoi().as_usize();
        self.left(automaton, (state, class), |cache| {
            automaton.next_eoi_state(cache, state).ok()
        })
    }

    fn left(
        &mut self,
        automaton: &DFA,
        (from, class): (LazyStateID, usize),
        make: impl FnOnce(&mut Cache) -> Option<LazyStateID>,
    ) -> Option<StateReached> {
        let left = self.states_held_in(from);
        let (state, grown) = self.growing(automaton, make)?;
        if grown > 0 {
            self.states_in.insert(state, grown);
        }
        let reached = self.states_held_in(state);
        let leaves_a_tagged_state =
            from.is_tagged() || class == automaton.byte_classes().eoi().as_usize();
        let is_first = !leaves_a_tagged_state || self.left_a_tagged_state.insert((from, class));
        Some(StateReached {
            state,
            made_of_states: is_first.then(|| left.saturating_add(reached)),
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
    ) -> Option<(LazyStateID, u64)> {
        let (cleared, held) = (self.cache.clear_count(), self.cache.memory_usage());
        let state = make(&mut self.cache)?;
        let grown = if self.cache.clear_count() == cleared {
            let transitions = size_of::<LazyStateID>()
                .checked_shl(u32::try_from(automaton.byte_classes().stride2()).unwrap_or(u32::MAX))
                .unwrap_or(usize::MAX);
            self.cache
                .memory_usage()
                .saturating_sub(held)
                .saturating_sub(transitions)
                .saturating_sub(BYTES_KEPT_BESIDE_A_STATE)
        } else {
            self.states_in.clear();
            self.left_a_tagged_state.clear();
            automaton.get_nfa().states().len()
        };
        Some((state, u64::try_from(grown).unwrap_or(u64::MAX)))
    }
}
