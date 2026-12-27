use std::collections::BTreeMap;

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::nfa::thompson::{NFA, State};
use regex_automata::util::start;

use crate::steps_met::StepsMet;
use crate::work_meter::ExpressionWork;

const BYTES_KEPT_BESIDE_A_STATE: usize = 2 * size_of::<&[u8]>() + size_of::<LazyStateID>();

const BYTES_OF_AN_ENTRY_OF_A_HALF_FULL_TREE: usize = 2 * size_of::<(LazyStateID, u64)>();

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

#[derive(Default)]
struct SinceCleared {
    steps: u64,
    states_made: u64,
    held_by_both_ends: u64,
    parts_making: u64,
}

impl SinceCleared {
    fn make(&mut self, made: StateMade) {
        self.states_made = self.states_made.saturating_add(1);
        self.held_by_both_ends = self.held_by_both_ends.saturating_add(made.of_states);
        self.parts_making = self
            .parts_making
            .saturating_add(ExpressionWork::StateMade(made).parts());
    }

    fn cost_less_than_threads(&self) -> bool {
        let visits = u128::from(self.steps)
            .saturating_mul(u128::from(self.held_by_both_ends))
            .checked_div(u128::from(self.states_made).saturating_mul(2))
            .unwrap_or(0);
        let threads = ExpressionWork::ThreadsWalked {
            positions: self.steps,
            visits: u64::try_from(visits).unwrap_or(u64::MAX),
            units_passing_over: 0,
        };
        self.parts_making < threads.parts()
    }
}

fn report_searched(cache: &mut Cache, bytes: usize) {
    cache.search_start(0);
    cache.search_finish(bytes);
}

fn enough_bytes_to_go_on(automaton: &DFA) -> usize {
    let config = automaton.get_config();
    config
        .get_minimum_bytes_per_state()
        .unwrap_or(0)
        .saturating_mul(config.get_cache_capacity())
}

pub(crate) struct MeasuredCache {
    cache: Option<Cache>,
    most_held_before_a_clearing: usize,
    states_in: BTreeMap<LazyStateID, u64>,
    states_in_a_start: u64,
    after_a_tagged_state: StepsMet,
    since_cleared: SinceCleared,
    bytes_not_reported: usize,
    goes_on: bool,
    costs_more_than_threads: bool,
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

pub(crate) fn needs_more_than_a_cache_holds(automaton: &DFA) -> bool {
    let config = automaton.get_config();
    config
        .get_minimum_cache_capacity(automaton.get_nfa())
        .is_ok_and(|needed| needed > config.get_cache_capacity())
}

impl MeasuredCache {
    pub(crate) fn of(automaton: &DFA) -> Self {
        let needs_more_than_it_holds = needs_more_than_a_cache_holds(automaton);
        Self {
            cache: (!needs_more_than_it_holds).then(|| automaton.create_cache()),
            most_held_before_a_clearing: 0,
            states_in: BTreeMap::new(),
            states_in_a_start: 0,
            after_a_tagged_state: StepsMet::of_classes(automaton.byte_classes().alphabet_len()),
            since_cleared: SinceCleared::default(),
            bytes_not_reported: 0,
            goes_on: false,
            costs_more_than_threads: false,
            ranges_of_a_state: ranges_of_an_average_state(automaton.get_nfa()),
        }
    }

    pub(crate) fn that_goes_on(automaton: &DFA) -> Self {
        Self {
            goes_on: true,
            ..Self::of(automaton)
        }
    }

    #[cfg(test)]
    pub(crate) fn times_cleared(&self) -> usize {
        self.cache.as_ref().map_or(0, Cache::clear_count)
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
        let Some(cache) = &self.cache else {
            return (steps, state);
        };
        while !state.is_tagged()
            && let Some(byte) = byte_after(steps)
        {
            let next = automaton.next_state_untagged(cache, state, byte);
            if next.is_tagged() {
                break;
            }
            state = next;
            steps = steps.saturating_add(1);
        }
        self.stepped(steps);
        (steps, state)
    }

    #[inline]
    pub(crate) fn known_next(
        &mut self,
        automaton: &DFA,
        state: LazyStateID,
        byte: u8,
    ) -> Option<LazyStateID> {
        self.stepped(1);
        if state.is_tagged() {
            let class = usize::from(automaton.byte_classes().get(byte));
            return self.after_a_tagged_state.after(state, class);
        }
        let next = automaton.next_state_untagged(self.cache.as_ref()?, state, byte);
        (!next.is_unknown()).then_some(next)
    }

    pub(crate) fn next(
        &mut self,
        automaton: &DFA,
        state: LazyStateID,
        byte: u8,
    ) -> Option<StateReached> {
        if self.gave_up() {
            return None;
        }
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
        self.costs_more_than_threads = false;
    }

    pub(crate) fn bytes_held(&self) -> usize {
        let states = self
            .states_in
            .len()
            .saturating_mul(BYTES_OF_AN_ENTRY_OF_A_HALF_FULL_TREE);
        let cache = self.cache.as_ref().map_or(0, Cache::memory_usage);
        size_of::<Self>()
            .saturating_add(cache.max(self.most_held_before_a_clearing))
            .saturating_add(states)
            .saturating_add(self.after_a_tagged_state.bytes_held())
    }

    pub(crate) const fn gave_up(&self) -> bool {
        self.cache.is_none() || (self.costs_more_than_threads && !self.goes_on)
    }

    pub(crate) const fn costs_more_than_threads(&self) -> bool {
        self.costs_more_than_threads
    }

    #[inline]
    const fn stepped(&mut self, steps: usize) {
        self.bytes_not_reported = self.bytes_not_reported.saturating_add(steps);
    }

    fn report_the_bytes_searched(&mut self) {
        let bytes = std::mem::take(&mut self.bytes_not_reported);
        self.since_cleared.steps = self
            .since_cleared
            .steps
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        if let Some(cache) = &mut self.cache {
            report_searched(cache, bytes);
        }
    }

    fn made(
        &mut self,
        automaton: &DFA,
        make: impl Fn(&mut Cache) -> Option<LazyStateID>,
    ) -> Option<LazyStateID> {
        self.report_the_bytes_searched();
        if let Some(state) = make(self.cache.as_mut()?) {
            return Some(state);
        }
        self.costs_more_than_threads |= !self.since_cleared.cost_less_than_threads();
        if self.goes_on || !self.costs_more_than_threads {
            let cache = self.cache.as_mut()?;
            report_searched(cache, enough_bytes_to_go_on(automaton));
            return make(cache);
        }
        None
    }

    fn left(
        &mut self,
        automaton: &DFA,
        (from, class): (LazyStateID, usize),
        make: impl Fn(&mut Cache) -> Option<LazyStateID>,
    ) -> Option<StateReached> {
        let left = self.states_held_in(from);
        let (state, grown) = self.growing(automaton, make)?;
        if grown.states > 0 {
            self.states_in.insert(state, grown.states);
        }
        if !grown.cleared
            && (from.is_tagged() || class == automaton.byte_classes().eoi().as_usize())
        {
            self.after_a_tagged_state.meet(from, class, state);
        }
        let held_by_both_ends = left.saturating_add(self.states_held_in(state));
        let new_state = StateMade {
            of_states: held_by_both_ends,
            ranges_compared: left.saturating_mul(self.ranges_of_a_state),
        };
        self.since_cleared.make(new_state);
        Some(StateReached {
            state,
            made: Some(new_state),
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
        make: impl Fn(&mut Cache) -> Option<LazyStateID>,
    ) -> Option<(LazyStateID, Grown)> {
        let (times_cleared, held) = self
            .cache
            .as_ref()
            .map(|cache| (cache.clear_count(), cache.memory_usage()))?;
        let state = self.made(automaton, make)?;
        let cache = self.cache.as_ref()?;
        let cleared = cache.clear_count() != times_cleared;
        let states = if cleared {
            self.most_held_before_a_clearing = self.most_held_before_a_clearing.max(held);
            self.since_cleared = SinceCleared::default();
            self.states_in.clear();
            self.after_a_tagged_state.clear();
            automaton.get_nfa().states().len()
        } else {
            let transitions = size_of::<LazyStateID>()
                .checked_shl(u32::try_from(automaton.byte_classes().stride2()).unwrap_or(u32::MAX))
                .unwrap_or(usize::MAX);
            cache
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use regex_automata::hybrid::dfa::{Config, DFA};
    use regex_automata::util::{start, syntax};

    use super::MeasuredCache;

    fn cleared_every_few_states(expression: &str) -> DFA {
        DFA::builder()
            .syntax(syntax::Config::new().unicode(false).utf8(false))
            .configure(
                Config::new()
                    .cache_capacity(1_500)
                    .skip_cache_capacity_check(true),
            )
            .build(expression)
            .unwrap()
    }

    #[test]
    fn every_step_kept_is_the_one_the_library_takes_however_often_it_clears() {
        for expression in ["[ab]*a[ab]{4}", "(ab?){2,6}c?", r"[ab\x00]*a[ab\x00]{4}"] {
            let automaton = cleared_every_few_states(expression);
            let mut cache = MeasuredCache::that_goes_on(&automaton);
            let begin = start::Config::new();
            let mut state = cache.start(&automaton, &begin).unwrap().state;
            let mut seed = 0x7a17_u64;
            let mut kept = 0;
            for _ in 0..60_000 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let byte = match seed % 32 {
                    0 => 0,
                    1..16 => b'a',
                    _ => b'b',
                };
                let known = cache.known_next(&automaton, state, byte);
                let next =
                    known.unwrap_or_else(|| cache.next(&automaton, state, byte).unwrap().state);
                if known.is_some() && state.is_tagged() {
                    kept += 1;
                    let library = cache.cache.as_mut().unwrap();
                    assert_eq!(
                        automaton.next_state(library, state, byte).ok(),
                        Some(next),
                        "{expression}"
                    );
                }
                state = next;
                let cleared = cache.times_cleared();
                cache.end_of_input(&automaton, state).unwrap();
                if cache.times_cleared() == cleared {
                    let end = cache.end_of_input(&automaton, state).unwrap().state;
                    let library = cache.cache.as_mut().unwrap();
                    assert_eq!(
                        automaton.next_eoi_state(library, state).ok(),
                        Some(end),
                        "{expression}"
                    );
                }
                if state.is_dead() || cache.times_cleared() != cleared {
                    state = cache.start(&automaton, &begin).unwrap().state;
                }
            }
            assert!(cache.times_cleared() > 100, "{expression}");
            assert!(kept > 300, "{expression}: {kept}");
        }
    }
}
