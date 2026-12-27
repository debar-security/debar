use std::cell::Cell;

use debar_image::{AutomatonMalformed, compile_text_for_one_search};
use regex_automata::hybrid::dfa::DFA;

use crate::address_ending::{charge_compiling, charge_room_for};
use crate::expression_search::{HeldSubject, matches_lazily_again};
use crate::link_check::LinkCheckError;
use crate::measured_cache::MeasuredCache;
use crate::searched_work::SearchedWork;
use crate::work_meter::WorkMeter;

const MOST_BYTES_OF_AUTOMATA: usize = 2 * 1024 * 1024;
const MOST_BYTES_OF_CACHES: usize = 1024 * 1024;

pub(crate) struct Room {
    left: Cell<usize>,
}

pub(crate) struct KeptForLinks {
    automata: Room,
    caches: Room,
}

impl KeptForLinks {
    pub(crate) const fn new() -> Self {
        Self {
            automata: Room {
                left: Cell::new(MOST_BYTES_OF_AUTOMATA),
            },
            caches: Room {
                left: Cell::new(MOST_BYTES_OF_CACHES),
            },
        }
    }
}

pub(crate) struct KeptWhileItFits<T> {
    kept: Cell<Option<Box<T>>>,
    bytes: Cell<usize>,
}

impl<T> KeptWhileItFits<T> {
    const fn nothing() -> Self {
        Self {
            kept: Cell::new(None),
            bytes: Cell::new(0),
        }
    }

    fn take(&self, room: &Room) -> Option<Box<T>> {
        room.left
            .set(room.left.get().saturating_add(self.bytes.take()));
        self.kept.take()
    }

    fn keep(&self, value: Box<T>, bytes: usize, room: &Room) -> bool {
        let Some(left) = room.left.get().checked_sub(bytes) else {
            return false;
        };
        room.left.set(left);
        self.bytes.set(bytes);
        self.kept.set(Some(value));
        true
    }
}

pub(crate) struct KeptAutomaton<'m> {
    text: &'m str,
    states: u32,
    automaton: KeptWhileItFits<DFA>,
}

impl<'m> KeptAutomaton<'m> {
    pub(crate) const fn new(text: &'m str, states: u32) -> Self {
        Self {
            text,
            states,
            automaton: KeptWhileItFits::nothing(),
        }
    }

    pub(crate) const fn states(&self) -> u32 {
        self.states
    }

    pub(crate) fn take_or_compile(
        &self,
        compile: impl FnOnce(&str) -> Result<DFA, AutomatonMalformed>,
        kept: &KeptForLinks,
        meter: &WorkMeter,
    ) -> Result<Box<DFA>, LinkCheckError> {
        if let Some(automaton) = self.automaton.take(&kept.automata) {
            return Ok(automaton);
        }
        charge_compiling(self.text, self.states, meter)?;
        Ok(Box::new(compile(self.text)?))
    }

    pub(crate) fn keep(&self, automaton: Box<DFA>, kept: &KeptForLinks) -> bool {
        let bytes = size_of::<DFA>().saturating_add(automaton.get_nfa().memory_usage());
        self.automaton.keep(automaton, bytes, &kept.automata)
    }
}

pub(crate) struct ExpressionWithoutATable<'m> {
    automaton: KeptAutomaton<'m>,
    cache: KeptWhileItFits<MeasuredCache>,
}

impl<'m> ExpressionWithoutATable<'m> {
    pub(crate) const fn new(text: &'m str, states: u32) -> Self {
        Self {
            automaton: KeptAutomaton::new(text, states),
            cache: KeptWhileItFits::nothing(),
        }
    }

    pub(crate) fn matches(
        &self,
        looked_up: &[u8],
        kept: &KeptForLinks,
        meter: &WorkMeter,
    ) -> Result<bool, LinkCheckError> {
        let automaton = self
            .automaton
            .take_or_compile(compile_text_for_one_search, kept, meter)?;
        let mut cache = if let Some(cache) = self.cache.take(&kept.caches) {
            cache
        } else {
            charge_room_for(self.automaton.states(), meter)?;
            Box::new(MeasuredCache::that_goes_on(&automaton))
        };
        let found = matches_lazily_again(
            &automaton,
            &mut cache,
            &mut HeldSubject(looked_up),
            &SearchedWork::charging(meter),
        )?;
        if self.automaton.keep(automaton, kept) {
            let bytes = cache.bytes_held();
            self.cache.keep(cache, bytes, &kept.caches);
        }
        Ok(found)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const LEAST_UNITS_FOR_A_STATE: u64 = 30;

    fn states_of(text: &str) -> u32 {
        let compiled = compile_text_for_one_search(text).unwrap();
        u32::try_from(compiled.get_nfa().states().len()).unwrap()
    }

    #[test]
    fn every_state_an_address_expression_compiles_to_is_charged() {
        let units_to_compile = |text: &str| {
            let meter = WorkMeter::unlimited();
            ExpressionWithoutATable::new(text, states_of(text))
                .matches(b"", &KeptForLinks::new(), &meter)
                .unwrap();
            meter.spent()
        };
        let (fewer, more) = (
            units_to_compile("(abcd){100}"),
            units_to_compile("(abcd){200}"),
        );
        assert!(
            more >= fewer + 4 * 100 * LEAST_UNITS_FOR_A_STATE,
            "{fewer} units, and {more} for 400 states more"
        );
    }

    #[test]
    fn an_address_like_one_looked_up_before_costs_less_to_look_up() {
        let text = format!("[ab]*a[ab]{{12}}bank{}", "[ab]".repeat(8));
        let expression = ExpressionWithoutATable::new(&text, states_of(&text));
        let kept = KeptForLinks::new();
        let address = b"abbaabab".repeat(100);
        let looked_up = || {
            let meter = WorkMeter::unlimited();
            assert!(!expression.matches(&address, &kept, &meter).unwrap());
            meter.spent()
        };
        let (first, again) = (looked_up(), looked_up());
        assert!(
            2 * again < first,
            "{again} units after {first} units for the same address"
        );
        for _ in 0..200 {
            assert_eq!(looked_up(), again);
        }
    }

    #[test]
    fn the_room_for_a_search_is_charged_again_when_it_was_not_kept() {
        let text = "x(abcd){2000}";
        let expression = ExpressionWithoutATable::new(text, states_of(text));
        let looked_up = |kept: &KeptForLinks| {
            let meter = WorkMeter::unlimited();
            assert!(!expression.matches(b"", kept, &meter).unwrap());
            meter.spent()
        };
        let without_room_for_caches = KeptForLinks {
            caches: Room { left: Cell::new(0) },
            ..KeptForLinks::new()
        };
        looked_up(&without_room_for_caches);
        let made_again = looked_up(&without_room_for_caches);
        let room = WorkMeter::unlimited();
        charge_room_for(states_of(text), &room).unwrap();
        assert!(
            made_again >= room.spent(),
            "{made_again} units, and {} for the room alone",
            room.spent()
        );
    }
}
