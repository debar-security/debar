use debar_image::{AutomatonMalformed, compile_text_read_backwards};
use debar_platform::input::InputError;
use regex_automata::Anchored;
use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::DFA;
use regex_automata::util::start;

use crate::kept_for_links::{KeptAutomaton, KeptForLinks};
use crate::link_check::LinkCheckError;
use crate::measured_cache::{MeasuredCache, StateReached};
use crate::work_meter::{ExpressionWork, StepsWalked, Walked, WorkMeter};

const COMPARED_BEFORE_AN_ADDRESS_MAY_END: usize = 32;

pub(crate) struct AddressEnding<'m> {
    automaton: KeptAutomaton<'m>,
}

struct ReadBackwards<'c> {
    automaton: &'c DFA,
    cache: MeasuredCache,
    meter: &'c WorkMeter,
}

impl<'m> AddressEnding<'m> {
    pub(crate) const fn new(text: &'m str, states: u32) -> Self {
        Self {
            automaton: KeptAutomaton::new(text, states),
        }
    }

    pub(crate) fn is_held_by(
        &self,
        address: &[u8],
        kept: &KeptForLinks,
        meter: &WorkMeter,
    ) -> Result<bool, LinkCheckError> {
        let automaton = self
            .automaton
            .take_or_compile(compile_text_read_backwards, kept, meter)?;
        let held = ReadBackwards::through(&automaton, self.automaton.states(), meter)?
            .ends_somewhere_in(address)?;
        self.automaton.keep(automaton, kept);
        Ok(held)
    }
}

pub(crate) fn charge_compiling(
    text: &str,
    states: u32,
    meter: &WorkMeter,
) -> Result<(), InputError> {
    meter.charge_expression_within_the_budget(ExpressionWork::TextParsed { bytes: text.len() })?;
    meter.charge_expression_within_the_budget(ExpressionWork::TextCompiled { states })
}

pub(crate) fn charge_room_for(states: u32, meter: &WorkMeter) -> Result<(), InputError> {
    meter.charge_expression_within_the_budget(ExpressionWork::RoomMadeForStates { states })
}

impl<'c> ReadBackwards<'c> {
    fn through(
        automaton: &'c DFA,
        states: u32,
        meter: &'c WorkMeter,
    ) -> Result<Self, LinkCheckError> {
        charge_room_for(states, meter)?;
        Ok(Self {
            automaton,
            cache: MeasuredCache::that_goes_on(automaton),
            meter,
        })
    }

    fn ends_somewhere_in(&mut self, address: &[u8]) -> Result<bool, LinkCheckError> {
        for end in (1..=address.len()).rev() {
            let up_to_here = address.get(..end).unwrap_or_default();
            if self.ends(up_to_here)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn ends(&mut self, address: &[u8]) -> Result<bool, LinkCheckError> {
        self.meter
            .charge_expression_within_the_budget(ExpressionWork::LazySearchStarted)?;
        let from_the_end = start::Config::new().anchored(Anchored::Yes);
        let started = self.cache.start(self.automaton, &from_the_end);
        let mut state = charged_once_reached(started, self.meter)?;
        let mut compared = 0usize;
        for byte in address.iter().rev() {
            state = self.after(state, *byte)?;
            compared = compared.saturating_add(1);
            if state.is_match() || state.is_dead() {
                break;
            }
        }
        self.meter
            .charge_expression_within_the_budget(ExpressionWork::Walked(Walked::Lazily(
                StepsWalked {
                    stepped: u64::try_from(compared).unwrap_or(u64::MAX),
                    leaps: 0,
                    stops: 1,
                },
            )))?;
        if state.is_match() || state.is_dead() {
            return Ok(state.is_match());
        }
        if compared >= COMPARED_BEFORE_AN_ADDRESS_MAY_END {
            return Ok(true);
        }
        let ended = self.cache.end_of_input(self.automaton, state);
        Ok(charged_once_reached(ended, self.meter)?.is_match())
    }

    fn after(&mut self, state: LazyStateID, byte: u8) -> Result<LazyStateID, LinkCheckError> {
        if let Some(next) = self.cache.known_next(self.automaton, state, byte) {
            return Ok(next);
        }
        let reached = self.cache.next(self.automaton, state, byte);
        charged_once_reached(reached, self.meter)
    }
}

fn charged_once_reached(
    reached: Option<StateReached>,
    meter: &WorkMeter,
) -> Result<LazyStateID, LinkCheckError> {
    let reached = reached.ok_or(AutomatonMalformed)?;
    if let Some(made) = reached.made {
        meter.charge_expression_within_the_budget(ExpressionWork::StateMade(made))?;
    }
    Ok(reached.state)
}
