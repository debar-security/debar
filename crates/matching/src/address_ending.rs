use std::cell::OnceCell;

use debar_image::{AutomatonMalformed, compile_text_read_backwards};
use debar_platform::input::InputError;
use regex_automata::Anchored;
use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::DFA;
use regex_automata::util::start;

use crate::link_check::LinkCheckError;
use crate::measured_cache::{MeasuredCache, StateReached};
use crate::work_meter::{ExpressionWork, StepsWalked, Walked, WorkMeter};

const COMPARED_BEFORE_AN_ADDRESS_MAY_END: usize = 32;

pub(crate) struct AddressEnding<'m> {
    text: &'m str,
    states: u32,
    compiled: OnceCell<DFA>,
}

struct ReadBackwards<'c> {
    automaton: &'c DFA,
    cache: MeasuredCache,
    meter: &'c WorkMeter,
}

impl<'m> AddressEnding<'m> {
    pub(crate) const fn new(text: &'m str, states: u32) -> Self {
        Self {
            text,
            states,
            compiled: OnceCell::new(),
        }
    }

    pub(crate) fn is_held_by(
        &self,
        address: &[u8],
        meter: &WorkMeter,
    ) -> Result<bool, LinkCheckError> {
        let mut text = ReadBackwards::through(self.compiled(meter)?, self.states, meter)?;
        for end in (1..=address.len()).rev() {
            let up_to_here = address.get(..end).unwrap_or_default();
            if text.ends(up_to_here)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn compiled(&self, meter: &WorkMeter) -> Result<&DFA, LinkCheckError> {
        if let Some(compiled) = self.compiled.get() {
            return Ok(compiled);
        }
        charge_compiling(self.text, self.states, meter)?;
        let compiled = compile_text_read_backwards(self.text)?;
        Ok(self.compiled.get_or_init(|| compiled))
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
