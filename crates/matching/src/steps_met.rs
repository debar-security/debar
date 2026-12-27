use std::hash::{Hash as _, Hasher};

use regex_automata::hybrid::LazyStateID;

const FEWEST_PLACES: usize = 64;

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
        self.0 = (self.0.rotate_left(5) ^ number).wrapping_mul(0x9e37_79b1);
    }

    #[inline]
    fn finish(&self) -> u64 {
        u64::from(self.0 ^ self.0 >> 15)
    }
}

#[derive(Clone, Copy)]
struct StateLeft {
    state: LazyStateID,
    first_step: usize,
}

pub(crate) struct StepsMet {
    places: Vec<Option<StateLeft>>,
    states: usize,
    steps: Vec<Option<LazyStateID>>,
    classes: usize,
}

impl StepsMet {
    pub(crate) const fn of_classes(classes: usize) -> Self {
        Self {
            places: Vec::new(),
            states: 0,
            steps: Vec::new(),
            classes,
        }
    }

    pub(crate) const fn bytes_held(&self) -> usize {
        let places = self
            .places
            .capacity()
            .saturating_mul(size_of::<Option<StateLeft>>());
        let steps = self
            .steps
            .capacity()
            .saturating_mul(size_of::<Option<LazyStateID>>());
        places.saturating_add(steps)
    }

    pub(crate) fn clear(&mut self) {
        self.places.clear();
        self.states = 0;
        self.steps.clear();
    }

    #[inline]
    pub(crate) fn after(&self, from: LazyStateID, class: usize) -> Option<LazyStateID> {
        let left = self.places.get(self.place_of(from)?)?.as_ref()?;
        *self.steps.get(left.first_step.saturating_add(class))?
    }

    pub(crate) fn meet(&mut self, from: LazyStateID, class: usize, to: LazyStateID) {
        if let Some(step) = self
            .first_step_of(from)
            .and_then(|first| self.steps.get_mut(first.saturating_add(class)))
        {
            *step = Some(to);
        }
    }

    fn first_step_of(&mut self, state: LazyStateID) -> Option<usize> {
        if self.states.saturating_mul(2) >= self.places.len() {
            self.grow();
        }
        let place = self.place_of(state)?;
        let place = self.places.get_mut(place)?;
        if let Some(left) = place {
            return Some(left.first_step);
        }
        let first_step = self.steps.len();
        *place = Some(StateLeft { state, first_step });
        self.states = self.states.saturating_add(1);
        self.steps
            .resize(first_step.saturating_add(self.classes), None);
        Some(first_step)
    }

    fn grow(&mut self) {
        let places = self.places.len().saturating_mul(2).max(FEWEST_PLACES);
        let left = std::mem::replace(&mut self.places, vec![None; places]);
        for one in left.into_iter().flatten() {
            let place = self.place_of(one.state);
            if let Some(place) = place.and_then(|place| self.places.get_mut(place)) {
                *place = Some(one);
            }
        }
    }

    #[inline]
    fn place_of(&self, state: LazyStateID) -> Option<usize> {
        let last = self.places.len().checked_sub(1)?;
        let mut number = NumberOf::default();
        state.hash(&mut number);
        let mut place = usize::try_from(number.finish()).unwrap_or(0) & last;
        loop {
            match self.places.get(place)? {
                Some(left) if left.state != state => {
                    place = place.wrapping_add(1) & last;
                }
                Some(_) | None => return Some(place),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use regex_automata::Input;
    use regex_automata::hybrid::dfa::DFA;

    use super::StepsMet;

    #[test]
    fn every_step_met_is_told_from_every_other_and_forgotten_once_cleared() {
        let automaton = DFA::new("[a-m][a-z]{0,9}[0-9]").unwrap();
        let mut cache = automaton.create_cache();
        let mut states = vec![
            automaton
                .start_state_forward(&mut cache, &Input::new(""))
                .unwrap(),
        ];
        for byte in b"abzcnnqpaaaaaaaaaaaabbbbb!!!!!zz" {
            let last = *states.last().unwrap();
            states.push(automaton.next_state(&mut cache, last, *byte).unwrap());
        }
        states.sort_unstable();
        states.dedup();
        assert!(states.len() > 8);
        let mut met = StepsMet::of_classes(130);
        let steps = || {
            states
                .iter()
                .enumerate()
                .flat_map(|(number, from)| (0..130).map(move |class| (number, *from, class)))
        };
        let taken = |number: usize, class: usize| {
            ((number * 7 + class * 3) % 5 < 2).then(|| states[(number + class) % states.len()])
        };
        for (number, from, class) in steps() {
            assert_eq!(met.after(from, class), None);
            if let Some(to) = taken(number, class) {
                met.meet(from, class, to);
            }
        }

        for (number, from, class) in steps() {
            assert_eq!(met.after(from, class), taken(number, class));
        }

        met.clear();
        assert_eq!(met.after(states[0], 0), None);
        met.meet(states[0], 0, states[1]);
        assert_eq!(met.after(states[0], 0), Some(states[1]));
        assert_eq!(met.after(states[1], 0), None);
    }
}
