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
struct Step {
    from: LazyStateID,
    class: u32,
    to: LazyStateID,
}

#[derive(Default)]
pub(crate) struct StepsMet {
    places: Vec<Option<Step>>,
    held: usize,
}

impl StepsMet {
    pub(crate) fn clear(&mut self) {
        self.places.clear();
        self.held = 0;
    }

    #[inline]
    pub(crate) fn after(&self, from: LazyStateID, class: u32) -> Option<LazyStateID> {
        let step = self.places.get(self.place_of(from, class)?)?.as_ref()?;
        Some(step.to)
    }

    pub(crate) fn meet(&mut self, from: LazyStateID, class: u32, to: LazyStateID) {
        if self.held.saturating_mul(2) >= self.places.len() {
            self.grow();
        }
        self.place(Step { from, class, to });
    }

    fn place(&mut self, step: Step) {
        let Some(place) = self
            .place_of(step.from, step.class)
            .and_then(|place| self.places.get_mut(place))
        else {
            return;
        };
        if place.is_none() {
            self.held = self.held.saturating_add(1);
        }
        *place = Some(step);
    }

    fn grow(&mut self) {
        let places = self.places.len().saturating_mul(2).max(FEWEST_PLACES);
        let met = std::mem::replace(&mut self.places, vec![None; places]);
        self.held = 0;
        for step in met.into_iter().flatten() {
            self.place(step);
        }
    }

    #[inline]
    fn place_of(&self, from: LazyStateID, class: u32) -> Option<usize> {
        let last = self.places.len().checked_sub(1)?;
        let mut number = NumberOf::default();
        from.hash(&mut number);
        number.write_u32(class);
        let mut place = usize::try_from(number.finish()).unwrap_or(0) & last;
        loop {
            match self.places.get(place)? {
                Some(step) if step.from != from || step.class != class => {
                    place = place.wrapping_add(1) & last;
                }
                Some(_) | None => return Some(place),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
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
        let mut met = StepsMet::default();
        let steps = || {
            states
                .iter()
                .flat_map(|from| (0..40).map(move |class| (*from, class)))
                .zip(states.iter().cycle())
        };
        for ((from, class), to) in steps() {
            assert_eq!(met.after(from, class), None);
            met.meet(from, class, *to);
        }

        for ((from, class), to) in steps() {
            assert_eq!(met.after(from, class), Some(*to));
        }
        assert_eq!(met.after(states[0], 40), None);

        met.clear();
        assert_eq!(met.after(states[0], 0), None);
        met.meet(states[0], 0, states[1]);
        assert_eq!(met.after(states[0], 0), Some(states[1]));
    }
}
