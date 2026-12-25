use std::hash::{Hash as _, Hasher};

use regex_automata::hybrid::LazyStateID;

const FEWEST_PLACES: usize = 64;
const BITS_OF_A_WORD: usize = 64;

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
    first_word: usize,
}

pub(crate) struct StepsMet {
    places: Vec<Option<StateLeft>>,
    states: usize,
    classes_met: Vec<u64>,
    words_of_a_state: usize,
}

impl StepsMet {
    pub(crate) fn of_classes(classes: usize) -> Self {
        Self {
            places: Vec::new(),
            states: 0,
            classes_met: Vec::new(),
            words_of_a_state: classes.div_ceil(BITS_OF_A_WORD),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.places.clear();
        self.states = 0;
        self.classes_met.clear();
    }

    #[inline]
    pub(crate) fn is_met(&self, from: LazyStateID, class: usize) -> bool {
        let (word, bit) = place_in_words(class);
        self.place_of(from)
            .and_then(|place| self.places.get(place)?.as_ref())
            .and_then(|left| self.classes_met.get(left.first_word.saturating_add(word)))
            .is_some_and(|met| met & bit != 0)
    }

    pub(crate) fn meet(&mut self, from: LazyStateID, class: usize) {
        let (word, bit) = place_in_words(class);
        if let Some(met) = self
            .first_word_of(from)
            .and_then(|first| self.classes_met.get_mut(first.saturating_add(word)))
        {
            *met |= bit;
        }
    }

    fn first_word_of(&mut self, state: LazyStateID) -> Option<usize> {
        if self.states.saturating_mul(2) >= self.places.len() {
            self.grow();
        }
        let place = self.place_of(state)?;
        let place = self.places.get_mut(place)?;
        if let Some(left) = place {
            return Some(left.first_word);
        }
        let first_word = self.classes_met.len();
        *place = Some(StateLeft { state, first_word });
        self.states = self.states.saturating_add(1);
        self.classes_met
            .resize(first_word.saturating_add(self.words_of_a_state), 0);
        Some(first_word)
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

const fn place_in_words(class: usize) -> (usize, u64) {
    (class / BITS_OF_A_WORD, 1 << (class % BITS_OF_A_WORD))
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
        let is_taken = |number: usize, class: usize| (number * 7 + class * 3) % 5 < 2;
        for (number, from, class) in steps() {
            assert!(!met.is_met(from, class));
            if is_taken(number, class) {
                met.meet(from, class);
            }
        }

        for (number, from, class) in steps() {
            assert_eq!(met.is_met(from, class), is_taken(number, class));
        }

        met.clear();
        assert!(!met.is_met(states[0], 0));
        met.meet(states[0], 0);
        assert!(met.is_met(states[0], 0));
        assert!(!met.is_met(states[1], 0));
    }
}
