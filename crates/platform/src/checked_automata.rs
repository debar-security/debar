use std::sync::{Mutex, PoisonError};

use regex_automata::dfa::dense::DFA;

pub type MappedAutomaton<'m> = DFA<&'m [u32]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutomatonRejected;

pub struct CheckedAutomata<'m> {
    mapping: &'m [u8],
    passed: Mutex<Vec<PassedTheCheck>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PassedTheCheck {
    start: usize,
    end: usize,
}

impl<'m> CheckedAutomata<'m> {
    #[must_use]
    pub fn over(mapping: &'m [u8], most_automata: usize) -> Self {
        Self {
            mapping,
            passed: Mutex::new(Vec::with_capacity(most_automata)),
        }
    }

    pub fn automaton(&self, bytes: &'m [u8]) -> Result<MappedAutomaton<'m>, AutomatonRejected> {
        let (start, end) = self.place_of(bytes).ok_or(AutomatonRejected)?;
        let mut passed = self.passed.lock().unwrap_or_else(PoisonError::into_inner);
        match passed.binary_search(&PassedTheCheck { start, end }) {
            Ok(at) => {
                let earlier = passed.get(at).copied().ok_or(AutomatonRejected)?;
                drop(passed);
                self.read_again(earlier)
            }
            Err(at) => {
                let (automaton, check) = self.checked(start, end)?;
                if passed.len() < passed.capacity() {
                    passed.insert(at, check);
                }
                Ok(automaton)
            }
        }
    }

    fn place_of(&self, bytes: &[u8]) -> Option<(usize, usize)> {
        let start = bytes
            .as_ptr()
            .addr()
            .checked_sub(self.mapping.as_ptr().addr())?;
        let end = start.checked_add(bytes.len())?;
        (end <= self.mapping.len()).then_some((start, end))
    }

    fn checked(
        &self,
        start: usize,
        end: usize,
    ) -> Result<(MappedAutomaton<'m>, PassedTheCheck), AutomatonRejected> {
        let bytes = self.mapping.get(start..end).ok_or(AutomatonRejected)?;
        let (automaton, _) = DFA::from_bytes(bytes).map_err(|_| AutomatonRejected)?;
        Ok((automaton, PassedTheCheck { start, end }))
    }

    fn read_again(&self, passed: PassedTheCheck) -> Result<MappedAutomaton<'m>, AutomatonRejected> {
        let bytes = self
            .mapping
            .get(passed.start..passed.end)
            .ok_or(AutomatonRejected)?;
        // SAFETY: a `PassedTheCheck` is made only by `checked`, after `DFA::from_bytes` validated these same bytes (this mapping, this offset, this length) in this process, and the mapping cannot change while it is borrowed for 'm (Constitution §18), so they are still the bytes that passed.
        let read = unsafe { DFA::from_bytes_unchecked(bytes) };
        read.map(|(automaton, _)| automaton)
            .map_err(|_| AutomatonRejected)
    }

    #[cfg(test)]
    fn passed_count(&self) -> usize {
        self.passed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use regex_automata::Input;
    use regex_automata::dfa::Automaton;
    use regex_automata::dfa::dense::DFA;

    use super::{AutomatonRejected, CheckedAutomata};

    const PROBES: [&[u8]; 4] = [b"x123y", b"xy", b"..x9y..", b""];

    fn serialised() -> (Vec<u8>, usize) {
        let built = DFA::new("x[0-9]+y");
        assert!(built.is_ok());
        let Ok(built) = built else {
            return (Vec::new(), 0);
        };
        built.to_bytes_native_endian()
    }

    fn found(automaton: &DFA<&[u32]>) -> Vec<Option<usize>> {
        PROBES
            .iter()
            .map(|probe| {
                automaton
                    .try_search_fwd(&Input::new(probe))
                    .ok()
                    .flatten()
                    .map(|found| found.offset())
            })
            .collect()
    }

    #[test]
    fn an_automaton_read_again_after_its_check_searches_as_the_checked_one() {
        let (mapping, padding) = serialised();
        let automata = CheckedAutomata::over(&mapping, 1);
        let bytes = mapping.get(padding..).unwrap_or_default();

        let first = automata.automaton(bytes);
        let again = automata.automaton(bytes);

        assert_eq!(automata.passed_count(), 1);
        assert!(matches!((&first, &again), (Ok(_), Ok(_))));
        if let (Ok(first), Ok(again)) = (first, again) {
            assert_eq!(found(&again), found(&first));
            assert_eq!(found(&first), vec![Some(5), None, Some(5), None]);
        }
    }

    #[test]
    fn damaged_bytes_never_pass_and_are_checked_again_every_time() {
        let (pristine, padding) = serialised();
        let step = if cfg!(miri) { 97 } else { 1 };
        for at in (padding..pristine.len()).step_by(step) {
            for flip in [0x01_u8, 0x80, 0xff] {
                let mut mapping = pristine.clone();
                if let Some(byte) = mapping.get_mut(at) {
                    *byte ^= flip;
                }
                let automata = CheckedAutomata::over(&mapping, 1);
                let bytes = mapping.get(padding..).unwrap_or_default();

                let first = automata.automaton(bytes);
                let passed = automata.passed_count();
                let again = automata.automaton(bytes);

                let alike = match (&first, &again) {
                    (Err(AutomatonRejected), Err(AutomatonRejected)) => passed == 0,
                    (Ok(first), Ok(again)) => passed == 1 && found(again) == found(first),
                    (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
                };
                assert!(
                    alike,
                    "byte {at} ^ {flip:#x}: {first:?} then {again:?}, {passed} recorded"
                );
            }
        }
    }

    #[test]
    fn bytes_outside_the_mapping_are_rejected_and_never_recorded() {
        let (mapping, padding) = serialised();
        let (elsewhere, elsewhere_padding) = serialised();
        let automata = CheckedAutomata::over(&mapping, 1);

        let outside = automata.automaton(elsewhere.get(elsewhere_padding..).unwrap_or_default());

        assert_eq!(outside.err(), Some(AutomatonRejected));
        assert_eq!(automata.passed_count(), 0);
        assert!(
            automata
                .automaton(mapping.get(padding..).unwrap_or_default())
                .is_ok()
        );
    }

    #[test]
    fn with_no_room_to_record_every_read_is_checked() {
        let (mapping, padding) = serialised();
        let automata = CheckedAutomata::over(&mapping, 0);
        let bytes = mapping.get(padding..).unwrap_or_default();

        assert!(automata.automaton(bytes).is_ok());
        assert!(automata.automaton(bytes).is_ok());
        assert_eq!(automata.passed_count(), 0);
    }
}
