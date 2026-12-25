use std::cell::RefCell;

use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::object::Regenerable;

const BYTES_BETWEEN_PLACES: u64 = 64 * 1024;
const BYTES_BETWEEN_PLACES_FOR_EACH_BYTE_A_PLACE_HOLDS: u64 = 16;
const MADE_BYTES_KEPT_BEHIND_A_READ: usize = 64 * 1024;
const MADE_BYTES_COPIED_AS_THEY_GROW: usize = 8 * MADE_BYTES_KEPT_BEHIND_A_READ;

pub trait Making {
    fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Start {
    pub place: usize,
    pub made_before_it: u64,
}

pub trait MadeFromPlaces {
    type Making: Making;

    fn length(&self) -> u64;

    fn start_for(&self, offset: u64) -> Option<Start>;

    fn making_from(&self, place: usize) -> Option<Self::Making>;

    fn most_state_bytes(&self) -> u64;
}

pub struct Places<P> {
    noted: Vec<P>,
    noted_at: u64,
    room: GrowingRoom,
}

impl<P> Places<P> {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            noted: Vec::new(),
            noted_at: 0,
            room: memory.growing_room(),
        }
    }

    pub fn wants_one_at(&self, at: u64, bytes_held: u64) -> bool {
        let apart = BYTES_BETWEEN_PLACES
            .max(bytes_held.saturating_mul(BYTES_BETWEEN_PLACES_FOR_EACH_BYTE_A_PLACE_HOLDS));
        self.noted.is_empty() || at >= self.noted_at.saturating_add(apart)
    }

    pub fn fits(&mut self, at: u64, place: P, bytes_held: u64) -> bool {
        let slots_added = if self.noted.len() == self.noted.capacity() {
            self.noted.len().max(1)
        } else {
            0
        };
        let slots = as_length(slots_added.saturating_mul(size_of::<P>()));
        if !self.room.grown_by(bytes_held.saturating_add(slots)) {
            return false;
        }
        self.noted.reserve_exact(slots_added);
        self.noted.push(place);
        self.noted_at = at;
        true
    }

    pub fn noted_from(&mut self, index: usize) -> &mut [P] {
        self.noted.get_mut(index..).unwrap_or_default()
    }

    pub const fn count(&self) -> usize {
        self.noted.len()
    }

    pub fn place(&self, index: usize) -> Option<&P> {
        self.noted.get(index)
    }

    pub fn last_made_up_to(&self, offset: u64, made_before: impl Fn(&P) -> u64) -> Option<usize> {
        self.noted
            .partition_point(|place| made_before(place) <= offset)
            .checked_sub(1)
    }
}

struct Reading<M> {
    making: M,
    made: Vec<u8>,
    made_from: u64,
    last_piece: usize,
}

impl<M: Making> Reading<M> {
    fn made_up_to(&self) -> u64 {
        self.made_from.saturating_add(as_length(self.made.len()))
    }

    fn make_more(&mut self) -> Result<bool, InputError> {
        let let_go = self
            .made
            .len()
            .saturating_sub(MADE_BYTES_KEPT_BEHIND_A_READ)
            .min(self.last_piece);
        if let_go >= MADE_BYTES_KEPT_BEHIND_A_READ {
            self.made.drain(..let_go);
            self.made.shrink_to(2 * MADE_BYTES_KEPT_BEHIND_A_READ);
            self.made_from = self.made_from.saturating_add(as_length(let_go));
        }
        self.last_piece = self.made.len();
        self.making.next_piece(&mut self.made)
    }

    fn copied(&self, offset: u64, into: &mut [u8]) -> usize {
        let ahead = offset
            .checked_sub(self.made_from)
            .and_then(|skipped| usize::try_from(skipped).ok())
            .and_then(|skipped| self.made.get(skipped..))
            .unwrap_or_default();
        let copied = ahead.len().min(into.len());
        if let (Some(to), Some(from)) = (into.get_mut(..copied), ahead.get(..copied)) {
            to.copy_from_slice(from);
        }
        copied
    }
}

pub struct MadeAgain<F: MadeFromPlaces> {
    form: F,
    reading: RefCell<Option<Reading<F::Making>>>,
}

impl<F: MadeFromPlaces> MadeAgain<F> {
    pub const fn new(form: F) -> Self {
        Self {
            form,
            reading: RefCell::new(None),
        }
    }

    fn reading_for(
        &self,
        offset: u64,
        last: Option<Reading<F::Making>>,
    ) -> Option<Reading<F::Making>> {
        let start = self.form.start_for(offset)?;
        if let Some(last) = last
            && last.made_from <= offset
            && start.made_before_it <= last.made_up_to()
        {
            return Some(last);
        }
        Some(Reading {
            making: self.form.making_from(start.place)?,
            made: Vec::new(),
            made_from: start.made_before_it,
            last_piece: 0,
        })
    }
}

impl<F: MadeFromPlaces> ObjectBytes for MadeAgain<F> {
    fn length(&self) -> u64 {
        self.form.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let length = self.form.length();
        let beyond = InputError::BeyondTheEnd {
            offset,
            wanted: as_length(into.len()),
            length,
        };
        if offset
            .checked_add(as_length(into.len()))
            .is_none_or(|end| end > length)
        {
            return Err(beyond);
        }
        if into.is_empty() {
            return Ok(());
        }
        let last = self.reading.borrow_mut().take();
        let Some(mut reading) = self.reading_for(offset, last) else {
            return Err(beyond);
        };
        let mut rest = into;
        let mut offset = offset;
        loop {
            let copied = reading.copied(offset, rest);
            rest = rest.get_mut(copied..).unwrap_or_default();
            offset = offset.saturating_add(as_length(copied));
            if rest.is_empty() {
                break;
            }
            if !reading.make_more()? {
                return Err(InputError::ChangedWhileScanned(
                    FileChange::ProducedAgainAtAnotherLength {
                        measured: length,
                        produced_again: reading.made_up_to(),
                    },
                ));
            }
        }
        *self.reading.borrow_mut() = Some(reading);
        Ok(())
    }

    fn start_over(&self) {
        self.reading.borrow_mut().take();
    }
}

impl<F: MadeFromPlaces> Regenerable for MadeAgain<F> {
    fn release_reading_state(&self) {
        self.reading.borrow_mut().take();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        as_length(MADE_BYTES_COPIED_AS_THEY_GROW).saturating_add(self.form.most_state_bytes())
    }
}

fn as_length(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const PIECE: usize = 1000;
    const PIECES: usize = 1000;

    struct Counting;

    struct CountingFrom(usize);

    impl MadeFromPlaces for Counting {
        type Making = CountingFrom;

        fn length(&self) -> u64 {
            as_length(PIECE * PIECES)
        }

        fn start_for(&self, _offset: u64) -> Option<Start> {
            Some(Start {
                place: 0,
                made_before_it: 0,
            })
        }

        fn making_from(&self, place: usize) -> Option<CountingFrom> {
            Some(CountingFrom(place))
        }

        fn most_state_bytes(&self) -> u64 {
            0
        }
    }

    impl Making for CountingFrom {
        fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            into.extend_from_slice(&[u8::try_from(self.0 % 251).unwrap(); PIECE]);
            self.0 = self.0.saturating_add(1);
            Ok(self.0 <= PIECES)
        }
    }

    fn made_bytes_held(form: &MadeAgain<Counting>) -> usize {
        form.reading
            .borrow()
            .as_ref()
            .map_or(0, |reading| reading.made.capacity())
    }

    #[test]
    fn a_reading_keeps_a_window_of_what_it_made_and_nothing_once_released() {
        let form = MadeAgain::new(Counting);
        for piece in 0..PIECES {
            let mut bytes = vec![0; PIECE];
            form.read_at(as_length(piece * PIECE), &mut bytes).unwrap();
            assert!(bytes.iter().all(|&byte| usize::from(byte) == piece % 251));
            assert!(
                made_bytes_held(&form) <= MADE_BYTES_COPIED_AS_THEY_GROW,
                "{}",
                made_bytes_held(&form)
            );
        }
        assert!(made_bytes_held(&form) > 0);
        form.release_reading_state();
        assert_eq!(made_bytes_held(&form), 0);
    }
}
