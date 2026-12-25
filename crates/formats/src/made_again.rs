use std::cell::RefCell;

use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::object::Regenerable;

const BYTES_BETWEEN_PLACES: u64 = 64 * 1024;
const BYTES_BETWEEN_PLACES_FOR_EACH_BYTE_A_PLACE_HOLDS: u64 = 16;
const SHARE_OF_THE_ROOM_PLACES_KEEP_TO: u64 = 4;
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

struct Noted<P> {
    place: P,
    bytes_held: u64,
}

pub struct Places<P> {
    noted: Vec<Noted<P>>,
    noted_at: u64,
    apart: u64,
    room: GrowingRoom,
    most_bytes_held: Option<u64>,
}

impl<P> Places<P> {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            noted: Vec::new(),
            noted_at: 0,
            apart: BYTES_BETWEEN_PLACES,
            room: memory.growing_room(),
            most_bytes_held: memory
                .most()
                .map(|most| most / SHARE_OF_THE_ROOM_PLACES_KEEP_TO),
        }
    }

    pub fn wants_one_at(&self, at: u64, bytes_held: u64) -> bool {
        let apart = self
            .apart
            .max(bytes_held.saturating_mul(BYTES_BETWEEN_PLACES_FOR_EACH_BYTE_A_PLACE_HOLDS));
        self.noted.is_empty() || at >= self.noted_at.saturating_add(apart)
    }

    pub fn the_first_fits(&mut self, at: u64, place: P, bytes_held: u64) -> bool {
        self.noted_at = at;
        if self.noted.is_empty() {
            return self.noted_within_the_room(place, bytes_held).is_ok();
        }
        let mut waiting = place;
        while let Err(refused) = self.noted_within_its_share(waiting, bytes_held) {
            if self.noted.len() == 1 {
                self.apart = self.apart.saturating_mul(2);
                return true;
            }
            waiting = refused;
            self.keep_every_other_place();
        }
        true
    }

    fn noted_within_its_share(&mut self, place: P, bytes_held: u64) -> Result<(), P> {
        let with_it = self
            .room
            .charged()
            .saturating_add(self.bytes_added_by(bytes_held));
        if self.most_bytes_held.is_some_and(|most| with_it > most) {
            return Err(place);
        }
        self.noted_within_the_room(place, bytes_held)
    }

    fn noted_within_the_room(&mut self, place: P, bytes_held: u64) -> Result<(), P> {
        if !self.room.grown_by(self.bytes_added_by(bytes_held)) {
            return Err(place);
        }
        self.noted.reserve_exact(self.slots_added());
        self.noted.push(Noted { place, bytes_held });
        Ok(())
    }

    fn slots_added(&self) -> usize {
        if self.noted.len() == self.noted.capacity() {
            (self.noted.len() / 4).max(1)
        } else {
            0
        }
    }

    fn bytes_added_by(&self, bytes_held: u64) -> u64 {
        bytes_held.saturating_add(bytes_of_slots::<P>(self.slots_added()))
    }

    fn keep_every_other_place(&mut self) {
        let mut kept = false;
        self.noted.retain(|_| {
            kept = !kept;
            kept
        });
        self.noted.shrink_to_fit();
        self.apart = self.apart.saturating_mul(2);
        self.room.shrunk_to(
            self.noted
                .iter()
                .fold(bytes_of_slots::<P>(self.noted.capacity()), |held, noted| {
                    held.saturating_add(noted.bytes_held)
                }),
        );
    }

    pub fn latest_first(&mut self) -> impl Iterator<Item = &mut P> {
        self.noted.iter_mut().rev().map(|noted| &mut noted.place)
    }

    #[cfg(test)]
    pub const fn count(&self) -> usize {
        self.noted.len()
    }

    pub fn place(&self, index: usize) -> Option<&P> {
        self.noted.get(index).map(|noted| &noted.place)
    }

    pub fn last_made_up_to(&self, offset: u64, made_before: impl Fn(&P) -> u64) -> Option<usize> {
        self.noted
            .partition_point(|noted| made_before(&noted.place) <= offset)
            .checked_sub(1)
    }
}

fn bytes_of_slots<P>(slots: usize) -> u64 {
    as_length(slots.saturating_mul(size_of::<Noted<P>>()))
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

    #[test]
    fn places_keep_to_their_share_by_lying_further_apart_and_only_the_first_must_fit() {
        const MOST: u64 = 64 * 1024;
        const BYTES_HELD: u64 = 100;
        for noted_places in [1u64, 2, 50, 5000] {
            let memory = BoundedMemory::bounded_by(Some(MOST));
            let mut places = Places::within(&memory);
            let mut noted = 0;
            let mut at = 0u64;
            while noted < noted_places {
                if places.wants_one_at(at, BYTES_HELD) {
                    assert!(places.the_first_fits(at, at, BYTES_HELD));
                }
                noted += 1;
                at += BYTES_BETWEEN_PLACES;
                assert!(memory.held() <= MOST / SHARE_OF_THE_ROOM_PLACES_KEEP_TO);
            }
            assert_eq!(places.place(0), Some(&0));
            for offset in [0, at / 3, at / 2, at] {
                let nearest = places.last_made_up_to(offset, |place| *place).unwrap();
                let nearest = *places.place(nearest).unwrap();
                assert!(nearest <= offset);
                assert!(offset - nearest <= 3 * BYTES_BETWEEN_PLACES.max(at / 40));
            }
            drop(places);
            assert_eq!(memory.held(), 0);
        }
        let memory = BoundedMemory::bounded_by(Some(BYTES_HELD));
        assert!(!Places::within(&memory).the_first_fits(0, 0u64, BYTES_HELD));
        assert_eq!(memory.held(), 0);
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
