use std::cell::Cell;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, StoreError, write_within};

const MOVED_PIECE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProducedBytesHeld(Rc<Cell<u64>>);

impl ProducedBytesHeld {
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.get()
    }

    fn charge(&self, bytes: u64) {
        self.0.set(self.0.get().saturating_add(bytes));
    }

    fn release(&self, bytes: u64) {
        self.0.set(self.0.get().saturating_sub(bytes));
    }
}

#[derive(Debug, Clone, Default)]
pub struct SignatureTrustMemory {
    held: ProducedBytesHeld,
    most: Option<u64>,
}

impl SignatureTrustMemory {
    #[must_use]
    pub fn bounded_by(most: Option<u64>) -> Self {
        Self {
            held: ProducedBytesHeld::default(),
            most,
        }
    }

    #[must_use]
    pub fn held(&self) -> u64 {
        self.held.bytes()
    }

    #[must_use]
    pub fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        let held_with_it = self.held.bytes().checked_add(bytes)?;
        let fits = self.most.is_none_or(|most| held_with_it <= most);
        fits.then(|| ChargedRoom::charged_to(&self.held, bytes))
    }
}

#[derive(Debug)]
pub struct HeldBytes {
    bytes: Vec<u8>,
    charged: u64,
    held: ProducedBytesHeld,
}

impl HeldBytes {
    pub(crate) fn charged_to(held: &ProducedBytesHeld, mut bytes: Vec<u8>) -> Self {
        bytes.shrink_to_fit();
        let charged = ObjectBytes::length(bytes.as_slice());
        held.charge(charged);
        Self {
            bytes,
            charged,
            held: held.clone(),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    pub(crate) fn moved_into(
        mut self,
        production: &mut dyn Production,
        most_written: u64,
    ) -> Result<(), StoreError> {
        let bytes = std::mem::take(&mut self.bytes);
        for piece in bytes.chunks(MOVED_PIECE_BYTES) {
            write_within(production, piece, most_written)?;
            let moved = ObjectBytes::length(piece).min(self.charged);
            self.held.release(moved);
            self.charged = self.charged.saturating_sub(moved);
        }
        Ok(())
    }
}

impl Drop for HeldBytes {
    fn drop(&mut self) {
        self.held.release(self.charged);
    }
}

#[derive(Debug)]
pub struct ChargedRoom {
    charged: u64,
    held: ProducedBytesHeld,
}

impl ChargedRoom {
    #[must_use]
    pub fn charged_to(held: &ProducedBytesHeld, bytes: u64) -> Self {
        held.charge(bytes);
        Self {
            charged: bytes,
            held: held.clone(),
        }
    }
}

impl Drop for ChargedRoom {
    fn drop(&mut self) {
        self.held.release(self.charged);
    }
}

impl ObjectBytes for HeldBytes {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        Some(self.bytes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::{HeldBytes, ProducedBytesHeld, SignatureTrustMemory};

    #[test]
    fn bytes_held_count_until_they_are_dropped_or_handed_on() {
        let held = ProducedBytesHeld::default();

        let first = HeldBytes::charged_to(&held, vec![0; 10]);
        let second = HeldBytes::charged_to(&held, vec![0; 5]);
        let charged_while_both_live = held.bytes();
        drop(first);
        let charged_after_one_dropped = held.bytes();
        let handed_on = second.into_vec();

        assert_eq!(charged_while_both_live, 15);
        assert_eq!(charged_after_one_dropped, 5);
        assert_eq!(held.bytes(), 0);
        assert_eq!(handed_on.len(), 5);
    }

    #[test]
    fn signature_trust_memory_fits_its_whole_bound_and_refuses_a_sum_it_cannot_count() {
        let memory = SignatureTrustMemory::bounded_by(Some(u64::MAX));

        let whole = memory.room_for(u64::MAX);
        assert!(whole.is_some(), "the whole bound fits");
        assert!(
            memory.room_for(1).is_none(),
            "a byte past a full u64 bound is refused"
        );
        drop(whole);
        assert_eq!(memory.held(), 0);

        let unbounded = SignatureTrustMemory::bounded_by(None);
        let _everything = unbounded.room_for(u64::MAX).unwrap();
        assert!(
            unbounded.room_for(1).is_none(),
            "a sum past u64 is refused even without a bound"
        );
    }
}
