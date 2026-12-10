use std::cell::Cell;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProducedBytesHeld(Rc<HeldCounts>);

#[derive(Debug, Default, PartialEq, Eq)]
struct HeldCounts {
    now: Cell<u64>,
    most: Cell<u64>,
}

impl ProducedBytesHeld {
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.now.get()
    }

    #[must_use]
    pub fn most_bytes(&self) -> u64 {
        self.0.most.get()
    }

    fn charge(&self, bytes: u64) {
        let now = self.0.now.get().saturating_add(bytes);
        self.0.now.set(now);
        self.0.most.set(self.0.most.get().max(now));
    }

    fn release(&self, bytes: u64) {
        self.0.now.set(self.0.now.get().saturating_sub(bytes));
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
    use super::{HeldBytes, ProducedBytesHeld};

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
}
