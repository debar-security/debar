use std::cell::Cell;
use std::num::NonZeroU64;
use std::rc::Rc;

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

    pub fn charge(&self, bytes: u64) {
        let now = self.0.now.get().saturating_add(bytes);
        self.0.now.set(now);
        self.0.most.set(self.0.most.get().max(now));
    }

    pub fn release(&self, bytes: u64) {
        self.0.now.set(self.0.now.get().saturating_sub(bytes));
    }
}

#[derive(Debug, Clone, Default)]
pub struct BoundedMemory {
    held: ProducedBytesHeld,
    most: Option<u64>,
}

impl BoundedMemory {
    #[must_use]
    pub fn bounded_by(most: Option<u64>) -> Self {
        Self {
            held: ProducedBytesHeld::default(),
            most,
        }
    }

    #[must_use]
    pub fn sharing(held: &ProducedBytesHeld, most: u64) -> Self {
        Self {
            held: held.clone(),
            most: Some(most),
        }
    }

    #[must_use]
    pub fn up_to_one_part_in(&self, parts: NonZeroU64) -> Self {
        Self {
            held: self.held.clone(),
            most: self.most.map(|most| most / parts),
        }
    }

    #[must_use]
    pub const fn counts(&self) -> &ProducedBytesHeld {
        &self.held
    }

    #[must_use]
    pub const fn most(&self) -> Option<u64> {
        self.most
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

    #[must_use]
    pub fn growing_room(&self) -> GrowingRoom {
        GrowingRoom {
            memory: self.clone(),
            charged: 0,
        }
    }
}

#[derive(Debug)]
pub struct GrowingRoom {
    memory: BoundedMemory,
    charged: u64,
}

impl GrowingRoom {
    #[must_use]
    pub const fn memory(&self) -> &BoundedMemory {
        &self.memory
    }

    #[must_use]
    pub fn grown_by(&mut self, bytes: u64) -> bool {
        let Some(held_with_it) = self.memory.held.bytes().checked_add(bytes) else {
            return false;
        };
        if self.memory.most.is_some_and(|most| held_with_it > most) {
            return false;
        }
        self.memory.held.charge(bytes);
        self.charged = self.charged.saturating_add(bytes);
        true
    }

    pub fn shrunk_to(&mut self, bytes: u64) {
        let given_back = self.charged.saturating_sub(bytes);
        self.memory.held.release(given_back);
        self.charged = self.charged.saturating_sub(given_back);
    }

    #[must_use]
    pub const fn charged(&self) -> u64 {
        self.charged
    }
}

impl Drop for GrowingRoom {
    fn drop(&mut self) {
        self.memory.held.release(self.charged);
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::BoundedMemory;

    #[test]
    fn signature_trust_memory_fits_its_whole_bound_and_refuses_a_sum_it_cannot_count() {
        let memory = BoundedMemory::bounded_by(Some(u64::MAX));

        let whole = memory.room_for(u64::MAX);
        assert!(whole.is_some(), "the whole bound fits");
        assert!(
            memory.room_for(1).is_none(),
            "a byte past a full u64 bound is refused"
        );
        drop(whole);
        assert_eq!(memory.held(), 0);

        let unbounded = BoundedMemory::bounded_by(None);
        let _everything = unbounded.room_for(u64::MAX).unwrap();
        assert!(
            unbounded.room_for(1).is_none(),
            "a sum past u64 is refused even without a bound"
        );
    }
}
