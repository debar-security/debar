use crate::held_bytes::{BoundedMemory, GrowingRoom};

pub struct MemoryHeld {
    room: GrowingRoom,
}

impl MemoryHeld {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            room: memory.growing_room(),
        }
    }

    #[must_use]
    pub fn is_now(&mut self, bytes: usize) -> bool {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        match bytes.checked_sub(self.room.charged()) {
            Some(0) => true,
            Some(more) => self.room.grown_by(more),
            None => {
                self.room.shrunk_to(bytes);
                true
            }
        }
    }
}

pub const fn bytes_of<T>(capacity: usize) -> usize {
    capacity.saturating_mul(size_of::<T>())
}

pub fn half_of(memory: &BoundedMemory) -> BoundedMemory {
    memory.most().map_or_else(
        || memory.clone(),
        |most| BoundedMemory::sharing(memory.counts(), most / 2),
    )
}

#[cfg(test)]
mod tests {
    use super::{MemoryHeld, half_of};
    use crate::held_bytes::BoundedMemory;

    #[test]
    fn what_is_held_is_charged_as_it_grows_and_shrinks_and_given_back_at_the_end() {
        let memory = BoundedMemory::bounded_by(Some(100));
        let mut held = MemoryHeld::within(&memory);

        assert!(held.is_now(60));
        assert!(held.is_now(100));
        assert!(!held.is_now(101), "past the bound");
        assert_eq!(memory.held(), 100, "a refusal charges nothing");
        assert!(held.is_now(10));
        assert_eq!(memory.held(), 10);

        drop(held);
        assert_eq!(memory.held(), 0);
    }

    #[test]
    fn half_of_a_memory_leaves_the_other_half_to_what_else_is_held_in_it() {
        let memory = BoundedMemory::bounded_by(Some(100));
        let half = half_of(&memory);

        let first = half.room_for(50);

        assert!(first.is_some());
        assert!(half.room_for(1).is_none());
        assert!(memory.room_for(50).is_some());
        assert!(
            half_of(&BoundedMemory::bounded_by(None))
                .room_for(1 << 40)
                .is_some()
        );
    }
}
