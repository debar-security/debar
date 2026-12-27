use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::mail::message::MOST_HEADER_BYTES;

const TIMES_A_HEADER_IS_HELD_WHILE_IT_IS_READ: usize = 8;

pub struct RoomForAHeader(GrowingRoom);

impl RoomForAHeader {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self(memory.growing_room())
    }

    #[must_use]
    pub fn holds(&mut self, header_bytes: usize) -> bool {
        let asked_for = header_bytes
            .saturating_sub(MOST_HEADER_BYTES)
            .saturating_mul(TIMES_A_HEADER_IS_HELD_WHILE_IT_IS_READ);
        let more = u64::try_from(asked_for)
            .unwrap_or(u64::MAX)
            .saturating_sub(self.0.charged());
        more == 0 || self.0.grown_by(more)
    }
}
