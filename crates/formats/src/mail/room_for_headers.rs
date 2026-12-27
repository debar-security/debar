use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::mail::headers::PartHeaders;
use crate::mail::message::MOST_HEADER_BYTES;

const TIMES_A_HEADER_IS_HELD_WHILE_IT_IS_READ: usize = 10;
const KEPT_OF_A_PART_WITHOUT_ROOM_ASKED_FOR: usize = 1024;

#[derive(Debug)]
pub struct RoomForHeaders {
    room: GrowingRoom,
    kept: u64,
}

impl RoomForHeaders {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            room: memory.growing_room(),
            kept: 0,
        }
    }

    #[must_use]
    pub fn holds_while_read(&mut self, header_bytes: usize) -> bool {
        let read = header_bytes
            .saturating_sub(MOST_HEADER_BYTES)
            .saturating_mul(TIMES_A_HEADER_IS_HELD_WHILE_IT_IS_READ);
        self.reaches(self.kept.saturating_add(widened(read)))
    }

    #[must_use]
    pub fn keeps(&mut self, headers: &PartHeaders) -> bool {
        self.kept = widened(
            headers
                .bytes_kept()
                .saturating_sub(KEPT_OF_A_PART_WITHOUT_ROOM_ASKED_FOR),
        );
        self.room.shrunk_to(self.kept);
        self.reaches(self.kept)
    }

    pub const fn missing(&self) -> u64 {
        self.kept.saturating_sub(self.room.charged())
    }

    fn reaches(&mut self, bytes: u64) -> bool {
        let more = bytes.saturating_sub(self.room.charged());
        more == 0 || self.room.grown_by(more)
    }
}

fn widened(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
