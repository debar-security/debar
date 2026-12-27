use std::collections::BTreeMap;

use super::lent_regions::Loan;
use crate::program_buffers::ProgramBuffer;

type RoomAndBuffer = (u32, u32);

#[derive(Debug, Clone, Copy)]
pub struct RoomTaken {
    pub buffer: ProgramBuffer,
    pub room: u32,
}

const NODE_ROOM_FOR_AN_ENTRY: usize = 3;

#[derive(Default)]
pub struct DoneBuffers {
    by_room: BTreeMap<RoomAndBuffer, Option<Loan>>,
}

impl DoneBuffers {
    pub const STATE_BYTES: u64 = 48;

    pub fn leave(&mut self, taken: RoomTaken, loan: Option<Loan>) {
        self.by_room.insert((taken.room, taken.buffer.0), loan);
    }

    pub fn take(&mut self, length: u32) -> Option<(RoomTaken, Option<Loan>)> {
        let (key, loan) = self
            .by_room
            .range((length, 0)..)
            .next()
            .map(|(key, loan)| (*key, *loan))?;
        self.by_room.remove(&key);
        let taken = RoomTaken {
            buffer: ProgramBuffer(key.1),
            room: key.0,
        };
        Some((taken, loan))
    }
}

const _: () = assert!(
    NODE_ROOM_FOR_AN_ENTRY * (size_of::<RoomAndBuffer>() + size_of::<Option<Loan>>()) <= 48
);
