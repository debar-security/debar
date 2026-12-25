use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::kept_output::KeptOutput;
use crate::module::ModuleError;
use crate::object::Object;

const PIECE_BYTES: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    IsLeft,
    IsUsedUp,
}

pub struct DecodedOutput {
    kept: KeptOutput,
    crc: Crc,
    room: u64,
    wanted: u64,
}

impl DecodedOutput {
    pub fn within(room: u64, kept: KeptOutput) -> Self {
        Self {
            kept,
            crc: Crc::new(),
            room,
            wanted: 0,
        }
    }

    pub fn take(&mut self, member: &Object<'_>, bytes: &[u8]) -> Result<Room, ModuleError> {
        member
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, bytes.length())?;
        self.wanted = self.wanted.saturating_add(bytes.length());
        let left = self.room.saturating_sub(self.kept.length());
        let fitting = usize::try_from(left).unwrap_or(usize::MAX);
        let kept = bytes.get(..fitting).unwrap_or(bytes);
        self.crc.update(kept);
        self.kept.write(kept)?;
        Ok(
            if kept.len() < bytes.len() || self.kept.refused().is_some() {
                Room::IsUsedUp
            } else {
                Room::IsLeft
            },
        )
    }

    pub const fn wanted(&self) -> u64 {
        self.wanted
    }

    pub fn gives(&self, length: u64, crc: u32) -> bool {
        self.wanted == length && self.kept.length() == length && self.crc.sum() == crc
    }

    pub fn into_kept(self) -> KeptOutput {
        self.kept
    }
}

pub fn next_piece(packed: &Object<'_>, at: u64, piece: &mut Vec<u8>) -> Result<(), InputError> {
    let length = packed.length().saturating_sub(at).min(PIECE_BYTES);
    piece.resize(usize::try_from(length).unwrap_or(0), 0);
    packed.read_at(at, piece)
}
