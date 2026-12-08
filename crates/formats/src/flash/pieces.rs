use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

pub const PIECE_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterThePiece {
    More,
    Ended,
    Damaged { at: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub length: usize,
    pub after: AfterThePiece,
}

impl Piece {
    pub const fn ended() -> Self {
        Self {
            length: 0,
            after: AfterThePiece::Ended,
        }
    }
}

pub struct FedInput<'o> {
    object: Object<'o>,
    next_read_at: u64,
    held: Vec<u8>,
    used: usize,
}

impl<'o> FedInput<'o> {
    pub const fn from(object: Object<'o>, offset: u64) -> Self {
        Self {
            object,
            next_read_at: offset,
            held: Vec::new(),
            used: 0,
        }
    }

    pub fn pending(&mut self) -> Result<&[u8], InputError> {
        if self.used >= self.held.len() {
            self.refill()?;
        }
        Ok(self.held.get(self.used..).unwrap_or_default())
    }

    pub fn consume(&mut self, count: usize) {
        self.used = self.used.saturating_add(count).min(self.held.len());
    }

    pub fn taken(&self) -> u64 {
        let left = u64::try_from(self.held.len().saturating_sub(self.used)).unwrap_or(u64::MAX);
        self.next_read_at.saturating_sub(left)
    }

    fn refill(&mut self) -> Result<(), InputError> {
        let left = self.object.length().saturating_sub(self.next_read_at);
        let take = left.min(u64::try_from(PIECE_BYTES).unwrap_or(u64::MAX));
        self.held.resize(usize::try_from(take).unwrap_or(0), 0);
        self.object.read_at(self.next_read_at, &mut self.held)?;
        self.next_read_at = self.next_read_at.saturating_add(take);
        self.used = 0;
        Ok(())
    }
}
