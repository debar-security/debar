use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BYTES_SEARCHED_AT_FIRST: u64 = 64;
const BYTES_SEARCHED_AT_ONCE: u64 = 4096;

pub struct Search {
    width: usize,
    is_sought: fn(&[u8]) -> bool,
    bytes_for_a_unit: u64,
    next_at: u64,
    piece: Vec<u8>,
    piece_at: u64,
    read_next: u64,
}

impl Search {
    pub const fn of(width: usize, is_sought: fn(&[u8]) -> bool, bytes_for_a_unit: u64) -> Self {
        Self {
            width,
            is_sought,
            bytes_for_a_unit,
            next_at: 0,
            piece: Vec::new(),
            piece_at: 0,
            read_next: BYTES_SEARCHED_AT_FIRST,
        }
    }

    pub fn go_on_from(&mut self, at: u64) {
        let held_up_to = self
            .piece_at
            .saturating_add(u64::try_from(self.piece.len()).unwrap_or(0));
        if at >= held_up_to {
            self.piece.clear();
            self.piece_at = at;
            self.read_next = BYTES_SEARCHED_AT_FIRST;
        }
        self.next_at = at;
    }

    pub fn next_in(&mut self, archive: &Object<'_>) -> Result<Option<u64>, InputError> {
        loop {
            let from =
                usize::try_from(self.next_at.saturating_sub(self.piece_at)).unwrap_or(usize::MAX);
            let found = self
                .piece
                .get(from..)
                .unwrap_or_default()
                .windows(self.width)
                .position(self.is_sought)
                .and_then(|place| u64::try_from(place).ok());
            if let Some(place) = found {
                let found_at = self.next_at.saturating_add(place);
                self.next_at = found_at.saturating_add(1);
                return Ok(Some(found_at));
            }
            let held = u64::try_from(self.piece.len()).unwrap_or(0);
            if held > 0 {
                let kept = u64::try_from(self.width).unwrap_or(0).saturating_sub(1);
                self.next_at = self
                    .piece_at
                    .saturating_add(held.saturating_sub(kept))
                    .max(self.next_at);
            }
            let left = archive.length().saturating_sub(self.next_at);
            if left < u64::try_from(self.width).unwrap_or(0) {
                return Ok(None);
            }
            let read = left.min(self.read_next);
            self.read_next = self.read_next.saturating_mul(2).min(BYTES_SEARCHED_AT_ONCE);
            archive
                .work()
                .charge_within_the_budget(read.div_ceil(self.bytes_for_a_unit))?;
            self.piece.resize(usize::try_from(read).unwrap_or(0), 0);
            archive.read_at(self.next_at, &mut self.piece)?;
            self.piece_at = self.next_at;
        }
    }
}
