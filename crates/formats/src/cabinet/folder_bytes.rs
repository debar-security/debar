use debar_platform::input::InputError;

use crate::cabinet::data_blocks::{DataBlocks, Piece, joined};
use crate::object::Object;

const STORED_RUN_BYTES: u64 = 4096;

pub struct StoredFolder {
    blocks: DataBlocks,
    at: u64,
    run: Vec<Piece>,
}

impl StoredFolder {
    pub const fn new(blocks: DataBlocks) -> Self {
        Self {
            blocks,
            at: 0,
            run: Vec::new(),
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub const fn read_up_to(&self) -> u64 {
        self.blocks.read_up_to()
    }

    pub fn copied(
        &mut self,
        cabinet: &Object<'_>,
        count: u64,
        mut kept: Option<&mut Vec<Piece>>,
    ) -> Result<bool, InputError> {
        let mut left = count;
        while left > 0 {
            let whole_runs_unread = left
                .min(self.blocks.unread_in_the_block())
                .checked_div(STORED_RUN_BYTES)
                .and_then(|runs| runs.checked_mul(STORED_RUN_BYTES))
                .unwrap_or(0);
            let run = if whole_runs_unread == 0 {
                left.min(STORED_RUN_BYTES)
            } else {
                whole_runs_unread
            };
            self.run.clear();
            if !self.blocks.read(cabinet, run, &mut self.run)? {
                return Ok(false);
            }
            if self.run.iter().map(|piece| piece.length).sum::<u64>() != run {
                return Ok(false);
            }
            if let Some(kept) = kept.as_deref_mut() {
                for piece in &self.run {
                    joined(kept, *piece);
                }
            }
            self.at = self.at.saturating_add(run);
            left = left.saturating_sub(run);
        }
        Ok(true)
    }
}

pub fn cut_to(pieces: &mut Vec<Piece>, most: u64) {
    let mut left = most;
    pieces.retain_mut(|piece| {
        if left == 0 {
            return false;
        }
        piece.length = piece.length.min(left);
        left = left.saturating_sub(piece.length);
        true
    });
}
