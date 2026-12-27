use debar_platform::input::InputError;

use crate::cabinet::data_blocks::{DataBlocks, Piece};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::object_windows::ObjectWindows;

const STORED_RUN_BYTES: u64 = 4096;

pub struct StoredFolder {
    blocks: DataBlocks,
    at: u64,
}

pub struct PiecesOfAFile {
    pieces: ChargedList<ObjectWindow>,
    length: u64,
    every_piece_held: bool,
}

struct WholeSoFar {
    pieces: usize,
    length_of_the_last: u64,
    length: u64,
}

impl StoredFolder {
    pub const fn new(blocks: DataBlocks) -> Self {
        Self { blocks, at: 0 }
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
        mut kept: Option<&mut PiecesOfAFile>,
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
            let before = kept.as_deref().map(PiecesOfAFile::so_far);
            let mut read = 0u64;
            let readable = self.blocks.read(cabinet, run, |piece| {
                read = read.saturating_add(piece.length);
                if let Some(kept) = kept.as_deref_mut() {
                    kept.add(piece);
                }
            })?;
            if !readable || read != run {
                if let Some((kept, before)) = kept.zip(before) {
                    kept.back_to(&before);
                }
                return Ok(false);
            }
            self.at = self.at.saturating_add(run);
            left = left.saturating_sub(run);
        }
        Ok(true)
    }
}

impl PiecesOfAFile {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            pieces: ChargedList::within(memory),
            length: 0,
            every_piece_held: true,
        }
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    pub const fn every_piece_held(&self) -> bool {
        self.every_piece_held
    }

    fn add(&mut self, piece: Piece) {
        self.length = self.length.saturating_add(piece.length);
        match self.pieces.last_mut() {
            Some(last) if last.end() == piece.offset => {
                last.length = last.length.saturating_add(piece.length);
            }
            _ => {
                self.every_piece_held = self.every_piece_held
                    && self.pieces.pushed(ObjectWindow {
                        offset: piece.offset,
                        length: piece.length,
                    });
            }
        }
    }

    fn so_far(&self) -> WholeSoFar {
        WholeSoFar {
            pieces: self.pieces.len(),
            length_of_the_last: self.pieces.as_slice().last().map_or(0, |last| last.length),
            length: self.length,
        }
    }

    fn back_to(&mut self, before: &WholeSoFar) {
        self.length = before.length;
        self.pieces.remove_range(before.pieces, self.pieces.len());
        if let Some(last) = self.pieces.last_mut() {
            last.length = before.length_of_the_last;
        }
    }

    pub fn cut_to(self, most: u64) -> ObjectWindows {
        let mut pieces = self.pieces;
        let mut left = most;
        let mut kept = 0usize;
        for piece in pieces.as_mut_slice() {
            if left == 0 {
                break;
            }
            piece.length = piece.length.min(left);
            left = left.saturating_sub(piece.length);
            kept = kept.saturating_add(1);
        }
        pieces.remove_range(kept, pieces.len());
        ObjectWindows::listed(pieces)
    }
}
