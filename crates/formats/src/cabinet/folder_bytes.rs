use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::data_blocks::{DataBlocks, Piece, joined};
use crate::cabinet::mszip::{FRAME_BYTES, Frame, MszipFrames};
use crate::object::Object;
use crate::pulled::Pull;

const STORED_RUN_BYTES: u64 = 4096;
const PIECE_PULLED_BYTES: u64 = 64 * 1024;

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

pub struct StoredPieces<'o> {
    cabinet: Object<'o>,
    pieces: Vec<Piece>,
    next: usize,
    at_in_piece: u64,
}

impl<'o> StoredPieces<'o> {
    pub const fn new(cabinet: Object<'o>, pieces: Vec<Piece>) -> Self {
        Self {
            cabinet,
            pieces,
            next: 0,
            at_in_piece: 0,
        }
    }
}

impl Pull for StoredPieces<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let Some(piece) = self.pieces.get(self.next).copied() else {
            return Ok(false);
        };
        let taken = piece
            .length
            .saturating_sub(self.at_in_piece)
            .min(PIECE_PULLED_BYTES);
        let held = into.len();
        into.resize(held.saturating_add(usize::try_from(taken).unwrap_or(0)), 0);
        let fresh = into.get_mut(held..).unwrap_or_default();
        self.cabinet
            .read_again_at(piece.offset.saturating_add(self.at_in_piece), fresh)?;
        self.at_in_piece = self.at_in_piece.saturating_add(taken);
        if self.at_in_piece >= piece.length {
            self.next = self.next.saturating_add(1);
            self.at_in_piece = 0;
        }
        Ok(true)
    }
}

pub struct MszipStream<'o> {
    frames: MszipFrames<'o>,
    at: u64,
    frame_from: usize,
    frame_end: usize,
    input_failed_in_frame_at: Option<u64>,
    no_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    More,
    Enough,
}

impl<'o> MszipStream<'o> {
    pub fn new(cabinet: Object<'o>, blocks: DataBlocks) -> Self {
        Self {
            frames: MszipFrames::new(cabinet, blocks),
            at: 0,
            frame_from: 0,
            frame_end: 0,
            input_failed_in_frame_at: None,
            no_more: false,
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub const fn read_up_to(&self) -> u64 {
        self.frames.read_up_to()
    }

    pub const fn repaired(&self) -> bool {
        self.frames.repaired()
    }

    pub fn reached(&mut self, offset: u64) -> Result<bool, InputError> {
        loop {
            if self
                .input_failed_in_frame_at
                .is_some_and(|frame_start| frame_start < offset)
            {
                return Ok(false);
            }
            if self.at >= offset {
                return Ok(true);
            }
            if !self.frame_ready()? {
                return Ok(false);
            }
            self.advance(offset.saturating_sub(self.at));
        }
    }

    pub fn emitted(
        &mut self,
        length: u64,
        take: &mut dyn FnMut(&[u8]) -> Result<Wanted, InputError>,
    ) -> Result<(), InputError> {
        let mut left = length;
        while left > 0 {
            if !self.frame_ready()? {
                return Ok(());
            }
            let (from, to) = self.advance(left);
            left = left.saturating_sub(u64::try_from(to.saturating_sub(from)).unwrap_or(u64::MAX));
            if take(self.frames.decoded(to).get(from..).unwrap_or_default())? == Wanted::Enough {
                return Ok(());
            }
        }
        Ok(())
    }

    fn frame_ready(&mut self) -> Result<bool, InputError> {
        while self.frame_from >= self.frame_end {
            if self.no_more || self.input_failed_in_frame_at.is_some() {
                return Ok(false);
            }
            match self.frames.next_frame()? {
                Frame::NoMore => {
                    self.no_more = true;
                    return Ok(false);
                }
                Frame::Decoded { length } => {
                    self.frame_from = 0;
                    self.frame_end = length;
                }
                Frame::LastBeforeTheInputFailed => {
                    self.input_failed_in_frame_at = Some(self.at);
                    self.frame_from = 0;
                    self.frame_end = FRAME_BYTES;
                    return Ok(true);
                }
            }
        }
        Ok(true)
    }

    fn advance(&mut self, most: u64) -> (usize, usize) {
        let available = self.frame_end.saturating_sub(self.frame_from);
        let taken = usize::try_from(most).unwrap_or(usize::MAX).min(available);
        let from = self.frame_from;
        self.frame_from = from.saturating_add(taken);
        self.at = self
            .at
            .saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        (from, self.frame_from)
    }
}

pub struct MszipFile<'o> {
    stream: MszipStream<'o>,
    offset: u64,
    reached: bool,
    left: u64,
}

impl<'o> MszipFile<'o> {
    pub fn new(cabinet: Object<'o>, blocks: &DataBlocks, offset: u64, length: u64) -> Self {
        Self {
            stream: MszipStream::new(cabinet, blocks.reading_again()),
            offset,
            reached: false,
            left: length,
        }
    }
}

impl Pull for MszipFile<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if !self.reached {
            self.reached = true;
            if !self.stream.reached(self.offset)? {
                self.left = 0;
            }
        }
        if self.left == 0 {
            return Ok(false);
        }
        let before = into.len();
        let wanted = self.left.min(PIECE_PULLED_BYTES);
        self.stream.emitted(wanted, &mut |bytes| {
            into.extend_from_slice(bytes);
            Ok(Wanted::More)
        })?;
        let pulled = u64::try_from(into.len().saturating_sub(before)).unwrap_or(0);
        self.left = if pulled == 0 {
            0
        } else {
            self.left.saturating_sub(pulled)
        };
        Ok(pulled > 0)
    }
}
