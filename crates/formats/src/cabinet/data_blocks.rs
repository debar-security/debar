use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::object::Object;
use crate::pulled::Reading;

const BLOCK_HEADER_BYTES: u64 = 8;
const COMPRESSED_SIZE_AT: usize = 4;
const UNCOMPRESSED_SIZE_AT: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivered {
    Pieces(Vec<Piece>),
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLayout {
    pub data_at: u64,
    pub blocks: u16,
    pub reserve: u8,
}

#[derive(Debug, Clone)]
pub struct DataBlocks {
    cabinet_length: u64,
    position: u64,
    blocks_left: u16,
    reserve: u8,
    unread: Piece,
    closed: bool,
}

impl DataBlocks {
    pub fn opened(cabinet: &Object<'_>, layout: BlockLayout) -> Option<Self> {
        let cabinet_length = cabinet.length();
        (layout.data_at <= cabinet_length).then_some(Self {
            cabinet_length,
            position: layout.data_at,
            blocks_left: layout.blocks,
            reserve: layout.reserve,
            unread: Piece {
                offset: layout.data_at,
                length: 0,
            },
            closed: false,
        })
    }

    pub fn read(
        &mut self,
        cabinet: &Object<'_>,
        reading: Reading,
        wanted: u64,
    ) -> Result<Delivered, InputError> {
        let mut pieces: Vec<Piece> = Vec::new();
        let mut left = wanted;
        while left > 0 {
            if self.unread.length > 0 {
                let taken = self.unread.length.min(left);
                let piece = Piece {
                    offset: self.unread.offset,
                    length: taken,
                };
                match pieces.last_mut() {
                    Some(last) if last.offset.saturating_add(last.length) == piece.offset => {
                        last.length = last.length.saturating_add(taken);
                    }
                    _ => pieces.push(piece),
                }
                self.unread.offset = self.unread.offset.saturating_add(taken);
                self.unread.length = self.unread.length.saturating_sub(taken);
                left = left.saturating_sub(taken);
                continue;
            }
            let Some(fewer) = self.blocks_left.checked_sub(1) else {
                break;
            };
            self.blocks_left = fewer;
            if !self.next_block(cabinet, reading)? {
                return Ok(Delivered::Failed);
            }
        }
        Ok(Delivered::Pieces(pieces))
    }

    fn next_block(&mut self, cabinet: &Object<'_>, reading: Reading) -> Result<bool, InputError> {
        self.unread.length = 0;
        if self.closed {
            return Ok(false);
        }
        let Some(header) = self.taken(cabinet, reading, BLOCK_HEADER_BYTES)? else {
            return Ok(false);
        };
        let header = Fields::of(&header);
        let reserve = u64::from(self.reserve);
        if reserve != 0 {
            match self.position.checked_add(reserve) {
                Some(after) if after <= self.cabinet_length => self.position = after,
                _ => return Ok(false),
            }
        }
        let compressed = u64::from(header.u16_at(COMPRESSED_SIZE_AT));
        let start = self.position;
        let available = self.cabinet_length.saturating_sub(start).min(compressed);
        self.position = start.saturating_add(available);
        if available < compressed {
            return Ok(false);
        }
        self.unread = Piece {
            offset: start,
            length: compressed,
        };
        if header.u16_at(UNCOMPRESSED_SIZE_AT) == 0 {
            self.closed = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn taken(
        &mut self,
        cabinet: &Object<'_>,
        reading: Reading,
        wanted: u64,
    ) -> Result<Option<Vec<u8>>, InputError> {
        let available = self
            .cabinet_length
            .saturating_sub(self.position)
            .min(wanted);
        let mut bytes = vec![0u8; usize::try_from(available).unwrap_or(0)];
        match reading {
            Reading::First => cabinet.read_at(self.position, &mut bytes)?,
            Reading::Again => cabinet.read_again_at(self.position, &mut bytes)?,
        }
        self.position = self.position.saturating_add(available);
        Ok((available == wanted).then_some(bytes))
    }
}
