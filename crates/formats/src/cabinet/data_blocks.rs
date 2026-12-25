use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::object::Object;

const BLOCK_HEADER_BYTES: usize = 8;
const COMPRESSED_SIZE_AT: usize = 4;
const UNCOMPRESSED_SIZE_AT: usize = 6;
const UNITS_FOR_A_BLOCK: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub packed: Piece,
    pub decodes_to: u64,
    pub is_whole: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub ends_at: u64,
    pub lies_whole_in_the_cabinet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLayout {
    pub data_at: u64,
    pub blocks: u16,
    pub reserve: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOpened {
    Opened,
    NoneLeft,
    Unreadable,
}

#[derive(Debug, Clone)]
pub struct DataBlocks {
    cabinet_length: u64,
    position: u64,
    blocks_left: u16,
    reserve: u8,
    unread: Piece,
    closed: bool,
    read_before_up_to: u64,
    read_up_to: u64,
    declared_decoded: u64,
    every_block_read: bool,
}

impl DataBlocks {
    pub fn opened(
        cabinet: &Object<'_>,
        layout: BlockLayout,
        read_before_up_to: u64,
    ) -> Option<Self> {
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
            read_before_up_to,
            read_up_to: 0,
            declared_decoded: 0,
            every_block_read: false,
        })
    }

    pub const fn read_up_to(&self) -> u64 {
        self.read_up_to
    }

    pub const fn declared_decoded_length(&self) -> Option<u64> {
        if self.every_block_read {
            Some(self.declared_decoded)
        } else {
            None
        }
    }

    pub const fn declared_decoded_so_far(&self) -> u64 {
        self.declared_decoded
    }

    pub const fn unread_in_the_block(&self) -> u64 {
        self.unread.length
    }

    pub fn read(
        &mut self,
        cabinet: &Object<'_>,
        wanted: u64,
        pieces: &mut Vec<Piece>,
    ) -> Result<bool, InputError> {
        self.taken(cabinet, wanted, |_, _, piece| {
            joined(pieces, piece);
            Ok(())
        })
    }

    pub fn each_block_whatever_it_decodes_to(
        cabinet: &Object<'_>,
        layout: BlockLayout,
        mut visit: impl FnMut(Block),
    ) -> Result<Extent, InputError> {
        let Some(mut blocks) = Self::opened(cabinet, layout, 0) else {
            return Ok(Extent {
                ends_at: 0,
                lies_whole_in_the_cabinet: layout.blocks == 0,
            });
        };
        for _ in 0..layout.blocks {
            cabinet.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
            let block = blocks.block_by_its_header(cabinet)?;
            if let Some(block) = block {
                visit(block);
            }
            if block.is_none_or(|block| !block.is_whole) {
                return Ok(Extent {
                    ends_at: cabinet.length(),
                    lies_whole_in_the_cabinet: false,
                });
            }
        }
        Ok(Extent {
            ends_at: blocks.position,
            lies_whole_in_the_cabinet: true,
        })
    }

    pub fn read_into(
        &mut self,
        cabinet: &Object<'_>,
        wanted: u64,
        into: &mut Vec<u8>,
    ) -> Result<bool, InputError> {
        self.taken(cabinet, wanted, |blocks, cabinet, piece| {
            let held = into.len();
            into.resize(
                held.saturating_add(usize::try_from(piece.length).unwrap_or(0)),
                0,
            );
            blocks.bytes_at(
                cabinet,
                piece.offset,
                into.get_mut(held..).unwrap_or_default(),
            )
        })
    }

    fn taken(
        &mut self,
        cabinet: &Object<'_>,
        wanted: u64,
        mut take: impl FnMut(&mut Self, &Object<'_>, Piece) -> Result<(), InputError>,
    ) -> Result<bool, InputError> {
        let mut left = wanted;
        while left > 0 {
            if self.unread.length > 0 {
                let taken = self.unread.length.min(left);
                let piece = Piece {
                    offset: self.unread.offset,
                    length: taken,
                };
                self.unread.offset = self.unread.offset.saturating_add(taken);
                self.unread.length = self.unread.length.saturating_sub(taken);
                left = left.saturating_sub(taken);
                take(self, cabinet, piece)?;
                continue;
            }
            match self.open_next(cabinet)? {
                BlockOpened::Opened => {}
                BlockOpened::NoneLeft => break,
                BlockOpened::Unreadable => return Ok(false),
            }
        }
        Ok(true)
    }

    pub fn open_next(&mut self, cabinet: &Object<'_>) -> Result<BlockOpened, InputError> {
        let Some(fewer) = self.blocks_left.checked_sub(1) else {
            return Ok(BlockOpened::NoneLeft);
        };
        self.blocks_left = fewer;
        Ok(if self.next_block(cabinet)? {
            BlockOpened::Opened
        } else {
            BlockOpened::Unreadable
        })
    }

    fn bytes_at(
        &mut self,
        cabinet: &Object<'_>,
        offset: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        let end = offset.saturating_add(u64::try_from(into.len()).unwrap_or(u64::MAX));
        let read_before = usize::try_from(
            self.read_before_up_to
                .clamp(offset, end)
                .saturating_sub(offset),
        )
        .unwrap_or(usize::MAX)
        .min(into.len());
        let (again, first) = into.split_at_mut(read_before);
        if !again.is_empty() {
            cabinet.read_again_at(offset, again)?;
        }
        if !first.is_empty() {
            cabinet.read_at(
                offset.saturating_add(u64::try_from(read_before).unwrap_or(u64::MAX)),
                first,
            )?;
        }
        self.read_up_to = self.read_up_to.max(end);
        Ok(())
    }

    fn next_block(&mut self, cabinet: &Object<'_>) -> Result<bool, InputError> {
        self.unread.length = 0;
        if self.closed {
            return Ok(false);
        }
        let Some(block) = self
            .block_by_its_header(cabinet)?
            .filter(|block| block.is_whole)
        else {
            return Ok(false);
        };
        self.unread = block.packed;
        if block.decodes_to == 0 {
            self.closed = true;
            return Ok(false);
        }
        self.declared_decoded = self.declared_decoded.saturating_add(block.decodes_to);
        if self.blocks_left == 0 {
            self.every_block_read = true;
        }
        Ok(true)
    }

    fn block_by_its_header(&mut self, cabinet: &Object<'_>) -> Result<Option<Block>, InputError> {
        let mut header = [0u8; BLOCK_HEADER_BYTES];
        let header_at = self.position;
        let available = self
            .cabinet_length
            .saturating_sub(header_at)
            .min(u64::try_from(BLOCK_HEADER_BYTES).unwrap_or(u64::MAX));
        let held = header
            .get_mut(..usize::try_from(available).unwrap_or(0))
            .unwrap_or_default();
        self.bytes_at(cabinet, header_at, held)?;
        self.position = header_at.saturating_add(available);
        if held.len() < BLOCK_HEADER_BYTES {
            return Ok(None);
        }
        let header = Fields::of(&header);
        let reserve = u64::from(self.reserve);
        if reserve != 0 {
            match self.position.checked_add(reserve) {
                Some(after) if after <= self.cabinet_length => self.position = after,
                _ => return Ok(None),
            }
        }
        let compressed = u64::from(header.u16_at(COMPRESSED_SIZE_AT));
        let start = self.position;
        let available = self.cabinet_length.saturating_sub(start).min(compressed);
        self.position = start.saturating_add(available);
        Ok(Some(Block {
            packed: Piece {
                offset: start,
                length: available,
            },
            decodes_to: u64::from(header.u16_at(UNCOMPRESSED_SIZE_AT)),
            is_whole: available == compressed,
        }))
    }
}

pub fn joined(pieces: &mut Vec<Piece>, piece: Piece) {
    match pieces.last_mut() {
        Some(last) if last.offset.saturating_add(last.length) == piece.offset => {
            last.length = last.length.saturating_add(piece.length);
        }
        _ => pieces.push(piece),
    }
}
