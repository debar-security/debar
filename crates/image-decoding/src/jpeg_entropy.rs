use crate::jpeg_huffman_tables::{
    HuffmanTable, LONGEST_CODE, LOOKAHEAD_BITS, PAST_THE_LONGEST_CODE,
};
use crate::jpeg_segments::{ByteCursor, Corrupt, Marker, ZIGZAG_TO_NATURAL};

mod progressive_coefficients;

pub(crate) use progressive_coefficients::{Band, CoefficientBlock};

pub(crate) const BLOCK_SAMPLES: usize = 64;

const REFILL_BELOW: u8 = 32;
const MARK: u8 = 0xff;
const STUFFING: u8 = 0x00;
const END_OF_IMAGE_BYTE: u8 = 0xd9;
const LAST_COEFFICIENT: usize = 63;
const ZERO_RUN_OF_SIXTEEN: i32 = 15;
const SIXTEEN_ZEROS: usize = 16;
const LONGEST_PEEK_BITS: u8 = 16;

pub(crate) type Block = [i32; BLOCK_SAMPLES];

pub(crate) struct BitReader {
    buffer: u64,
    aligned: u64,
    bits_left: u8,
    pub(crate) marker: Option<Marker>,
    pub(crate) overread: bool,
    pub(crate) seen_the_end_of_image: bool,
    pub(crate) eob_run: i32,
}

impl BitReader {
    pub(crate) const fn new() -> Self {
        Self {
            buffer: 0,
            aligned: 0,
            bits_left: 0,
            marker: None,
            overread: false,
            seen_the_end_of_image: false,
            eob_run: 0,
        }
    }

    pub(crate) const fn bits_left(&self) -> u8 {
        self.bits_left
    }

    pub(crate) fn restart(&mut self) {
        self.bits_left = 0;
        self.marker = None;
        self.buffer = 0;
        self.aligned = 0;
        self.eob_run = 0;
    }

    pub(crate) fn refill(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        if self.bits_left >= REFILL_BELOW {
            return Ok(());
        }
        if self.marker.is_some() || self.overread || self.seen_the_end_of_image {
            self.buffer = self.buffer.wrapping_shl(32);
            self.bits_left = self.bits_left.wrapping_add(32);
            self.align();
            return Ok(());
        }
        if let Some(bytes) = cursor.four_bytes() {
            if !bytes.contains(&MARK) {
                self.bits_left = self.bits_left.wrapping_add(32);
                self.buffer = self.buffer.wrapping_shl(32) | u64::from(u32::from_be_bytes(bytes));
                self.align();
                return Ok(());
            }
            cursor.step_back(4);
        }
        for _ in 0..4 {
            if self.take_byte(cursor)? == ByteTaken::Marker {
                return Ok(());
            }
        }
        self.align();
        Ok(())
    }

    fn take_byte(&mut self, cursor: &mut ByteCursor<'_>) -> Result<ByteTaken, Corrupt> {
        let byte = cursor.byte_or_zero();
        if cursor.at_the_end() {
            self.overread = true;
        }
        self.buffer = self.buffer.wrapping_shl(8) | u64::from(byte);
        self.bits_left = self.bits_left.wrapping_add(8);
        if byte != MARK {
            return Ok(ByteTaken::Data);
        }
        let mut next = cursor.byte_or_zero();
        if next == STUFFING {
            return Ok(ByteTaken::Data);
        }
        while next == MARK {
            next = cursor.byte_or_zero();
        }
        if next == STUFFING {
            return Ok(ByteTaken::Data);
        }
        self.buffer = self.buffer.wrapping_shr(8);
        self.bits_left = self.bits_left.wrapping_sub(8);
        if self.bits_left != 0 {
            self.align();
        }
        let marker = Marker::of(next);
        self.marker = Some(marker);
        if marker == Marker::Unknown {
            return Err(Corrupt);
        }
        if next == END_OF_IMAGE_BYTE {
            self.buffer = self.buffer.wrapping_shl(8);
            self.bits_left = self.bits_left.wrapping_add(8);
            self.align();
        }
        Ok(ByteTaken::Marker)
    }

    fn align(&mut self) {
        self.aligned = self
            .buffer
            .wrapping_shl(64_u32.wrapping_sub(u32::from(self.bits_left)));
    }

    fn peek(&self, bits: u8) -> i32 {
        i32::try_from(
            self.aligned
                .wrapping_shr(64_u32.wrapping_sub(u32::from(bits))),
        )
        .unwrap_or(0)
    }

    fn drop_bits(&mut self, count: u8) {
        self.bits_left = self.bits_left.saturating_sub(count);
        self.aligned = self.aligned.wrapping_shl(u32::from(count));
    }

    fn take_bits(&mut self, count: u8) -> i32 {
        let mask = 1_u64.wrapping_shl(u32::from(count)).wrapping_sub(1);
        self.aligned = self.aligned.rotate_left(u32::from(count));
        self.bits_left = self.bits_left.wrapping_sub(count);
        i32::try_from(self.aligned & mask).unwrap_or(0)
    }

    fn decode_symbol(&mut self, table: &HuffmanTable, looked_up: i32) -> Result<i32, Corrupt> {
        let mut length = looked_up >> LOOKAHEAD_BITS;
        let mut symbol = looked_up & ((1 << LOOKAHEAD_BITS) - 1);
        if length > i32::from(LOOKAHEAD_BITS) {
            let peeked = self.peek(LONGEST_PEEK_BITS);
            let longest = i32::try_from(PAST_THE_LONGEST_CODE).unwrap_or(i32::MAX);
            while length < longest {
                let bound = usize::try_from(length)
                    .ok()
                    .and_then(|length| table.bounds.get(length))
                    .copied()
                    .unwrap_or(0);
                if peeked < bound {
                    break;
                }
                length = length.wrapping_add(1);
            }
            if length == longest {
                return Err(Corrupt);
            }
            let code = peeked.wrapping_shr(u32::try_from(16_i32.wrapping_sub(length)).unwrap_or(0));
            let offset = usize::try_from(length)
                .ok()
                .and_then(|length| table.offsets.get(length))
                .copied()
                .unwrap_or(0);
            let index = usize::try_from(code.wrapping_add(offset) & 0xff).unwrap_or(0);
            symbol = i32::from(table.symbols.get(index).copied().unwrap_or(0));
        }
        if length > i32::from(self.bits_left) {
            return Err(Corrupt);
        }
        self.drop_bits(u8::try_from(length).unwrap_or(u8::MAX));
        Ok(symbol)
    }

    fn short_code(table: &HuffmanTable, peeked: i32) -> i32 {
        usize::try_from(peeked)
            .ok()
            .and_then(|peeked| table.short_codes.get(peeked))
            .copied()
            .unwrap_or(0)
    }

    fn dc_difference(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
    ) -> Result<i32, Corrupt> {
        if self.bits_left < REFILL_BELOW {
            self.refill(cursor)?;
        }
        let looked_up = Self::short_code(table, self.peek(LOOKAHEAD_BITS));
        let size = self.decode_symbol(table, looked_up)?;
        if size == 0 {
            return Ok(0);
        }
        let bits = self.take_bits(u8::try_from(size).unwrap_or(u8::MAX));
        Ok(extended(bits, size))
    }

    pub(crate) fn decode_block(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        tables: BlockTables<'_>,
        dc_prediction: &mut i32,
        block: &mut Block,
    ) -> Result<usize, Corrupt> {
        if self.bits_left < 1 && self.marker.is_some() {
            return Err(Corrupt);
        }
        let difference = self.dc_difference(cursor, tables.dc)?;
        *dc_prediction = dc_prediction.wrapping_add(difference);
        block[0] = dc_prediction.wrapping_mul(tables.quantisation[0]);
        let mut position = 1_usize;
        while position <= LAST_COEFFICIENT {
            self.refill(cursor)?;
            let peeked = self.peek(LOOKAHEAD_BITS);
            let short = usize::try_from(peeked)
                .ok()
                .and_then(|peeked| tables.ac.short_coefficients.get(peeked))
                .copied()
                .unwrap_or(0);
            if short != 0 {
                position = position.wrapping_add(usize::try_from((short >> 4) & 15).unwrap_or(0));
                let natural = natural_index(position.min(LAST_COEFFICIENT));
                set(
                    block,
                    natural,
                    i32::from(short >> 8).wrapping_mul(tables.quantised(natural)),
                );
                self.drop_bits(u8::try_from(short & 15).unwrap_or(0));
                position = position.wrapping_add(1);
                continue;
            }
            let symbol = self.decode_symbol(tables.ac, Self::short_code(tables.ac, peeked))?;
            let run = symbol >> 4;
            let size = symbol & 15;
            if size != 0 {
                position = position.wrapping_add(usize::try_from(run).unwrap_or(0));
                let bits = self.take_bits(u8::try_from(size).unwrap_or(0));
                let natural = natural_index(position & LAST_COEFFICIENT);
                set(
                    block,
                    natural,
                    extended(bits, size).wrapping_mul(tables.quantised(natural)),
                );
                position = position.wrapping_add(1);
            } else if run != ZERO_RUN_OF_SIXTEEN {
                return Ok(position);
            } else {
                position = position.wrapping_add(SIXTEEN_ZEROS);
            }
        }
        Ok(BLOCK_SAMPLES)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BlockTables<'tables> {
    pub(crate) dc: &'tables HuffmanTable,
    pub(crate) ac: &'tables HuffmanTable,
    pub(crate) quantisation: &'tables [i32; BLOCK_SAMPLES],
}

impl BlockTables<'_> {
    fn quantised(&self, natural: usize) -> i32 {
        self.quantisation.get(natural).copied().unwrap_or(0)
    }
}

#[derive(PartialEq, Eq)]
enum ByteTaken {
    Data,
    Marker,
}

fn natural_index(zigzag: usize) -> usize {
    ZIGZAG_TO_NATURAL.get(zigzag).copied().unwrap_or(0) & LAST_COEFFICIENT
}

fn set(block: &mut Block, index: usize, value: i32) {
    if let Some(slot) = block.get_mut(index) {
        *slot = value;
    }
}

fn extended(bits: i32, size: i32) -> i32 {
    let half = 1_i32.wrapping_shl(u32::try_from(size.wrapping_sub(1)).unwrap_or(0));
    let negative = bits.wrapping_sub(half) >> 31;
    let shift = (-1_i32)
        .wrapping_shl(u32::try_from(size).unwrap_or(0))
        .wrapping_add(1);
    bits.wrapping_add(negative & shift)
}

const _: () = assert!(LONGEST_CODE < PAST_THE_LONGEST_CODE);
