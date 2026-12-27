use crate::jpeg_clear_stretch::{ClearStretch, HandedOver, Step, magnitude_first_in};
use crate::jpeg_huffman_tables::{HuffmanTable, LOOKAHEAD_BITS};
use crate::jpeg_segments::{ByteCursor, Corrupt, Marker, ZIGZAG_TO_NATURAL};

mod nonzero_places;
mod progressive_coefficients;

pub(crate) use nonzero_places::NonzeroPlaces;
pub(crate) use progressive_coefficients::{Band, CoefficientBlock, low_half, refine};

pub(crate) const BLOCK_SAMPLES: usize = 64;

const REFILL_BELOW: u8 = 32;
const MARK: u8 = 0xff;
const STUFFING: u8 = 0x00;
const END_OF_IMAGE_BYTE: u8 = 0xd9;
pub(crate) const LAST_COEFFICIENT: usize = 63;
pub(crate) const ZERO_RUN_OF_SIXTEEN: usize = 15;
pub(crate) const SIXTEEN_ZEROS: usize = 16;
pub(crate) const PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL: usize = 4;
const TIMES_THE_WORK_READ_SINGLY: usize = 2;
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
    places_walked: u64,
    clear: Clear,
}

enum Clear {
    NotLookedFor,
    Stretch(ClearStretch),
    TooShort,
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
            places_walked: 0,
            clear: Clear::NotLookedFor,
        }
    }

    pub(crate) const fn has_used_every_bit(&self) -> bool {
        self.bits_left == 0
    }

    pub(crate) fn take_places_walked(&mut self) -> u64 {
        std::mem::take(&mut self.places_walked)
    }

    #[inline]
    fn count_places_walked(&mut self, places: usize) {
        let places = u64::try_from(places).unwrap_or(u64::MAX);
        self.places_walked = self.places_walked.saturating_add(places);
    }

    #[inline]
    fn count_places_walked_singly(&mut self, places: usize) {
        self.count_places_walked(places.saturating_mul(TIMES_THE_WORK_READ_SINGLY));
    }

    pub(crate) fn restart(&mut self) {
        self.bits_left = 0;
        self.marker = None;
        self.buffer = 0;
        self.aligned = 0;
        self.eob_run = 0;
        self.clear = Clear::NotLookedFor;
    }

    #[inline]
    fn clear_past_a_block(&mut self, cursor: &mut ByteCursor<'_>) -> Option<&mut ClearStretch> {
        if matches!(self.clear, Clear::NotLookedFor) {
            self.look_for_a_clear_stretch(cursor);
        }
        let ends = match &mut self.clear {
            Clear::Stretch(stretch) => !stretch.reaches_past_a_block(cursor.object()),
            Clear::NotLookedFor | Clear::TooShort => false,
        };
        if ends {
            self.leave_the_clear_stretch(cursor);
        }
        match &mut self.clear {
            Clear::Stretch(stretch) => Some(stretch),
            Clear::NotLookedFor | Clear::TooShort => None,
        }
    }

    #[cold]
    fn look_for_a_clear_stretch(&mut self, cursor: &ByteCursor<'_>) {
        if self.marker.is_some() || self.overread || self.seen_the_end_of_image {
            return;
        }
        let unread = match self.bits_left {
            0 => 0,
            left => {
                let beyond = u64::MAX.wrapping_shr(u32::from(left));
                self.aligned & !beyond
            }
        };
        let from = HandedOver {
            buffer: self.buffer,
            unread,
            left: self.bits_left,
            position: cursor.position(),
        };
        self.clear =
            ClearStretch::begins(cursor.object(), from).map_or(Clear::TooShort, Clear::Stretch);
    }

    #[cold]
    fn leave_the_clear_stretch(&mut self, cursor: &mut ByteCursor<'_>) {
        if let Clear::Stretch(stretch) = std::mem::replace(&mut self.clear, Clear::TooShort) {
            let back = stretch.hand_back(cursor.object());
            self.buffer = back.buffer;
            self.aligned = back.unread;
            self.bits_left = back.left;
            cursor.move_to(back.position);
        }
    }

    pub(crate) fn refill_at_a_restart(
        &mut self,
        cursor: &mut ByteCursor<'_>,
    ) -> Result<(), Corrupt> {
        self.leave_the_clear_stretch(cursor);
        self.refill(cursor)
    }

    #[inline]
    fn refill(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        if self.bits_left >= REFILL_BELOW {
            Ok(())
        } else {
            self.take_four_bytes(cursor)
        }
    }

    fn take_four_bytes(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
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

    #[inline]
    fn align(&mut self) {
        self.aligned = self
            .buffer
            .wrapping_shl(64_u32.wrapping_sub(u32::from(self.bits_left)));
    }

    #[inline]
    fn peek(&self, bits: u8) -> usize {
        usize::try_from(
            self.aligned
                .wrapping_shr(64_u32.wrapping_sub(u32::from(bits))),
        )
        .unwrap_or(0)
    }

    #[inline]
    fn drop_bits(&mut self, count: u8) {
        self.bits_left = self.bits_left.saturating_sub(count);
        self.aligned = self.aligned.wrapping_shl(u32::from(count));
    }

    #[inline]
    fn take_bits(&mut self, count: u8) -> i32 {
        let mask = 1_u64.wrapping_shl(u32::from(count)).wrapping_sub(1);
        self.aligned = self.aligned.rotate_left(u32::from(count));
        self.bits_left = self.bits_left.wrapping_sub(count);
        i32::try_from(self.aligned & mask).unwrap_or(0)
    }

    #[inline]
    fn step(&self, table: &HuffmanTable) -> Result<Step, Corrupt> {
        let step = table.step(self.peek(LOOKAHEAD_BITS));
        if step.is_longer_than_the_lookahead() {
            table.long_step(self.peek(LONGEST_PEEK_BITS)).ok_or(Corrupt)
        } else {
            Ok(step)
        }
    }

    #[inline]
    fn take_code(&mut self, step: Step) -> Result<(), Corrupt> {
        if step.code() > u32::from(self.bits_left) {
            return Err(Corrupt);
        }
        self.drop_bits(byte_of(step.code()));
        Ok(())
    }

    #[inline]
    fn take_coefficient(&mut self, step: Step) -> Result<i32, Corrupt> {
        let size = byte_of(step.size());
        let seen = magnitude_first_in(self.aligned.wrapping_shl(step.code()), step.size());
        if step.is_seen_whole_as(seen) {
            self.drop_bits(byte_of(step.total()));
            return Ok(seen);
        }
        self.take_code(step)?;
        Ok(self.take_extended(size))
    }

    #[inline]
    fn take_extended(&mut self, size: u8) -> i32 {
        let value = magnitude_first_in(self.aligned, u32::from(size));
        self.take_bits(size);
        value
    }

    fn dc_difference_from_full_bits(&mut self, table: &HuffmanTable) -> Result<i32, Corrupt> {
        let step = self.step(table)?;
        self.take_code(step)?;
        match step.symbol() {
            0 => Ok(0),
            size => Ok(self.take_extended(byte_of(size))),
        }
    }

    pub(crate) fn decode_block(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        tables: BlockTables<'_>,
        dc_prediction: &mut i32,
        block: &mut Block,
    ) -> Result<CoefficientsRead, Corrupt> {
        if let Some(stretch) = self.clear_past_a_block(cursor) {
            return stretch.decode_block(tables, dc_prediction, block);
        }
        if self.bits_left < 1 && self.marker.is_some() {
            return Err(Corrupt);
        }
        if self.bits_left < REFILL_BELOW {
            self.refill(cursor)?;
        }
        let difference = self.dc_difference_from_full_bits(tables.dc)?;
        *dc_prediction = dc_prediction.wrapping_add(difference);
        block[0] = dc_prediction.wrapping_mul(tables.quantisation[0]);
        let mut read = CoefficientsRead::ONLY_THE_FIRST;
        let mut position = 1_usize;
        while position <= LAST_COEFFICIENT {
            self.refill(cursor)?;
            self.count_places_walked_singly(PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL);
            let step = self.step(tables.ac)?;
            if step.size() == 0 {
                self.take_code(step)?;
                if step.run() != ZERO_RUN_OF_SIXTEEN {
                    read.up_to = position;
                    return Ok(read);
                }
                position = position.wrapping_add(SIXTEEN_ZEROS);
                continue;
            }
            position = position.wrapping_add(step.run());
            let value = self.take_coefficient(step)?;
            let natural = natural_index(step.place_of(position, value));
            let value = value.wrapping_mul(tables.quantised(natural));
            set(block, natural, value);
            read.add(natural);
            position = position.wrapping_add(1);
        }
        read.up_to = BLOCK_SAMPLES;
        Ok(read)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CoefficientsRead {
    pub(crate) up_to: usize,
    places: usize,
}

impl CoefficientsRead {
    pub(crate) const ONLY_THE_FIRST: Self = Self {
        up_to: 1,
        places: 0,
    };

    #[inline]
    pub(crate) const fn add(&mut self, natural: usize) {
        self.places |= natural;
    }

    pub(crate) const fn lie_in_the_first_four_rows(self) -> bool {
        self.places & 0b10_0000 == 0
    }

    pub(crate) const fn lie_in_the_first_four_columns(self) -> bool {
        self.places & 0b00_0100 == 0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BlockTables<'tables> {
    pub(crate) dc: &'tables HuffmanTable,
    pub(crate) ac: &'tables HuffmanTable,
    pub(crate) quantisation: &'tables [i32; BLOCK_SAMPLES],
}

impl BlockTables<'_> {
    #[inline]
    pub(crate) fn quantised(&self, natural: usize) -> i32 {
        self.quantisation.get(natural).copied().unwrap_or(0)
    }
}

#[derive(PartialEq, Eq)]
enum ByteTaken {
    Data,
    Marker,
}

#[inline]
pub(crate) fn natural_index(zigzag: usize) -> usize {
    ZIGZAG_TO_NATURAL.get(zigzag).copied().unwrap_or(0) & LAST_COEFFICIENT
}

#[inline]
pub(crate) fn set(block: &mut Block, index: usize, value: i32) {
    if let Some(slot) = block.get_mut(index) {
        *slot = value;
    }
}

#[inline]
fn byte_of(value: u32) -> u8 {
    u8::try_from(value & 0xff).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::as_conversions
    )]

    use super::{BLOCK_SAMPLES, Band, BitReader, BlockTables, Clear, NonzeroPlaces};
    use crate::jpeg_huffman_tables::{HuffmanTable, TableClass};
    use crate::jpeg_segments::ByteCursor;

    fn tables() -> (HuffmanTable, HuffmanTable) {
        let mut dc_symbols = [0; 256];
        let mut ac_symbols = [0; 256];
        for (symbol, slot) in (0..=u8::MAX).zip(ac_symbols.iter_mut()) {
            *slot = symbol.rotate_left(3);
        }
        for (symbol, slot) in (0..12).cycle().zip(dc_symbols.iter_mut()) {
            *slot = symbol;
        }
        let mut dc_counts = [0; 17];
        dc_counts[4] = 15;
        dc_counts[8] = 15;
        dc_counts[16] = 255 - 30;
        let mut ac_counts = [0; 17];
        ac_counts[4] = 8;
        ac_counts[7] = 48;
        ac_counts[10] = 127;
        ac_counts[16] = 63;
        (
            HuffmanTable::derived(&dc_counts, dc_symbols, TableClass::Dc).unwrap(),
            HuffmanTable::derived(&ac_counts, ac_symbols, TableClass::Ac).unwrap(),
        )
    }

    fn entropy_coded(length: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut object = Vec::new();
        while object.len() < length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let [byte, choice, ..] = state.to_be_bytes();
            if choice < 24 {
                object.extend([0xff, 0]);
            } else {
                object.push(byte % 0xc0);
            }
        }
        object.extend([0xff, 0xd9]);
        object
    }

    #[test]
    fn a_clear_stretch_gives_every_block_and_then_the_state_that_reading_byte_by_byte_gives() {
        let (dc, ac) = tables();
        let quantisation = [3; BLOCK_SAMPLES];
        let tables = BlockTables {
            dc: &dc,
            ac: &ac,
            quantisation: &quantisation,
        };
        let mut blocks_read = 0_usize;
        for (length, seed) in [0, 1, 100, 271, 272, 273, 300, 4_000, 16_384, 16_700, 40_000]
            .into_iter()
            .flat_map(|length| (1..9).map(move |seed| (length, seed)))
        {
            let object = entropy_coded(length, seed);
            let (mut stretching, mut plain) = (BitReader::new(), BitReader::new());
            plain.clear = Clear::TooShort;
            let (mut stretching_at, mut plain_at) =
                (ByteCursor::at(&object, 0), ByteCursor::at(&object, 0));
            let (mut stretching_dc, mut plain_dc) = (0, 0);
            for _ in 0..length / 4 + 4 {
                let (mut stretched, mut read) = ([0; BLOCK_SAMPLES], [0; BLOCK_SAMPLES]);
                let ended = plain.decode_block(&mut plain_at, tables, &mut plain_dc, &mut read);
                let stretch_ended = stretching.decode_block(
                    &mut stretching_at,
                    tables,
                    &mut stretching_dc,
                    &mut stretched,
                );
                assert_eq!(stretch_ended.is_ok(), ended.is_ok(), "{length} {seed}");
                if ended.is_err() {
                    break;
                }
                assert_eq!(stretched, read, "{length} {seed}");
                blocks_read = blocks_read.saturating_add(1);
                if blocks_read.is_multiple_of(97) {
                    assert_eq!(
                        stretching.refill_at_a_restart(&mut stretching_at).is_ok(),
                        plain.refill_at_a_restart(&mut plain_at).is_ok()
                    );
                    assert_eq!(stretching.bits_left, plain.bits_left, "{length} {seed}");
                    assert_eq!(stretching.buffer, plain.buffer, "{length} {seed}");
                    assert!(stretching.marker == plain.marker, "{length} {seed}");
                    assert_eq!(stretching_at.position(), plain_at.position());
                    if stretching.marker.is_none() {
                        stretching.clear = Clear::NotLookedFor;
                    }
                }
            }
        }
        assert!(blocks_read > 3_000, "{blocks_read}");
    }

    fn table_of_refinements() -> HuffmanTable {
        let mut symbols = [0; 256];
        for (symbol, slot) in (0..=u8::MAX).zip(symbols.iter_mut()) {
            *slot = (symbol.wrapping_mul(7) << 4) | u8::from(symbol % 5 != 0);
        }
        let mut counts = [0; 17];
        counts[4] = 8;
        counts[7] = 48;
        counts[10] = 127;
        counts[16] = 63;
        HuffmanTable::derived(&counts, symbols, TableClass::Ac).unwrap()
    }

    #[test]
    fn a_clear_stretch_gives_every_band_and_its_nonzero_places_that_reading_byte_by_byte_gives() {
        let table = table_of_refinements();
        let (first, last) = (
            Band::from_to(1, 63, 2, false),
            Band::from_to(1, 63, 1, true),
        );
        let part = Band::from_to(6, 20, 1, true);
        let mut nonzero_blocks = 0_usize;
        for (length, seed) in [100, 300, 4_000, 20_000]
            .into_iter()
            .flat_map(|length| (1..30).map(move |seed| (length, seed)))
        {
            let decoded = [false, true].map(|careful| {
                let mut blocks = vec![([0; BLOCK_SAMPLES], NonzeroPlaces::NONE); 40];
                let mut places_walked = 0;
                for (number, band) in [first, part, last, part, last].into_iter().enumerate() {
                    let object = entropy_coded(length, seed * 31 + number as u64);
                    let (mut reader, mut cursor) = (BitReader::new(), ByteCursor::at(&object, 0));
                    if careful {
                        reader.clear = Clear::TooShort;
                    }
                    for (block, nonzero) in &mut blocks {
                        if reader.blocks_left_as_they_are(&[*nonzero], band) == 1 {
                            continue;
                        }
                        if reader
                            .decode_ac(&mut cursor, &table, block, nonzero, band)
                            .is_err()
                        {
                            break;
                        }
                        places_walked += reader.take_places_walked();
                    }
                }
                (blocks, places_walked)
            });
            for (block, nonzero) in &decoded[0].0 {
                assert_eq!(*nonzero, NonzeroPlaces::of(block));
                nonzero_blocks += usize::from(!nonzero.are_only_the_first());
            }
            let [(clear, walked), (careful, walked_singly)] = decoded;
            assert!(clear == careful, "{length} {seed}");
            assert!(walked > 0 && walked <= walked_singly);
            assert!(walked_singly <= walked * 2);
        }
        assert!(nonzero_blocks > 1_000, "{nonzero_blocks}");
    }
}
