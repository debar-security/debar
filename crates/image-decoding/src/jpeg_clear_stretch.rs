use crate::jpeg_entropy::NonzeroPlaces;
use crate::jpeg_entropy::{
    BLOCK_SAMPLES, Band, Block, BlockTables, CoefficientBlock, CoefficientsRead, LAST_COEFFICIENT,
    PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL, SIXTEEN_ZEROS, ZERO_RUN_OF_SIXTEEN, low_half,
    natural_index, refine, set,
};
use crate::jpeg_huffman_tables::{HuffmanTable, LOOKAHEAD_BITS};
use crate::jpeg_segments::{Corrupt, bytes_before_a_mark};

const MARK: u8 = 0xff;
const STUFFING: u8 = 0x00;
pub(crate) const WINDOW_BYTES: usize = 16 * 1024;
const MOST_BYTES_OF_A_BLOCK: usize = BLOCK_SAMPLES * 4;
const BYTES_KEPT_BEHIND: usize = 16;
const BYTES_AHEAD_OF_A_BLOCK: usize = MOST_BYTES_OF_A_BLOCK + BYTES_KEPT_BEHIND;
const FULL_BYTES_BITS: u32 = 0b11_1000;

#[derive(Clone, Copy)]
pub(crate) struct HandedOver {
    pub(crate) buffer: u64,
    pub(crate) unread: u64,
    pub(crate) left: u8,
    pub(crate) position: usize,
}

pub(crate) struct BandRead {
    pub(crate) run_left: i32,
    pub(crate) places_walked: usize,
}

impl BandRead {
    #[inline]
    fn first(run_left: i32, symbols: usize) -> Self {
        Self {
            run_left,
            places_walked: symbols.wrapping_mul(PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL),
        }
    }

    #[inline]
    fn refining(run_left: i32, symbols: usize, band: Band) -> Self {
        let read = Self::first(run_left, symbols);
        Self {
            places_walked: read.places_walked.wrapping_add(band.places()),
            ..read
        }
    }
}

#[derive(Default)]
pub(crate) struct ClearStretch {
    window: Vec<u8>,
    clean_before_the_window: usize,
    raw_at_the_window: usize,
    raw_after_the_window: usize,
    ends_with_the_window: bool,
    earlier_buffer: u64,
    unread: Unread,
}

#[derive(Clone, Copy, Default)]
struct Unread {
    bits: u64,
    left: u32,
    next: usize,
}

impl Unread {
    #[inline]
    fn refill(&mut self, window: &[u8]) {
        let word = window
            .get(self.next..)
            .and_then(|rest| rest.first_chunk::<8>())
            .map_or(0, |bytes| u64::from_be_bytes(*bytes));
        self.bits |= word.wrapping_shr(self.left);
        self.next = self
            .next
            .wrapping_add(usize::try_from(63_u32.wrapping_sub(self.left) >> 3).unwrap_or(0));
        self.left |= FULL_BYTES_BITS;
    }

    #[inline]
    fn peek(self, count: u8) -> usize {
        usize::try_from(
            self.bits
                .wrapping_shr(64_u32.wrapping_sub(u32::from(count))),
        )
        .unwrap_or(0)
    }

    #[inline]
    fn drop(&mut self, count: u32) {
        self.bits = self.bits.wrapping_shl(count);
        self.left = self.left.wrapping_sub(count);
    }

    #[inline]
    fn magnitude_after(self, code: u32, size: u32) -> i32 {
        magnitude_first_in(self.bits.wrapping_shl(code), size)
    }

    #[inline]
    fn take_a_bit(&mut self) -> bool {
        let set = self.bits.leading_ones() != 0;
        self.drop(1);
        set
    }

    #[inline]
    fn refine_each(
        &mut self,
        window: &[u8],
        block: &mut CoefficientBlock,
        places: NonzeroPlaces,
        bit: i16,
    ) {
        for position in places.positions() {
            if self.left == 0 {
                self.refill(window);
            }
            if self.take_a_bit() {
                refine(block, natural_index(position), bit);
            }
        }
    }

    fn end_of_band_run(&mut self, size: usize) -> i32 {
        let size = u32::try_from(size).unwrap_or(0);
        let base = 1_i32.wrapping_shl(size);
        let beyond = self
            .bits
            .wrapping_shr(1)
            .wrapping_shr(63_u32.wrapping_sub(size));
        self.drop(size);
        base.wrapping_add(i32::try_from(beyond).unwrap_or(0))
    }

    #[inline]
    fn step(self, table: &HuffmanTable) -> Result<Step, Corrupt> {
        let step = table.step(self.peek(LOOKAHEAD_BITS));
        if step.is_longer_than_the_lookahead() {
            table.long_step(self.peek(16)).ok_or(Corrupt)
        } else {
            Ok(step)
        }
    }
}

#[inline]
pub(crate) fn magnitude_first_in(bits: u64, size: u32) -> i32 {
    let value =
        i32::try_from(bits.wrapping_shr(1).wrapping_shr(63_u32.wrapping_sub(size))).unwrap_or(0);
    let below_half = i32::from(bits.leading_ones() == 0);
    value.wrapping_sub(below_half.wrapping_mul(1_i32.wrapping_shl(size).wrapping_sub(1)))
}

#[derive(Clone, Copy)]
pub(crate) struct Step(u32);

const CODE_AT: u32 = 8;
const SIZE_AT: u32 = 16;
const RUN_AT: u32 = 20;
const FOUR_BITS: u32 = 15;
const EIGHT_BITS: u32 = 255;

impl Step {
    pub(crate) const LONGER_THAN_THE_LOOKAHEAD: Self = Self(0);

    pub(crate) fn of(code: u8, symbol: u8) -> Self {
        let code = u32::from(code);
        let size = u32::from(symbol) & FOUR_BITS;
        let run = u32::from(symbol >> 4);
        Self(code.wrapping_add(size) | (code << CODE_AT) | (size << SIZE_AT) | (run << RUN_AT))
    }

    #[inline]
    pub(crate) const fn is_longer_than_the_lookahead(self) -> bool {
        self.0 == Self::LONGER_THAN_THE_LOOKAHEAD.0
    }

    #[inline]
    pub(crate) const fn total(self) -> u32 {
        self.0 & EIGHT_BITS
    }

    #[inline]
    pub(crate) const fn code(self) -> u32 {
        (self.0 >> CODE_AT) & EIGHT_BITS
    }

    #[inline]
    pub(crate) const fn size(self) -> u32 {
        (self.0 >> SIZE_AT) & FOUR_BITS
    }

    #[inline]
    pub(crate) fn run(self) -> usize {
        usize::try_from(self.0 >> RUN_AT).unwrap_or(0)
    }

    #[inline]
    pub(crate) fn place_of(self, position: usize, value: i32) -> usize {
        if position <= LAST_COEFFICIENT {
            position
        } else if self.is_seen_whole_as(value) {
            LAST_COEFFICIENT
        } else {
            position & LAST_COEFFICIENT
        }
    }

    pub(crate) fn is_seen_whole_as(self, value: i32) -> bool {
        self.total() <= u32::from(LOOKAHEAD_BITS) && i8::try_from(value).is_ok()
    }

    #[inline]
    pub(crate) const fn symbol(self) -> u32 {
        ((self.0 >> RUN_AT) << 4) | self.size()
    }
}

impl ClearStretch {
    pub(crate) fn begins(object: &[u8], from: HandedOver) -> Option<Self> {
        let mut stretch = Self {
            window: Vec::with_capacity(WINDOW_BYTES),
            raw_at_the_window: from.position,
            raw_after_the_window: from.position,
            earlier_buffer: from.buffer,
            unread: Unread {
                bits: from.unread,
                left: u32::from(from.left),
                next: 0,
            },
            ..Self::default()
        };
        stretch.fill_the_window(object);
        stretch.holds_a_whole_block().then_some(stretch)
    }

    fn holds_a_whole_block(&self) -> bool {
        self.window.len().saturating_sub(self.unread.next) >= BYTES_AHEAD_OF_A_BLOCK
    }

    pub(crate) fn reaches_past_a_block(&mut self, object: &[u8]) -> bool {
        if self.holds_a_whole_block() {
            return true;
        }
        if self.ends_with_the_window {
            return false;
        }
        let behind = self.unread.next.saturating_sub(BYTES_KEPT_BEHIND);
        self.raw_at_the_window = raw_after(object, self.raw_at_the_window, behind);
        self.window.drain(..behind.min(self.window.len()));
        self.clean_before_the_window = self.clean_before_the_window.saturating_add(behind);
        self.unread.next = self.unread.next.saturating_sub(behind);
        self.fill_the_window(object);
        self.holds_a_whole_block()
    }

    fn fill_the_window(&mut self, object: &[u8]) {
        while self.window.len() < WINDOW_BYTES {
            let room = WINDOW_BYTES.saturating_sub(self.window.len());
            let rest = object.get(self.raw_after_the_window..).unwrap_or_default();
            let clean = bytes_before_a_mark(rest.get(..room.min(rest.len())).unwrap_or_default());
            self.window
                .extend_from_slice(rest.get(..clean).unwrap_or_default());
            self.raw_after_the_window = self.raw_after_the_window.saturating_add(clean);
            if clean == room {
                return;
            }
            let Some(marks) = stuffed_mark(rest.get(clean..).unwrap_or_default()) else {
                self.ends_with_the_window = true;
                return;
            };
            self.window.push(MARK);
            self.raw_after_the_window = self.raw_after_the_window.saturating_add(marks);
        }
    }

    pub(crate) fn hand_back(self, object: &[u8]) -> HandedOver {
        let used = self
            .clean_before_the_window
            .saturating_add(self.unread.next)
            .saturating_mul(8);
        let left = usize::try_from(self.unread.left).unwrap_or(0);
        let words = used
            .saturating_add(63)
            .saturating_sub(left)
            .checked_div(32)
            .unwrap_or(0);
        let loaded = words.saturating_mul(4);
        let in_the_window = loaded.saturating_sub(self.clean_before_the_window);
        let buffer = self
            .window
            .get(in_the_window.saturating_sub(loaded.min(8))..in_the_window)
            .unwrap_or_default()
            .iter()
            .fold(self.earlier_buffer, |buffer, byte| {
                buffer.wrapping_shl(8) | u64::from(*byte)
            });
        let left = loaded
            .saturating_mul(8)
            .saturating_add(left)
            .saturating_sub(used);
        let left = u8::try_from(left).unwrap_or(0);
        HandedOver {
            buffer,
            unread: buffer.wrapping_shl(64_u32.wrapping_sub(u32::from(left))),
            left,
            position: raw_after(object, self.raw_at_the_window, in_the_window),
        }
    }

    #[inline]
    pub(crate) fn dc_difference(&mut self, table: &HuffmanTable) -> Result<i32, Corrupt> {
        self.unread.refill(&self.window);
        let step = self.unread.step(table)?;
        let size = step.symbol();
        let difference = if size == 0 {
            0
        } else {
            self.unread.magnitude_after(step.code(), size)
        };
        self.unread.drop(step.code().wrapping_add(size));
        Ok(difference)
    }

    pub(crate) fn first_block(
        &mut self,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        nonzero: &mut NonzeroPlaces,
        band: Band,
    ) -> Result<BandRead, Corrupt> {
        let mut unread = self.unread;
        let window = self.window.as_slice();
        let mut position = usize::from(band.start);
        let mut symbols = 0_usize;
        loop {
            unread.refill(window);
            let step = unread.step(table)?;
            symbols = symbols.wrapping_add(1);
            if step.size() == 0 {
                unread.drop(step.total());
                if step.run() != ZERO_RUN_OF_SIXTEEN {
                    let run = unread.end_of_band_run(step.run());
                    self.unread = unread;
                    return Ok(BandRead::first(run.wrapping_sub(1), symbols));
                }
                position = position.wrapping_add(SIXTEEN_ZEROS);
            } else {
                position = position.wrapping_add(step.run());
                let value = unread.magnitude_after(step.code(), step.size());
                let value_kept = low_half(value).wrapping_mul(band.bit);
                let place = step.place_of(position, value);
                unread.drop(step.total());
                if let Some(slot) = block.get_mut(natural_index(place)) {
                    *slot = value_kept;
                }
                nonzero.mark(place, value_kept);
                position = position.wrapping_add(1);
            }
            if position > usize::from(band.end) {
                self.unread = unread;
                return Ok(BandRead::first(0, symbols));
            }
        }
    }

    pub(crate) fn refine_block(
        &mut self,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        nonzero: &mut NonzeroPlaces,
        band: Band,
        run_so_far: i32,
    ) -> Result<BandRead, Corrupt> {
        let mut unread = self.unread;
        let window = self.window.as_slice();
        let end = usize::from(band.end);
        let mut position = usize::from(band.start);
        let mut run = run_so_far;
        let mut symbols = 0_usize;
        while run == 0 {
            unread.refill(window);
            let step = unread.step(table)?;
            symbols = symbols.wrapping_add(1);
            unread.drop(step.code());
            let newly_nonzero = match step.size() {
                0 if step.run() != ZERO_RUN_OF_SIXTEEN => {
                    run = unread.end_of_band_run(step.run());
                    break;
                }
                0 => 0,
                1 if unread.take_a_bit() => band.bit,
                1 => band.bit.wrapping_neg(),
                _ => return Err(Corrupt),
            };
            if position <= end {
                let reached = nonzero
                    .zero_after_skipping(step.run(), position, end)
                    .unwrap_or(end);
                unread.refine_each(window, block, nonzero.between(position, reached), band.bit);
                position = reached;
            }
            if newly_nonzero != 0 {
                if let Some(slot) = block.get_mut(natural_index(position)) {
                    *slot = newly_nonzero;
                }
                nonzero.mark(position, newly_nonzero);
            }
            position = position.wrapping_add(1);
            if position > end {
                break;
            }
        }
        if run > 0 {
            unread.refine_each(window, block, nonzero.between(position, end), band.bit);
            run = run.wrapping_sub(1);
        }
        self.unread = unread;
        Ok(BandRead::refining(run, symbols, band))
    }

    pub(crate) fn decode_block(
        &mut self,
        tables: BlockTables<'_>,
        dc_prediction: &mut i32,
        block: &mut Block,
    ) -> Result<CoefficientsRead, Corrupt> {
        *dc_prediction = dc_prediction.wrapping_add(self.dc_difference(tables.dc)?);
        let mut unread = self.unread;
        let window = self.window.as_slice();
        block[0] = dc_prediction.wrapping_mul(tables.quantisation[0]);
        let mut read = CoefficientsRead::ONLY_THE_FIRST;
        let mut position = 1_usize;
        while position <= LAST_COEFFICIENT {
            unread.refill(window);
            let step = unread.step(tables.ac)?;
            if step.size() == 0 {
                unread.drop(step.total());
                if step.run() != ZERO_RUN_OF_SIXTEEN {
                    self.unread = unread;
                    read.up_to = position;
                    return Ok(read);
                }
                position = position.wrapping_add(SIXTEEN_ZEROS);
                continue;
            }
            position = position.wrapping_add(step.run());
            let value = unread.magnitude_after(step.code(), step.size());
            let natural = natural_index(step.place_of(position, value));
            let value = value.wrapping_mul(tables.quantised(natural));
            unread.drop(step.total());
            set(block, natural, value);
            read.add(natural);
            position = position.wrapping_add(1);
        }
        self.unread = unread;
        read.up_to = BLOCK_SAMPLES;
        Ok(read)
    }
}

fn stuffed_mark(bytes: &[u8]) -> Option<usize> {
    let marks = bytes.iter().take_while(|byte| **byte == MARK).count();
    (marks > 0 && bytes.get(marks) == Some(&STUFFING)).then(|| marks.saturating_add(1))
}

fn raw_after(object: &[u8], from: usize, clean: usize) -> usize {
    let mut raw = from;
    let mut left = clean;
    while left > 0 {
        let rest = object.get(raw..).unwrap_or_default();
        let run = bytes_before_a_mark(rest.get(..left.min(rest.len())).unwrap_or_default());
        raw = raw.saturating_add(run);
        left = left.saturating_sub(run);
        if left > 0 {
            let Some(marks) = stuffed_mark(rest.get(run..).unwrap_or_default()) else {
                return raw;
            };
            raw = raw.saturating_add(marks);
            left = left.saturating_sub(1);
        }
    }
    raw
}
