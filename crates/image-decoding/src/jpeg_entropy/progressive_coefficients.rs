use super::{
    BLOCK_SAMPLES, BitReader, LAST_COEFFICIENT, NonzeroPlaces,
    PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL, SIXTEEN_ZEROS, ZERO_RUN_OF_SIXTEEN, natural_index,
};
use crate::jpeg_huffman_tables::HuffmanTable;
use crate::jpeg_segments::{ByteCursor, Corrupt, Scan};

pub(crate) type CoefficientBlock = [i16; BLOCK_SAMPLES];

#[derive(Clone, Copy)]
pub(crate) struct Band {
    pub(crate) start: u8,
    pub(crate) end: u8,
    pub(crate) bit: i16,
    refining: bool,
}

impl Band {
    #[cfg(test)]
    pub(crate) const fn from_to(start: u8, end: u8, bit: i16, refining: bool) -> Self {
        Self {
            start,
            end,
            bit,
            refining,
        }
    }

    pub(crate) fn of(scan: &Scan) -> Self {
        Self {
            start: scan.spectral_start,
            end: scan.spectral_end,
            bit: 1_i16.wrapping_shl(u32::from(scan.approximation_low)),
            refining: scan.approximation_high != 0,
        }
    }

    pub(crate) const fn over_the_first(self) -> Self {
        Self { start: 0, ..self }
    }

    pub(crate) fn places(self) -> usize {
        usize::from(self.end)
            .saturating_add(1)
            .saturating_sub(usize::from(self.start))
    }

    pub(crate) const fn holds_the_first(self) -> bool {
        self.start == 0
    }
}

impl BitReader {
    pub(crate) fn blocks_left_as_they_are(
        &mut self,
        nonzero: &[NonzeroPlaces],
        band: Band,
    ) -> usize {
        let of_the_run = usize::try_from(self.eob_run)
            .unwrap_or(0)
            .min(nonzero.len());
        let left = if band.refining {
            nonzero
                .iter()
                .take(of_the_run)
                .take_while(|places| places.are_only_the_first())
                .count()
        } else {
            of_the_run
        };
        self.eob_run = self.eob_run.wrapping_sub(i32::try_from(left).unwrap_or(0));
        left
    }

    pub(crate) fn pass_over_past_the_kept(
        &mut self,
        blocks: usize,
        band: Band,
    ) -> Result<(), Corrupt> {
        if blocks == 0 {
            return Ok(());
        }
        let of_the_run = usize::try_from(self.eob_run).unwrap_or(0);
        if band.refining || of_the_run < blocks {
            return Err(Corrupt);
        }
        self.eob_run = self
            .eob_run
            .wrapping_sub(i32::try_from(blocks).unwrap_or(0));
        Ok(())
    }

    pub(crate) fn decode_dc(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        prediction: &mut i32,
        block: &mut CoefficientBlock,
        band: Band,
    ) -> Result<(), Corrupt> {
        let [first, ..] = block;
        if band.refining {
            return self.decode_dc_refinement(cursor, first, band.bit);
        }
        let difference = if let Some(stretch) = self.clear_past_a_block(cursor) {
            stretch.dc_difference(table)?
        } else {
            self.refill(cursor)?;
            self.dc_difference_from_full_bits(table)?
        };
        *prediction = prediction.wrapping_add(difference);
        *first = low_half(*prediction).wrapping_mul(band.bit);
        Ok(())
    }

    pub(crate) fn decode_ac(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        nonzero: &mut NonzeroPlaces,
        band: Band,
    ) -> Result<(), Corrupt> {
        let run_so_far = self.eob_run;
        if let Some(stretch) = self.clear_past_a_block(cursor) {
            let read = if band.refining {
                stretch.refine_block(table, block, nonzero, band, run_so_far)
            } else {
                stretch.first_block(table, block, nonzero, band)
            };
            let Ok(read) = read else {
                self.count_places_walked(band.places());
                return Err(Corrupt);
            };
            self.eob_run = read.run_left;
            self.count_places_walked(read.places_walked);
            return Ok(());
        }
        if band.refining {
            self.decode_ac_refinement(cursor, table, block, nonzero, band)
        } else {
            self.decode_ac_first(cursor, table, block, nonzero, band)
        }
    }

    fn decode_dc_refinement(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        coefficient: &mut i16,
        bit: i16,
    ) -> Result<(), Corrupt> {
        if self.bits_left < 1 {
            self.refill(cursor)?;
            if self.bits_left < 1 {
                return Err(Corrupt);
            }
        }
        if self.take_bit() {
            *coefficient = coefficient.wrapping_add(bit);
        }
        Ok(())
    }

    fn decode_ac_first(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        nonzero: &mut NonzeroPlaces,
        band: Band,
    ) -> Result<(), Corrupt> {
        let mut position = usize::from(band.start);
        loop {
            self.refill(cursor)?;
            self.count_places_walked_singly(PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL);
            let step = self.step(table)?;
            if step.size() == 0 {
                self.take_code(step)?;
                if step.run() != ZERO_RUN_OF_SIXTEEN {
                    self.eob_run = self.end_of_band_run(step.run()).wrapping_sub(1);
                    return Ok(());
                }
                position = position.wrapping_add(SIXTEEN_ZEROS);
            } else {
                position = position.wrapping_add(step.run());
                let value = self.take_coefficient(step)?;
                let place = step.place_of(position, value);
                let value = low_half(value).wrapping_mul(band.bit);
                set(block, natural_index(place), value);
                nonzero.mark(place, value);
                position = position.wrapping_add(1);
            }
            if position > usize::from(band.end) {
                return Ok(());
            }
        }
    }

    fn decode_ac_refinement(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        nonzero: &mut NonzeroPlaces,
        band: Band,
    ) -> Result<(), Corrupt> {
        self.count_places_walked_singly(band.places());
        let mut position = band.start;
        if self.eob_run == 0 {
            loop {
                self.refill(cursor)?;
                self.count_places_walked_singly(PLACES_WALKED_IN_THE_TIME_OF_A_SYMBOL);
                let step = self.step(table)?;
                self.take_code(step)?;
                let mut zeros_to_skip = step.run();
                let newly_nonzero = match step.size() {
                    0 if step.run() != ZERO_RUN_OF_SIXTEEN => {
                        self.eob_run = self.end_of_band_run(step.run());
                        break;
                    }
                    0 => 0,
                    1 if self.take_bit() => band.bit,
                    1 => band.bit.wrapping_neg(),
                    _ => return Err(Corrupt),
                };
                if position <= band.end {
                    loop {
                        let index = natural_index(usize::from(position) & LAST_COEFFICIENT);
                        let coefficient = coefficient_at(block, index);
                        if coefficient == 0 {
                            if zeros_to_skip == 0 {
                                break;
                            }
                            zeros_to_skip = zeros_to_skip.wrapping_sub(1);
                        } else {
                            if self.bits_left < 1 {
                                self.refill(cursor)?;
                                if self.bits_left < 1 && self.marker.is_some() {
                                    return Err(Corrupt);
                                }
                            }
                            if self.take_bit() {
                                refine(block, index, band.bit);
                            }
                        }
                        if position == band.end {
                            break;
                        }
                        position = position.wrapping_add(1);
                    }
                }
                if newly_nonzero != 0 {
                    let place = usize::from(position) & LAST_COEFFICIENT;
                    set(block, natural_index(place), newly_nonzero);
                    nonzero.mark(place, newly_nonzero);
                }
                position = position.wrapping_add(1);
                if position > band.end {
                    break;
                }
            }
        }
        if self.eob_run > 0 {
            if !nonzero.are_only_the_first() {
                self.refill(cursor)?;
                while position <= band.end {
                    let index = natural_index(usize::from(position) & LAST_COEFFICIENT);
                    if coefficient_at(block, index) != 0 && self.take_bit() {
                        refine(block, index, band.bit);
                    }
                    if self.bits_left < 1 {
                        self.refill(cursor)?;
                    }
                    position = position.wrapping_add(1);
                }
            }
            self.eob_run = self.eob_run.wrapping_sub(1);
        }
        Ok(())
    }

    fn end_of_band_run(&mut self, run_bits: usize) -> i32 {
        let size = u8::try_from(run_bits).unwrap_or(0);
        let base = 1_i32.wrapping_shl(u32::from(size));
        base.wrapping_add(self.take_bits(size))
    }

    fn take_bit(&mut self) -> bool {
        let set = self.aligned.wrapping_shr(63) == 1;
        self.drop_bits(1);
        set
    }
}

pub(crate) fn refine(block: &mut CoefficientBlock, index: usize, bit: i16) {
    if let Some(coefficient) = block.get_mut(index)
        && *coefficient & bit == 0
    {
        *coefficient = if *coefficient >= 0 {
            coefficient.wrapping_add(bit)
        } else {
            coefficient.wrapping_sub(bit)
        };
    }
}

fn coefficient_at(block: &CoefficientBlock, index: usize) -> i16 {
    block.get(index).copied().unwrap_or(0)
}

fn set(block: &mut CoefficientBlock, index: usize, value: i16) {
    if let Some(slot) = block.get_mut(index) {
        *slot = value;
    }
}

pub(crate) fn low_half(value: i32) -> i16 {
    let [low, high, ..] = value.to_le_bytes();
    i16::from_le_bytes([low, high])
}
