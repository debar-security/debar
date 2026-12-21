use super::{BLOCK_SAMPLES, BitReader, LAST_COEFFICIENT, ZERO_RUN_OF_SIXTEEN, natural_index};
use crate::jpeg_huffman_tables::{HuffmanTable, LOOKAHEAD_BITS};
use crate::jpeg_segments::{ByteCursor, Corrupt};

pub(crate) type CoefficientBlock = [i16; BLOCK_SAMPLES];

const END_OF_BAND_RUN: i32 = ZERO_RUN_OF_SIXTEEN;
const ZEROS_SKIPPED_BY_A_RUN_OF_SIXTEEN: usize = 16;
const ONLY_REFINEMENT_SIZE: i32 = 1;

#[derive(Clone, Copy)]
pub(crate) struct Band {
    pub(crate) start: u8,
    pub(crate) end: u8,
    pub(crate) bit: i16,
}

impl Band {
    pub(crate) fn of(start: u8, end: u8, approximation_low: u8) -> Self {
        Self {
            start,
            end,
            bit: 1_i16.wrapping_shl(u32::from(approximation_low)),
        }
    }
}

impl BitReader {
    pub(crate) fn decode_dc_first(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        prediction: &mut i32,
        bit: i16,
    ) -> Result<i16, Corrupt> {
        let difference = self.dc_difference(cursor, table)?;
        *prediction = prediction.wrapping_add(difference);
        Ok(low_half(*prediction).wrapping_mul(bit))
    }

    pub(crate) fn decode_dc_refinement(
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

    pub(crate) fn decode_ac_first(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        band: Band,
    ) -> Result<(), Corrupt> {
        let mut position = usize::from(band.start);
        loop {
            self.refill(cursor)?;
            let peeked = self.peek(LOOKAHEAD_BITS);
            let short = usize::try_from(peeked)
                .ok()
                .and_then(|peeked| table.short_coefficients.get(peeked))
                .copied()
                .unwrap_or(0);
            if short == 0 {
                let symbol = self.decode_symbol(table, Self::short_code(table, peeked))?;
                let run = symbol >> 4;
                let size = symbol & 15;
                if size != 0 {
                    position = position.wrapping_add(usize::try_from(run).unwrap_or(0));
                    let value = super::extended(self.take_bits(byte_of(size)), size);
                    set(
                        block,
                        natural_index(position & LAST_COEFFICIENT),
                        low_half(value).wrapping_mul(band.bit),
                    );
                    position = position.wrapping_add(1);
                } else if run != END_OF_BAND_RUN {
                    self.eob_run = self.end_of_band_run(run).wrapping_sub(1);
                    return Ok(());
                } else {
                    position = position.wrapping_add(ZEROS_SKIPPED_BY_A_RUN_OF_SIXTEEN);
                }
            } else {
                position =
                    position.wrapping_add(usize::try_from(short.wrapping_shr(4) & 15).unwrap_or(0));
                set(
                    block,
                    natural_index(position.min(LAST_COEFFICIENT)),
                    short.wrapping_shr(8).wrapping_mul(band.bit),
                );
                self.drop_bits(u8::try_from(short & 15).unwrap_or(0));
                position = position.wrapping_add(1);
            }
            if position > usize::from(band.end) {
                return Ok(());
            }
        }
    }

    pub(crate) fn decode_ac_refinement(
        &mut self,
        cursor: &mut ByteCursor<'_>,
        table: &HuffmanTable,
        block: &mut CoefficientBlock,
        band: Band,
    ) -> Result<(), Corrupt> {
        let mut position = band.start;
        if self.eob_run == 0 {
            loop {
                self.refill(cursor)?;
                let looked_up = Self::short_code(table, self.peek(LOOKAHEAD_BITS));
                let symbol = self.decode_symbol(table, looked_up)?;
                let mut zeros_to_skip = symbol >> 4;
                let size = symbol & 15;
                let mut newly_nonzero = 0_i32;
                if size == 0 {
                    if zeros_to_skip != END_OF_BAND_RUN {
                        self.eob_run = self.end_of_band_run(zeros_to_skip);
                        break;
                    }
                } else {
                    if size != ONLY_REFINEMENT_SIZE {
                        return Err(Corrupt);
                    }
                    newly_nonzero = if self.take_bit() {
                        i32::from(band.bit)
                    } else {
                        i32::from(band.bit.wrapping_neg())
                    };
                }
                if position <= band.end {
                    loop {
                        let index = natural_index(usize::from(position) & LAST_COEFFICIENT);
                        let coefficient = coefficient_at(block, index);
                        if coefficient == 0 {
                            zeros_to_skip = zeros_to_skip.wrapping_sub(1);
                            if zeros_to_skip < 0 {
                                break;
                            }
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
                    set(
                        block,
                        natural_index(usize::from(position) & LAST_COEFFICIENT),
                        low_half(newly_nonzero),
                    );
                }
                position = position.wrapping_add(1);
                if position > band.end {
                    break;
                }
            }
        }
        if self.eob_run > 0 {
            let some_ac_is_nonzero = block.iter().skip(1).any(|coefficient| *coefficient != 0);
            if some_ac_is_nonzero {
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

    fn end_of_band_run(&mut self, run_bits: i32) -> i32 {
        let size = byte_of(run_bits);
        let base = 1_i32.wrapping_shl(u32::from(size));
        base.wrapping_add(self.take_bits(size))
    }

    fn take_bit(&mut self) -> bool {
        let set = self.aligned.wrapping_shr(63) == 1;
        self.drop_bits(1);
        set
    }
}

fn refine(block: &mut CoefficientBlock, index: usize, bit: i16) {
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

fn byte_of(value: i32) -> u8 {
    u8::try_from(value & 0xff).unwrap_or(0)
}

pub(crate) fn low_half(value: i32) -> i16 {
    let [low, high, ..] = value.to_le_bytes();
    i16::from_le_bytes([low, high])
}
