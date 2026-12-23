use debar_matching::{Decoded, DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::compressed_bits::CompressedBytes;
use crate::object::Object;

const HELD_BITS: u32 = 64;
const BYTE_BITS: u32 = 8;
const BYTES_BITS_U64: u64 = 8;
pub const PEEKED_BITS: u32 = 16;
const SYMBOLS_CHARGED_TOGETHER: u64 = 64;
const BYTES_CHARGED_TOGETHER: u64 = 4096;

pub struct PackedBits<'o> {
    bytes: CompressedBytes<'o>,
    held: u64,
    held_count: u32,
    consumed: u64,
    bits_in_the_data: u64,
    a_byte_past_the_data: u64,
    decoding: UnchargedDecoding,
}

struct UnchargedDecoding {
    work: WorkMeter,
    decoded: Decoded,
}

impl UnchargedDecoding {
    #[inline]
    fn add(&mut self, symbols: u64, bytes: u64) -> Result<(), InputError> {
        self.decoded.symbols = self.decoded.symbols.saturating_add(symbols);
        self.decoded.bytes = self.decoded.bytes.saturating_add(bytes);
        if self.decoded.symbols >= SYMBOLS_CHARGED_TOGETHER
            || self.decoded.bytes >= BYTES_CHARGED_TOGETHER
        {
            return self.charge();
        }
        Ok(())
    }

    fn charge(&mut self) -> Result<(), InputError> {
        let decoded = std::mem::take(&mut self.decoded);
        self.work
            .charge_decoding_within_the_budget(DecodingWork::Rar(decoded))
    }
}

impl Drop for UnchargedDecoding {
    fn drop(&mut self) {
        self.work.charge_decoding(DecodingWork::Rar(self.decoded));
    }
}

impl<'o> PackedBits<'o> {
    pub fn new(packed: Object<'o>) -> Self {
        let decoding = UnchargedDecoding {
            work: packed.work(),
            decoded: Decoded::default(),
        };
        let bits_in_the_data = packed.length().saturating_mul(u64::from(BYTE_BITS));
        Self {
            bytes: CompressedBytes::new(packed),
            held: 0,
            held_count: 0,
            consumed: 0,
            bits_in_the_data,
            a_byte_past_the_data: bits_in_the_data.saturating_add(BYTES_BITS_U64),
            decoding,
        }
    }

    pub const fn consumed(&self) -> u64 {
        self.consumed
    }

    pub fn note_symbols_decoded(&mut self, symbols: u64) -> Result<(), InputError> {
        self.decoding.add(symbols, 0)
    }

    pub fn note_bytes_copied(&mut self, bytes: u64) -> Result<(), InputError> {
        self.decoding.add(0, bytes)
    }

    pub const fn beyond_the_data(&self) -> bool {
        self.consumed >= self.a_byte_past_the_data
    }

    pub const fn read_past_the_data(&self) -> bool {
        self.consumed > self.bits_in_the_data
    }

    pub const fn data_left_unread(&self) -> bool {
        self.consumed.div_ceil(BYTES_BITS_U64) < self.bits_in_the_data / BYTES_BITS_U64
    }

    pub fn peek(&mut self, count: u32) -> Result<u32, InputError> {
        self.hold(count)?;
        let shift = HELD_BITS.saturating_sub(count);
        Ok(u32::try_from(self.held.checked_shr(shift).unwrap_or(0)).unwrap_or(0))
    }

    pub fn skip(&mut self, count: u32) {
        self.held = self.held.checked_shl(count).unwrap_or(0);
        self.held_count = self.held_count.saturating_sub(count);
        self.consumed = self.consumed.saturating_add(u64::from(count));
    }

    pub fn bits(&mut self, count: u32) -> Result<u32, InputError> {
        if count == 0 {
            return Ok(0);
        }
        let value = self.peek(count)?;
        self.skip(count);
        Ok(value)
    }

    #[inline]
    pub fn byte(&mut self) -> Result<u8, InputError> {
        if self.held_count == 0 {
            let byte = self.bytes.next_byte()?.unwrap_or(0);
            self.consumed = self.consumed.saturating_add(BYTES_BITS_U64);
            return Ok(byte);
        }
        Ok(u8::try_from(self.bits(BYTE_BITS)?).unwrap_or(0))
    }

    pub fn wide_bits(&mut self, count: u32) -> Result<u64, InputError> {
        let high_count = count.saturating_sub(PEEKED_BITS);
        let high = u64::from(self.bits(high_count)?);
        let low = u64::from(self.bits(count.min(PEEKED_BITS))?);
        Ok(high
            .checked_shl(count.min(PEEKED_BITS))
            .unwrap_or(0)
            .wrapping_add(low))
    }

    pub fn skip_to_a_byte_boundary(&mut self) {
        let partial = u32::try_from(self.consumed & u64::from(BYTE_BITS - 1)).unwrap_or(0);
        if partial != 0 {
            self.skip(BYTE_BITS.saturating_sub(partial));
        }
    }

    fn hold(&mut self, count: u32) -> Result<(), InputError> {
        while self.held_count < count {
            let byte = self.bytes.next_byte()?.unwrap_or(0);
            let shift = HELD_BITS
                .saturating_sub(BYTE_BITS)
                .saturating_sub(self.held_count);
            self.held |= u64::from(byte).checked_shl(shift).unwrap_or(0);
            self.held_count = self.held_count.saturating_add(BYTE_BITS);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn bits_of(bytes: &[u8]) -> PackedBits<'static> {
        PackedBits::new(Object::held(bytes.to_vec(), WorkMeter::unlimited()))
    }

    #[test]
    fn bits_are_read_from_the_high_bit_of_each_byte_first() {
        let mut bits = bits_of(&[0b1010_0000, 0xff]);
        assert_eq!(bits.bits(1).unwrap(), 1);
        assert_eq!(bits.bits(2).unwrap(), 0b01);
        assert_eq!(bits.peek(PEEKED_BITS).unwrap(), 0b0000_0111_1111_1000);
        assert_eq!(bits.consumed(), 3);
        bits.skip_to_a_byte_boundary();
        assert_eq!(bits.consumed(), 8);
        assert_eq!(bits.bits(8).unwrap(), 0xff);
    }

    #[test]
    fn bits_past_the_end_read_as_zero_and_the_byte_after_the_data_is_still_within_reach() {
        let mut bits = bits_of(&[0x80]);
        assert_eq!(bits.wide_bits(15).unwrap(), 0x4000);
        assert!(!bits.beyond_the_data());
        bits.skip(1);
        assert!(bits.beyond_the_data());
    }
}
