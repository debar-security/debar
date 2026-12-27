use debar_matching::Codec;
use debar_platform::input::{InputError, ObjectBytes};

use crate::compressed_bits::CompressedBytes;
use crate::decoding_tally::DecodingTally;
use crate::object::Object;

const HELD_BITS: u32 = 64;
const BYTE_BITS: u32 = 8;
const BYTES_BITS_U64: u64 = 8;
pub const PEEKED_BITS: u32 = 16;

pub struct PackedBits<'o> {
    bytes: CompressedBytes<'o>,
    held: u64,
    held_count: u32,
    consumed: u64,
    bits_in_the_data: u64,
    a_byte_past_the_data: u64,
    tally: DecodingTally,
}

impl<'o> PackedBits<'o> {
    pub fn new(packed: Object<'o>) -> Self {
        let tally = DecodingTally::new(packed.work(), Codec::Rar);
        let bits_in_the_data = packed.length().saturating_mul(u64::from(BYTE_BITS));
        Self {
            bytes: CompressedBytes::new(packed),
            held: 0,
            held_count: 0,
            consumed: 0,
            bits_in_the_data,
            a_byte_past_the_data: bits_in_the_data.saturating_add(BYTES_BITS_U64),
            tally,
        }
    }

    pub const fn consumed(&self) -> u64 {
        self.consumed
    }

    pub fn bytes_consumed(&self) -> u64 {
        self.consumed.div_ceil(BYTES_BITS_U64)
    }

    pub const fn tally(&mut self) -> &mut DecodingTally {
        &mut self.tally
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
        if self.held_count >= BYTE_BITS {
            return Ok(u8::try_from(self.bits(BYTE_BITS)?).unwrap_or(0));
        }
        let next = u64::from(self.bytes.next_byte()?.unwrap_or(0));
        let after_the_held = HELD_BITS
            .saturating_sub(BYTE_BITS)
            .saturating_sub(self.held_count);
        let held = self.held | next.wrapping_shl(after_the_held);
        let [byte, ..] = held.to_be_bytes();
        self.held = held.wrapping_shl(BYTE_BITS);
        self.consumed = self.consumed.saturating_add(BYTES_BITS_U64);
        self.tally.bytes_taken(1)?;
        Ok(byte)
    }

    pub fn number_least_byte_first(&mut self, bytes: usize) -> Result<u32, InputError> {
        let mut number = [0u8; 4];
        for byte in number.iter_mut().take(bytes) {
            *byte = self.byte()?;
        }
        Ok(u32::from_le_bytes(number))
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
        if self.held_count >= count {
            return Ok(());
        }
        let mut bytes = 0u64;
        while self.held_count < count {
            let byte = self.bytes.next_byte()?.unwrap_or(0);
            let shift = HELD_BITS
                .saturating_sub(BYTE_BITS)
                .saturating_sub(self.held_count);
            self.held |= u64::from(byte).checked_shl(shift).unwrap_or(0);
            self.held_count = self.held_count.saturating_add(BYTE_BITS);
            bytes = bytes.saturating_add(1);
        }
        self.tally.bytes_taken(bytes)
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
    fn every_byte_taken_from_the_packed_data_is_tallied() {
        let mut bits = bits_of(&[1, 2, 3, 4]);
        for (read, taken) in [(8, 1), (1, 2), (7, 2), (16, 4)] {
            bits.bits(read).unwrap();
            assert_eq!(bits.tally().uncharged().bytes_taken, taken);
        }
    }

    #[test]
    fn a_number_of_whole_bytes_is_read_least_byte_first_from_any_bit() {
        let mut bits = bits_of(&[0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        assert_eq!(bits.number_least_byte_first(1).unwrap(), 0x1a);
        assert_eq!(bits.bits(4).unwrap(), 0x2);
        assert_eq!(bits.number_least_byte_first(3).unwrap(), 0xd5_c4b3);
        assert_eq!(bits.number_least_byte_first(4).unwrap(), 0xe0);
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
