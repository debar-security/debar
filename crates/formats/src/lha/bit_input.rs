use crate::compressed_bits::CompressedBytes;
use crate::lha::stopped::Stopped;
use crate::object::Object;

const BITS_HELD: u32 = 64;
const ROOM_FOR_A_BYTE: u32 = BITS_HELD - 8;
pub const BITS_SHOWN: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastTheEnd {
    Nothing,
    OneByteOfZeros,
    Zeros,
}

pub struct BitInput<'o> {
    packed: CompressedBytes<'o>,
    held: u64,
    held_count: u32,
    past_the_end: PastTheEnd,
}

impl<'o> BitInput<'o> {
    pub const fn over(packed: Object<'o>, past_the_end: PastTheEnd) -> Self {
        Self {
            packed: CompressedBytes::new(packed),
            held: 0,
            held_count: 0,
            past_the_end,
        }
    }

    pub fn bytes_taken(&self) -> u64 {
        self.packed
            .taken()
            .saturating_sub(u64::from(self.held_count / 8))
    }

    pub fn shown(&mut self) -> Result<u32, Stopped> {
        if self.held_count < BITS_SHOWN {
            self.fill()?;
        }
        Ok(u32::try_from(self.held >> (BITS_HELD - BITS_SHOWN)).unwrap_or(u32::MAX))
    }

    pub fn move_on_by(&mut self, bits: u32) -> Result<(), Stopped> {
        while bits > self.held_count {
            match self.past_the_end {
                PastTheEnd::Nothing => return Err(Stopped::AtTheEndOfTheInput),
                PastTheEnd::OneByteOfZeros => self.past_the_end = PastTheEnd::Nothing,
                PastTheEnd::Zeros => {}
            }
            self.held_count = self.held_count.saturating_add(8);
        }
        self.held = self.held.checked_shl(bits).unwrap_or(0);
        self.held_count = self.held_count.saturating_sub(bits);
        Ok(())
    }

    pub fn bits(&mut self, count: u32) -> Result<u32, Stopped> {
        let value = self
            .shown()?
            .checked_shr(BITS_SHOWN.saturating_sub(count))
            .unwrap_or(0);
        self.move_on_by(count)?;
        Ok(value)
    }

    pub fn bit(&mut self) -> Result<bool, Stopped> {
        Ok(self.bits(1)? == 1)
    }

    pub fn number(&mut self, count: u32) -> Result<usize, Stopped> {
        Ok(usize::try_from(self.bits(count)?).unwrap_or(usize::MAX))
    }

    pub fn byte(&mut self) -> Result<u8, Stopped> {
        Ok(u8::try_from(self.bits(8)?).unwrap_or(u8::MAX))
    }

    fn fill(&mut self) -> Result<(), Stopped> {
        while self.held_count <= ROOM_FOR_A_BYTE {
            let Some(byte) = self.packed.next_byte()? else {
                break;
            };
            self.held |= u64::from(byte)
                .checked_shl(ROOM_FOR_A_BYTE.saturating_sub(self.held_count))
                .unwrap_or(0);
            self.held_count = self.held_count.saturating_add(8);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    fn input(bytes: &[u8], past_the_end: PastTheEnd) -> BitInput<'static> {
        BitInput::over(
            Object::held(bytes.to_vec(), WorkMeter::unlimited()),
            past_the_end,
        )
    }

    #[test]
    fn bits_are_taken_highest_first_and_a_byte_counts_as_taken_with_its_first_bit() {
        let mut bits = input(&[0b1010_0101, 0b1100_0011, 0xff], PastTheEnd::Nothing);
        assert_eq!(bits.bits(3).unwrap(), 0b101);
        assert_eq!(bits.bytes_taken(), 1);
        assert_eq!(bits.bits(5).unwrap(), 0b0_0101);
        assert_eq!(bits.bytes_taken(), 1);
        assert_eq!(bits.bits(9).unwrap(), 0b1_1000_0111);
        assert_eq!(bits.bytes_taken(), 3);
    }

    #[test]
    fn past_the_end_there_is_nothing_or_one_byte_of_zeros_or_zeros_for_ever() {
        for (past_the_end, more) in [
            (PastTheEnd::Nothing, 0),
            (PastTheEnd::OneByteOfZeros, 8),
            (PastTheEnd::Zeros, 100),
        ] {
            let mut bits = input(&[0xff], past_the_end);
            assert_eq!(bits.bits(8).unwrap(), 0xff);
            for _ in 0..more {
                assert_eq!(bits.bits(1).unwrap(), 0);
            }
            let ended = matches!(bits.bits(1), Err(Stopped::AtTheEndOfTheInput));
            assert_eq!(ended, past_the_end != PastTheEnd::Zeros);
            assert_eq!(bits.bytes_taken(), 1);
        }
    }
}
