use debar_platform::input::InputError;

use crate::compressed_bits::CompressedBytes;
use crate::object::Object;

pub const BITS_SHOWN: u32 = 16;
const BITS_HELD: u32 = 64;
const FULL_ENOUGH: u32 = BITS_HELD - 8;

pub struct BitWindow<'o> {
    packed: CompressedBytes<'o>,
    present: u64,
    declared: u64,
    held: u64,
    held_count: u32,
    moved_on: u64,
    stands_still: bool,
}

impl<'o> BitWindow<'o> {
    pub fn over(packed: Object<'o>, present: u64, declared: u64) -> Result<Self, InputError> {
        let mut window = Self {
            packed: CompressedBytes::new(packed),
            present,
            declared,
            held: 0,
            held_count: 0,
            moved_on: 0,
            stands_still: false,
        };
        window.fill()?;
        Ok(window)
    }

    #[inline]
    pub fn shown(&self) -> u16 {
        u16::try_from(self.held >> (BITS_HELD - BITS_SHOWN)).unwrap_or(u16::MAX)
    }

    pub const fn stands_still(&self) -> bool {
        self.stands_still
    }

    pub const fn stand_still(&mut self) {
        self.stands_still = true;
    }

    pub fn bytes_taken(&self) -> u64 {
        self.bytes_wanted().min(self.declared).min(self.present)
    }

    #[inline]
    pub fn move_on_by(&mut self, bits: u32) -> Result<(), InputError> {
        if self.stands_still {
            return Ok(());
        }
        self.held = self.held.checked_shl(bits).unwrap_or(0);
        self.held_count = self.held_count.saturating_sub(bits);
        self.moved_on = self.moved_on.saturating_add(u64::from(bits));
        self.fill()
    }

    #[inline]
    pub fn take(&mut self, bits: u32) -> Result<u16, InputError> {
        let value = u32::from(self.shown())
            .checked_shr(BITS_SHOWN.saturating_sub(bits))
            .unwrap_or(0);
        self.move_on_by(bits)?;
        Ok(u16::try_from(value).unwrap_or(u16::MAX))
    }

    fn bytes_wanted(&self) -> u64 {
        self.moved_on
            .saturating_add(u64::from(BITS_SHOWN))
            .div_ceil(8)
    }

    fn fill(&mut self) -> Result<(), InputError> {
        self.stands_still = self.present < self.declared && self.bytes_wanted() > self.present;
        if self.held_count >= BITS_SHOWN {
            return Ok(());
        }
        while self.held_count <= FULL_ENOUGH {
            let byte = self.packed.next_byte()?.unwrap_or(0);
            self.held |= u64::from(byte)
                .checked_shl(FULL_ENOUGH.saturating_sub(self.held_count))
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

    fn window(bytes: &[u8], declared: u64) -> BitWindow<'static> {
        let packed = Object::held(bytes.to_vec(), WorkMeter::unlimited());
        BitWindow::over(packed, u64::try_from(bytes.len()).unwrap(), declared).unwrap()
    }

    #[test]
    fn bits_are_taken_from_the_highest_down_and_zeros_follow_the_declared_bytes() {
        let mut bits = window(&[0b1010_0101, 0b1100_0011], 2);
        assert_eq!(bits.shown(), 0b1010_0101_1100_0011);
        assert_eq!(bits.bytes_taken(), 2);
        assert_eq!(bits.take(3).unwrap(), 0b101);
        assert_eq!(bits.take(0).unwrap(), 0);
        assert_eq!(bits.take(6).unwrap(), 0b00_1011);
        assert_eq!(bits.take(16).unwrap(), 0b1000_0110_0000_0000);
        assert!(!bits.stands_still());
        assert_eq!(bits.bytes_taken(), 2);
    }

    #[test]
    fn bytes_are_taken_as_soon_as_a_bit_of_them_is_shown() {
        let mut bits = window(&[0xff; 100], 100);
        for (moved, taken) in [(0, 2), (1, 3), (7, 3), (1, 4), (16, 6)] {
            bits.move_on_by(moved).unwrap();
            assert_eq!(bits.bytes_taken(), taken);
        }
    }

    #[test]
    fn a_window_past_the_end_of_the_file_shows_what_was_left_and_moves_no_more() {
        let mut bits = window(&[0xff, 0xff, 0xf0], 4);
        bits.move_on_by(8).unwrap();
        assert!(!bits.stands_still());
        assert_eq!(bits.shown(), 0xfff0);
        bits.move_on_by(4).unwrap();
        assert!(bits.stands_still());
        assert_eq!(bits.shown(), 0xff00);
        bits.move_on_by(4).unwrap();
        assert_eq!(bits.shown(), 0xff00);
        assert_eq!(bits.bytes_taken(), 3);
        assert!(window(&[0xff], 2).stands_still());
    }
}
