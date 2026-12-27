use std::ops::Range;

use debar_platform::input::InputError;

use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_codes::RarCode;

const SAME_FOR_A_WHILE: u16 = 16;
const DISTANCES_AFTER_IT_WITH_THE_SAME: u32 = 15;

#[derive(Default)]
pub struct LowDistances {
    last_given: u32,
    held_for: Range<u32>,
}

impl LowDistances {
    pub fn next(&mut self, code: &RarCode, bits: &mut PackedBits<'_>) -> Result<u32, InputError> {
        if self.held_for.next().is_none() {
            match code.read_from(bits)? {
                SAME_FOR_A_WHILE => self.held_for = 0..DISTANCES_AFTER_IT_WITH_THE_SAME,
                given => self.last_given = u32::from(given),
            }
        }
        Ok(self.last_given)
    }
}
