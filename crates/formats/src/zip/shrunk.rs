use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::read_within;

const BITS_OF_THE_FIRST_CODES: u32 = 9;
const MOST_BITS_OF_A_CODE: u32 = 13;
const CONTROL: u32 = 256;
const LONGER_CODES: u32 = 1;
const PARTIAL_CLEARING: u32 = 2;
const ABOVE_THE_FIRST_FREE_CODE: u32 = 258;
const CODES_LOOKED_AT: u32 = 16;
const CODES_A_CONTROL_TAKES: u32 = 2;

pub fn begins_as_shrunk_data(data: &dyn ObjectBytes) -> Result<bool, InputError> {
    let bits_of_the_codes = CODES_LOOKED_AT
        .saturating_mul(CODES_A_CONTROL_TAKES)
        .saturating_mul(MOST_BITS_OF_A_CODE);
    let start = u64::from(bits_of_the_codes.div_ceil(u8::BITS)).min(data.length());
    let start = read_within(data, 0, start)?.unwrap_or_default();
    let mut codes = Codes {
        bytes: &start,
        at_bit: 0,
        bits: BITS_OF_THE_FIRST_CODES,
    };
    let mut known_below = CONTROL;
    for _ in 0..CODES_LOOKED_AT {
        let Some(code) = codes.next() else {
            return Ok(true);
        };
        if code == CONTROL {
            match codes.next() {
                Some(LONGER_CODES) if codes.bits < MOST_BITS_OF_A_CODE => {
                    codes.bits = codes.bits.saturating_add(1);
                }
                Some(PARTIAL_CLEARING) | None => return Ok(true),
                Some(_) => return Ok(false),
            }
        } else if code < known_below {
            known_below = known_below.saturating_add(1).max(ABOVE_THE_FIRST_FREE_CODE);
        } else {
            return Ok(false);
        }
    }
    Ok(true)
}

struct Codes<'b> {
    bytes: &'b [u8],
    at_bit: usize,
    bits: u32,
}

impl Iterator for Codes<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let mut code = 0;
        for bit in 0..self.bits {
            let byte = self.bytes.get(self.at_bit.checked_div(8)?)?;
            let set =
                u32::from(*byte).checked_shr(u32::try_from(self.at_bit.checked_rem(8)?).ok()?)? & 1;
            code |= set.checked_shl(bit)?;
            self.at_bit = self.at_bit.checked_add(1)?;
        }
        Some(code)
    }
}
