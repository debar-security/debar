use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::object::Object;

pub const LONGEST_CODE_BITS: u32 = 15;
const CODE_LENGTHS: usize = 16;
const ALIGNED_BITS: u32 = 16;
const QUICK_BITS: u32 = 10;
const QUICK_ENTRIES: usize = 1 << QUICK_BITS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    pub symbol: u16,
    pub bits: u32,
}

pub struct Rar5Code {
    upper_limits: [u32; CODE_LENGTHS],
    first_positions: [u32; CODE_LENGTHS],
    in_code_order: Vec<u16>,
    quick: Vec<Decoded>,
}

impl Rar5Code {
    pub fn of(lengths: &[u8], packed: &Object<'_>) -> Result<Self, InputError> {
        packed
            .work()
            .charge_setup_within_the_budget(SetupWork::CanonicalCodeTable {
                lengths: lengths.len().saturating_add(QUICK_ENTRIES),
            })?;
        let mut counts = [0u32; CODE_LENGTHS];
        for length in lengths {
            if let Some(count) = counts.get_mut(usize::from(*length & 0x0f)) {
                *count = count.saturating_add(1);
            }
        }
        if let Some(no_code) = counts.first_mut() {
            *no_code = 0;
        }
        let mut upper_limits = [0u32; CODE_LENGTHS];
        let mut first_positions = [0u32; CODE_LENGTHS];
        let mut limit = 0u32;
        let mut position = 0u32;
        for bits in 1..CODE_LENGTHS {
            let count = counts.get(bits).copied().unwrap_or(0);
            if let Some(first) = first_positions.get_mut(bits) {
                *first = position;
            }
            position = position.saturating_add(count);
            let shift = ALIGNED_BITS.saturating_sub(u32::try_from(bits).unwrap_or(ALIGNED_BITS));
            limit = limit.saturating_add(count.checked_shl(shift).unwrap_or(0));
            if let Some(upper) = upper_limits.get_mut(bits) {
                *upper = limit;
            }
        }
        let mut in_code_order = vec![0u16; lengths.len()];
        let mut placed = first_positions;
        for (symbol, length) in lengths.iter().enumerate() {
            let length = usize::from(*length & 0x0f);
            if length == 0 {
                continue;
            }
            let Some(at) = placed.get_mut(length) else {
                continue;
            };
            if let Some(slot) = usize::try_from(*at)
                .ok()
                .and_then(|at| in_code_order.get_mut(at))
            {
                *slot = u16::try_from(symbol).unwrap_or(0);
            }
            *at = at.saturating_add(1);
        }
        let mut code = Self {
            upper_limits,
            first_positions,
            in_code_order,
            quick: Vec::with_capacity(QUICK_ENTRIES),
        };
        for prefix in 0..QUICK_ENTRIES {
            let aligned = u32::try_from(prefix).unwrap_or(0) << (ALIGNED_BITS - QUICK_BITS);
            let decoded = code.decoded_slowly(aligned);
            code.quick.push(decoded);
        }
        Ok(code)
    }

    pub fn decoded(&self, next_sixteen_bits: u32) -> Decoded {
        let quick_limit = self
            .upper_limits
            .get(usize::try_from(QUICK_BITS).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        if next_sixteen_bits < quick_limit
            && let Some(decoded) = usize::try_from(next_sixteen_bits >> (ALIGNED_BITS - QUICK_BITS))
                .ok()
                .and_then(|prefix| self.quick.get(prefix))
        {
            return *decoded;
        }
        self.decoded_slowly(next_sixteen_bits)
    }

    fn decoded_slowly(&self, aligned: u32) -> Decoded {
        let bits = (1..LONGEST_CODE_BITS)
            .find(|bits| {
                usize::try_from(*bits)
                    .ok()
                    .and_then(|bits| self.upper_limits.get(bits))
                    .is_some_and(|limit| aligned < *limit)
            })
            .unwrap_or(LONGEST_CODE_BITS);
        let index = usize::try_from(bits).unwrap_or(0);
        let below = index
            .checked_sub(1)
            .and_then(|shorter| self.upper_limits.get(shorter))
            .copied()
            .unwrap_or(0);
        let first = self.first_positions.get(index).copied().unwrap_or(0);
        let position = aligned
            .wrapping_sub(below)
            .checked_shr(ALIGNED_BITS.saturating_sub(bits))
            .unwrap_or(0)
            .saturating_add(first);
        let symbol = usize::try_from(position)
            .ok()
            .and_then(|position| self.in_code_order.get(position))
            .or_else(|| self.in_code_order.first())
            .copied()
            .unwrap_or(0);
        Decoded { symbol, bits }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn code(lengths: &[u8]) -> Rar5Code {
        Rar5Code::of(lengths, &Object::held(Vec::new(), WorkMeter::unlimited())).unwrap()
    }

    #[test]
    fn a_complete_code_is_decoded_canonically_shortest_codes_first() {
        let code = code(&[2, 1, 3, 3]);
        assert_eq!(code.decoded(0x0000), Decoded { symbol: 1, bits: 1 });
        assert_eq!(code.decoded(0x8000), Decoded { symbol: 0, bits: 2 });
        assert_eq!(code.decoded(0xc000), Decoded { symbol: 2, bits: 3 });
        assert_eq!(code.decoded(0xe000), Decoded { symbol: 3, bits: 3 });
    }

    #[test]
    fn a_long_code_is_decoded_past_the_quick_table() {
        let mut lengths = vec![1u8];
        lengths.extend([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 15]);
        let code = code(&lengths);
        assert_eq!(
            code.decoded(0xfffc),
            Decoded {
                symbol: 14,
                bits: 15
            }
        );
        assert_eq!(
            code.decoded(0xfffe),
            Decoded {
                symbol: 15,
                bits: 15
            }
        );
        assert_eq!(
            code.decoded(0xffc0),
            Decoded {
                symbol: 10,
                bits: 11
            }
        );
    }

    #[test]
    fn a_bit_pattern_no_code_covers_decodes_as_a_fixed_symbol() {
        let code = code(&[0, 2, 0, 0]);
        assert_eq!(code.decoded(0x0000), Decoded { symbol: 1, bits: 2 });
        assert_eq!(code.decoded(0x4000).bits, LONGEST_CODE_BITS);
    }
}
