const TOP_OF_RANGE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_TOTAL: u16 = 1 << PROBABILITY_BITS;
const ADAPTATION_SHIFT: u32 = 5;

pub const LEARNS: bool = true;
pub const LOOKS: bool = false;

pub struct BitCoder<'i, const LEARNING: bool> {
    range: u32,
    code: u32,
    input: &'i [u8],
    read: usize,
}

impl<'i, const LEARNING: bool> BitCoder<'i, LEARNING> {
    pub const fn new(range: u32, code: u32, input: &'i [u8]) -> Self {
        Self {
            range,
            code,
            input,
            read: 0,
        }
    }

    pub const fn finish(&self) -> (u32, u32, usize) {
        (self.range, self.code, self.read)
    }

    pub fn normalised_after_the_symbol(&mut self) -> bool {
        self.normalise().is_some()
    }

    #[inline]
    pub fn bit(&mut self, probability: &mut u16) -> Option<u32> {
        self.normalise()?;
        let chance = *probability;
        let bound = (self.range >> PROBABILITY_BITS).wrapping_mul(u32::from(chance));
        if self.code < bound {
            self.range = bound;
            if LEARNING {
                *probability =
                    chance.wrapping_add(PROBABILITY_TOTAL.wrapping_sub(chance) >> ADAPTATION_SHIFT);
            }
            Some(0)
        } else {
            self.range = self.range.wrapping_sub(bound);
            self.code = self.code.wrapping_sub(bound);
            if LEARNING {
                *probability = chance.wrapping_sub(chance >> ADAPTATION_SHIFT);
            }
            Some(1)
        }
    }

    #[inline]
    pub fn tree(&mut self, probabilities: &mut [u16], bits: u32) -> Option<u32> {
        let mut node = 1usize;
        for _ in 0..bits {
            let bit = self.bit(probabilities.get_mut(node)?)?;
            node = (node << 1) | usize::try_from(bit).ok()?;
        }
        u32::try_from(node)
            .ok()?
            .checked_sub(1u32.checked_shl(bits)?)
    }

    pub fn reverse_tree(&mut self, probabilities: &mut [u16], bits: u32) -> Option<u32> {
        let mut node = 1usize;
        let mut value = 0u32;
        for place in 0..bits {
            let bit = self.bit(probabilities.get_mut(node)?)?;
            node = (node << 1) | usize::try_from(bit).ok()?;
            value |= bit.checked_shl(place)?;
        }
        Some(value)
    }

    pub fn direct_bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            self.normalise()?;
            self.range >>= 1;
            let bit = if self.code >= self.range {
                self.code = self.code.wrapping_sub(self.range);
                1
            } else {
                0
            };
            value = value.wrapping_shl(1) | bit;
        }
        Some(value)
    }

    #[inline]
    fn normalise(&mut self) -> Option<()> {
        if self.range < TOP_OF_RANGE {
            let byte = *self.input.get(self.read)?;
            self.read = self.read.wrapping_add(1);
            self.range = self.range.wrapping_shl(8);
            self.code = self.code.wrapping_shl(8) | u32::from(byte);
        }
        Some(())
    }
}
