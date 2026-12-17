const TOP_OF_RANGE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_TOTAL: u16 = 1 << PROBABILITY_BITS;
const ADAPTATION_SHIFT: u32 = 5;
const BYTE_LEAVES: usize = 0x100;

pub const LEARNS: bool = true;
pub const LOOKS: bool = false;

pub struct BitCoder<'i, const LEARNING: bool> {
    range: u32,
    code: u32,
    input: &'i [u8],
    read: usize,
    ran_out: bool,
}

impl<'i, const LEARNING: bool> BitCoder<'i, LEARNING> {
    pub const fn new(range: u32, code: u32, input: &'i [u8]) -> Self {
        Self {
            range,
            code,
            input,
            read: 0,
            ran_out: false,
        }
    }

    pub const fn finish(&self) -> (u32, u32, usize) {
        (self.range, self.code, self.read)
    }

    pub const fn unread(&self) -> usize {
        self.input.len().saturating_sub(self.read)
    }

    pub const fn finished_cleanly(&self) -> bool {
        self.code == 0
    }

    pub fn normalised_after_the_symbol(&mut self) -> bool {
        self.normalise();
        !self.ran_out
    }

    #[inline]
    pub fn bit(&mut self, probability: &mut u16) -> u32 {
        self.normalise();
        let chance = *probability;
        let bound = (self.range >> PROBABILITY_BITS).wrapping_mul(u32::from(chance));
        if self.code < bound {
            self.range = bound;
            if LEARNING {
                *probability =
                    chance.wrapping_add(PROBABILITY_TOTAL.wrapping_sub(chance) >> ADAPTATION_SHIFT);
            }
            0
        } else {
            self.range = self.range.wrapping_sub(bound);
            self.code = self.code.wrapping_sub(bound);
            if LEARNING {
                *probability = chance.wrapping_sub(chance >> ADAPTATION_SHIFT);
            }
            1
        }
    }

    #[inline]
    pub fn tree<const LEAVES: usize>(&mut self, probabilities: &mut [u16; LEAVES]) -> u32 {
        let mut node = 1usize;
        while let Some(probability) = probabilities.get_mut(node) {
            node = (node << 1) | usize::from(self.bit(probability) == 1);
        }
        u32::try_from(node.wrapping_sub(LEAVES)).unwrap_or(0)
    }

    #[inline]
    pub fn byte_tree(&mut self, probabilities: &mut [u16; BYTE_LEAVES]) -> u8 {
        let mut node = 1usize;
        while let Some(probability) = probabilities.get_mut(node) {
            node = (node << 1) | usize::from(self.bit(probability) == 1);
        }
        let [low, ..] = node.to_le_bytes();
        low
    }

    pub fn reverse_tree(&mut self, probabilities: &mut [u16], bits: u32) -> Option<u32> {
        let mut node = 1usize;
        let mut value = 0u32;
        for place in 0..bits {
            let bit = self.bit(probabilities.get_mut(node)?);
            node = (node << 1) | usize::from(bit == 1);
            value |= bit.checked_shl(place)?;
        }
        Some(value)
    }

    pub fn direct_bits(&mut self, count: u32) -> u32 {
        let mut value = 0u32;
        for _ in 0..count {
            self.normalise();
            self.range >>= 1;
            let bit = if self.code >= self.range {
                self.code = self.code.wrapping_sub(self.range);
                1
            } else {
                0
            };
            value = value.wrapping_shl(1) | bit;
        }
        value
    }

    #[inline]
    fn normalise(&mut self) {
        if self.range < TOP_OF_RANGE {
            let byte = if let Some(byte) = self.input.get(self.read) {
                *byte
            } else {
                self.ran_out = true;
                0
            };
            self.read = self.read.wrapping_add(1);
            self.range = self.range.wrapping_shl(8);
            self.code = self.code.wrapping_shl(8) | u32::from(byte);
        }
    }
}
