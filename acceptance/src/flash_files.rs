use std::fmt::Write as _;

const STATES: usize = 12;
const POSITION_STATES: usize = 16;
const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + STATES * POSITION_STATES;
const IS_REP_G0: usize = IS_REP + STATES;
const IS_REP0_LONG: usize = IS_REP_G0 + STATES;
const SLOTS: usize = IS_REP0_LONG + STATES * POSITION_STATES;
const MODELLED_DISTANCES: usize = SLOTS + 4 * 64;
const ALIGN: usize = MODELLED_DISTANCES + 115;
const LENGTHS: usize = ALIGN + 16;
const LOW_LENGTHS: usize = 2;
const MIDDLE_LENGTHS: usize = LOW_LENGTHS + POSITION_STATES * 8;
const HIGH_LENGTHS: usize = MIDDLE_LENGTHS + POSITION_STATES * 8;
const LITERALS: usize = LENGTHS + HIGH_LENGTHS + 256;
const TOP_OF_RANGE: u32 = 1 << 24;
const END_MARKER_DISTANCE: usize = 0xFFFF_FFFF;

#[must_use]
pub fn lcg(count: usize, seed: u32) -> Vec<u8> {
    let mut state = u64::from(seed);
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7FFF_FFFF;
            u8::try_from((state >> 16) & 0xFF).unwrap_or(0)
        })
        .collect()
}

pub struct LzmaSymbols {
    literal_context_bits: u32,
    literal_position_bits: u32,
    position_bits: u32,
    probabilities: Vec<u16>,
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    encoded: Vec<u8>,
    decoded: Vec<u8>,
    state: usize,
    rep0: usize,
}

impl Default for LzmaSymbols {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
impl LzmaSymbols {
    #[must_use]
    pub fn new() -> Self {
        let (literal_context_bits, literal_position_bits, position_bits) = (3, 0, 2);
        Self {
            literal_context_bits,
            literal_position_bits,
            position_bits,
            probabilities: vec![
                1024;
                LITERALS + (0x300 << (literal_context_bits + literal_position_bits))
            ],
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            encoded: Vec::new(),
            decoded: Vec::new(),
            state: 0,
            rep0: 1,
        }
    }

    #[must_use]
    pub fn decoded(&self) -> &[u8] {
        &self.decoded
    }

    pub fn literals(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.literal(byte);
        }
    }

    pub fn literal(&mut self, byte: u8) {
        let position = self.decoded.len();
        let position_state = self.position_state();
        self.bit(IS_MATCH + (self.state << 4) + position_state, 0);
        let previous = self.decoded.last().copied().unwrap_or(0);
        let literal_state = ((position & ((1 << self.literal_position_bits) - 1))
            << self.literal_context_bits)
            + (usize::from(previous) >> (8 - self.literal_context_bits));
        let base = LITERALS + 0x300 * literal_state;
        if self.state < 7 {
            self.tree(base, 8, usize::from(byte));
            self.state = if self.state >= 4 { self.state - 3 } else { 0 };
        } else {
            let back = if self.rep0 > position {
                position + position - self.rep0
            } else {
                position - self.rep0
            };
            let mut match_byte = usize::from(self.decoded[back]);
            let mut offset = 0x100;
            let mut symbol = 1;
            for place in (0..8).rev() {
                match_byte <<= 1;
                let match_bit = match_byte & offset;
                let bit = (usize::from(byte) >> place) & 1;
                self.bit(base + offset + match_bit + symbol, bit);
                symbol = (symbol << 1) | bit;
                offset = if bit == 1 {
                    offset & match_bit
                } else {
                    offset & !match_bit
                };
            }
            self.state = if self.state < 10 {
                self.state - 3
            } else {
                self.state - 6
            };
        }
        self.decoded.push(byte);
    }

    pub fn copied_match(&mut self, distance: usize, length: usize) {
        self.encode_match(distance, length);
        for _ in 0..length {
            let byte = self.decoded[self.decoded.len() - self.rep0];
            self.decoded.push(byte);
        }
    }

    pub fn uncopied_match(&mut self, distance: usize, length: usize) {
        self.encode_match(distance, length);
    }

    pub fn push_decoded(&mut self, bytes: &[u8]) {
        self.decoded.extend_from_slice(bytes);
    }

    pub fn end_marker(&mut self) {
        self.encode_match(END_MARKER_DISTANCE, 2);
    }

    pub fn short_rep(&mut self) {
        let position_state = self.position_state();
        self.bit(IS_MATCH + (self.state << 4) + position_state, 1);
        self.bit(IS_REP + self.state, 1);
        self.bit(IS_REP_G0 + self.state, 0);
        self.bit(IS_REP0_LONG + (self.state << 4) + position_state, 0);
    }

    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.encoded
    }

    fn position_state(&self) -> usize {
        self.decoded.len() & ((1 << self.position_bits) - 1)
    }

    fn encode_match(&mut self, distance: usize, length: usize) {
        let position_state = self.position_state();
        self.bit(IS_MATCH + (self.state << 4) + position_state, 1);
        self.bit(IS_REP + self.state, 0);
        let length_value = length - 2;
        if length_value < 8 {
            self.bit(LENGTHS, 0);
            self.tree(
                LENGTHS + LOW_LENGTHS + (position_state << 3),
                3,
                length_value,
            );
        } else if length_value < 16 {
            self.bit(LENGTHS, 1);
            self.bit(LENGTHS + 1, 0);
            self.tree(
                LENGTHS + MIDDLE_LENGTHS + (position_state << 3),
                3,
                length_value - 8,
            );
        } else {
            self.bit(LENGTHS, 1);
            self.bit(LENGTHS + 1, 1);
            self.tree(LENGTHS + HIGH_LENGTHS, 8, length_value - 16);
        }
        let slot = if distance < 4 {
            distance
        } else {
            let top = usize::try_from(usize::BITS - 1 - distance.leading_zeros()).unwrap_or(0);
            2 * top + ((distance >> (top - 1)) & 1)
        };
        self.tree(SLOTS + (length_value.min(3) << 6), 6, slot);
        if slot >= 4 {
            let direct_bits = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << direct_bits;
            let rest = distance - base;
            if slot < 14 {
                self.reverse_tree(MODELLED_DISTANCES + base - slot - 1, direct_bits, rest);
            } else {
                for place in (4..direct_bits).rev() {
                    self.direct((rest >> place) & 1);
                }
                self.reverse_tree(ALIGN, 4, rest & 15);
            }
        }
        self.state = if self.state < 7 { 7 } else { 10 };
        self.rep0 = distance.wrapping_add(1);
    }

    fn bit(&mut self, at: usize, bit: usize) {
        let chance = u32::from(self.probabilities[at]);
        let bound = (self.range >> 11) * chance;
        if bit == 0 {
            self.range = bound;
            self.probabilities[at] = u16::try_from(chance + ((2048 - chance) >> 5)).unwrap_or(0);
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
            self.probabilities[at] = u16::try_from(chance - (chance >> 5)).unwrap_or(0);
        }
        self.normalise();
    }

    fn direct(&mut self, bit: usize) {
        self.range >>= 1;
        if bit == 1 {
            self.low += u64::from(self.range);
        }
        self.normalise();
    }

    fn normalise(&mut self) {
        while self.range < TOP_OF_RANGE {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn tree(&mut self, base: usize, bits: usize, value: usize) {
        let mut node = 1;
        for place in (0..bits).rev() {
            let bit = (value >> place) & 1;
            self.bit(base + node, bit);
            node = (node << 1) | bit;
        }
    }

    fn reverse_tree(&mut self, base: usize, bits: usize, value: usize) {
        let mut node = 1;
        for place in 0..bits {
            let bit = (value >> place) & 1;
            self.bit(base + node, bit);
            node = (node << 1) | bit;
        }
    }

    fn shift_low(&mut self) {
        if self.low < 0xFF00_0000 || self.low >= 1 << 32 {
            let carry = u8::try_from(self.low >> 32).unwrap_or(0);
            let mut pending = self.cache;
            loop {
                self.encoded.push(pending.wrapping_add(carry));
                pending = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = u8::try_from((self.low >> 24) & 0xFF).unwrap_or(0);
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }
}

#[must_use]
pub fn zws(stream: &[u8], declared: u32, dictionary: u32) -> Vec<u8> {
    let mut file = b"ZWS\x0a".to_vec();
    file.extend_from_slice(&declared.to_le_bytes());
    file.extend_from_slice(
        &u32::try_from(stream.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    file.push(0x5D);
    file.extend_from_slice(&dictionary.to_le_bytes());
    file.extend_from_slice(stream);
    file
}

#[must_use]
pub fn cws(stream: &[u8], declared: u32) -> Vec<u8> {
    let mut file = b"CWS\x0a".to_vec();
    file.extend_from_slice(&declared.to_le_bytes());
    file.extend_from_slice(stream);
    file
}

#[must_use]
#[allow(clippy::arithmetic_side_effects)]
pub fn stored_zlib(data: &[u8], block: usize) -> Vec<u8> {
    let mut stream = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = data.chunks(block).collect();
    for (at, chunk) in blocks.iter().enumerate() {
        stream.push(u8::from(at + 1 == blocks.len()));
        let length = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        stream.extend_from_slice(&length.to_le_bytes());
        stream.extend_from_slice(&(length ^ 0xFFFF).to_le_bytes());
        stream.extend_from_slice(chunk);
    }
    let (mut low, mut high) = (1u32, 0u32);
    for &byte in data {
        low = (low + u32::from(byte)) % 65_521;
        high = (high + low) % 65_521;
    }
    stream.extend_from_slice(&((high << 16) | low).to_be_bytes());
    stream
}

#[must_use]
pub fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}
