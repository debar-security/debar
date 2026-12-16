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
const LZMA2_PROPERTIES: u8 = 0x5D;
const LARGEST_STORED_CHUNK: usize = 64 * 1024;
const STORED_RESETTING_THE_DICTIONARY: u8 = 0x01;
const STORED_KEEPING_THE_DICTIONARY: u8 = 0x02;
const LZMA_CHUNK: u8 = 0x80;
const RESETTING_THE_STATE_WITH_PROPERTIES: u8 = 2 << 5;
const END_OF_LZMA2: u8 = 0x00;
pub const LARGEST_LZMA2_CHUNK: usize = 2 * 1024 * 1024;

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
    older_distances: [usize; 3],
    older_repeats_at: usize,
    repeat_lengths_at: usize,
}

impl Default for LzmaSymbols {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaSymbols {
    #[must_use]
    pub fn new() -> Self {
        Self::with_properties(3, 0, 2)
    }

    #[must_use]
    pub fn with_properties(
        literal_context_bits: u32,
        literal_position_bits: u32,
        position_bits: u32,
    ) -> Self {
        let older_repeats_at = LITERALS + (0x300 << (literal_context_bits + literal_position_bits));
        let repeat_lengths_at = older_repeats_at + 2 * STATES;
        Self {
            literal_context_bits,
            literal_position_bits,
            position_bits,
            probabilities: vec![1024; repeat_lengths_at + HIGH_LENGTHS + 256],
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            encoded: Vec::new(),
            decoded: Vec::new(),
            state: 0,
            rep0: 1,
            older_distances: [1; 3],
            older_repeats_at,
            repeat_lengths_at,
        }
    }

    #[must_use]
    pub fn after_a_match(&self) -> bool {
        self.state >= 7
    }

    #[must_use]
    pub fn distances(&self) -> [usize; 4] {
        [
            self.rep0,
            self.older_distances[0],
            self.older_distances[1],
            self.older_distances[2],
        ]
    }

    #[must_use]
    pub fn properties(&self) -> u8 {
        u8::try_from(
            (self.position_bits * 5 + self.literal_position_bits) * 9 + self.literal_context_bits,
        )
        .unwrap()
    }

    pub fn copied_repeat(&mut self, older: usize, length: usize) {
        let position_state = self.position_state();
        self.bit(IS_MATCH + (self.state << 4) + position_state, 1);
        self.bit(IS_REP + self.state, 1);
        if older == 0 {
            self.bit(IS_REP_G0 + self.state, 0);
            self.bit(IS_REP0_LONG + (self.state << 4) + position_state, 1);
        } else {
            self.bit(IS_REP_G0 + self.state, 1);
            let second = self.older_repeats_at + self.state;
            let third = second + STATES;
            if older == 1 {
                self.bit(second, 0);
            } else {
                self.bit(second, 1);
                self.bit(third, usize::from(older == 3));
            }
            let mut distances = [
                self.rep0,
                self.older_distances[0],
                self.older_distances[1],
                self.older_distances[2],
            ];
            distances[..=older].rotate_right(1);
            self.rep0 = distances[0];
            self.older_distances = [distances[1], distances[2], distances[3]];
        }
        self.length(self.repeat_lengths_at, length - 2, position_state);
        self.state = if self.state < 7 { 8 } else { 11 };
        self.copy(length);
    }

    pub fn copied_short_rep(&mut self) {
        self.short_rep();
        self.state = if self.state < 7 { 9 } else { 11 };
        self.copy(1);
    }

    fn copy(&mut self, length: usize) {
        for _ in 0..length {
            let byte = self.decoded[self.decoded.len() - self.rep0];
            self.decoded.push(byte);
        }
    }

    #[must_use]
    pub fn packed_so_far(&self) -> usize {
        self.encoded.len()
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
        self.copy(length);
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

    fn finish_the_range_coder(&mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.low = 0;
        self.range = u32::MAX;
        self.cache = 0;
        self.cache_size = 1;
        std::mem::take(&mut self.encoded)
    }

    fn position_state(&self) -> usize {
        self.decoded.len() & ((1 << self.position_bits) - 1)
    }

    fn encode_match(&mut self, distance: usize, length: usize) {
        let position_state = self.position_state();
        self.bit(IS_MATCH + (self.state << 4) + position_state, 1);
        self.bit(IS_REP + self.state, 0);
        let length_value = length - 2;
        self.length(LENGTHS, length_value, position_state);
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
        self.older_distances = [self.rep0, self.older_distances[0], self.older_distances[1]];
        self.rep0 = distance.wrapping_add(1);
    }

    fn length(&mut self, coder: usize, length_value: usize, position_state: usize) {
        if length_value < 8 {
            self.bit(coder, 0);
            self.tree(coder + LOW_LENGTHS + (position_state << 3), 3, length_value);
        } else if length_value < 16 {
            self.bit(coder, 1);
            self.bit(coder + 1, 0);
            self.tree(
                coder + MIDDLE_LENGTHS + (position_state << 3),
                3,
                length_value - 8,
            );
        } else {
            self.bit(coder, 1);
            self.bit(coder + 1, 1);
            self.tree(coder + HIGH_LENGTHS, 8, length_value - 16);
        }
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

pub struct Lzma2Chunks {
    pub symbols: LzmaSymbols,
    data: Vec<u8>,
    chunk_starts_at: usize,
    lzma_chunks: usize,
}

impl Default for Lzma2Chunks {
    fn default() -> Self {
        Self::new()
    }
}

impl Lzma2Chunks {
    #[must_use]
    pub fn new() -> Self {
        Self {
            symbols: LzmaSymbols::new(),
            data: Vec::new(),
            chunk_starts_at: 0,
            lzma_chunks: 0,
        }
    }

    pub fn stored(&mut self, bytes: &[u8]) {
        assert_eq!(
            self.lzma_chunks, 0,
            "stored chunks come before every LZMA chunk"
        );
        for piece in bytes.chunks(LARGEST_STORED_CHUNK) {
            self.data.push(if self.symbols.decoded().is_empty() {
                STORED_RESETTING_THE_DICTIONARY
            } else {
                STORED_KEEPING_THE_DICTIONARY
            });
            self.data
                .extend_from_slice(&u16::try_from(piece.len() - 1).unwrap().to_be_bytes());
            self.data.extend_from_slice(piece);
            self.symbols.push_decoded(piece);
        }
        self.chunk_starts_at = self.symbols.decoded().len();
    }

    #[must_use]
    pub fn unpacked_in_the_chunk(&self) -> usize {
        self.symbols.decoded().len() - self.chunk_starts_at
    }

    pub fn end_the_chunk(&mut self) {
        let unpacked = self.unpacked_in_the_chunk();
        if unpacked == 0 {
            return;
        }
        assert!(
            unpacked <= LARGEST_LZMA2_CHUNK,
            "{unpacked} bytes in one chunk"
        );
        let packed = self.symbols.finish_the_range_coder();
        let mode = if self.lzma_chunks == 0 {
            RESETTING_THE_STATE_WITH_PROPERTIES
        } else {
            0
        };
        let unpacked_less_one = unpacked - 1;
        self.data
            .push(LZMA_CHUNK | mode | u8::try_from(unpacked_less_one >> 16).unwrap());
        self.data.extend_from_slice(
            &u16::try_from(unpacked_less_one & 0xFFFF)
                .unwrap()
                .to_be_bytes(),
        );
        self.data
            .extend_from_slice(&u16::try_from(packed.len() - 1).unwrap().to_be_bytes());
        if self.lzma_chunks == 0 {
            self.data.push(LZMA2_PROPERTIES);
        }
        self.data.extend_from_slice(&packed);
        self.lzma_chunks += 1;
        self.chunk_starts_at = self.symbols.decoded().len();
    }

    #[must_use]
    pub fn finish(mut self) -> (Vec<u8>, Vec<u8>) {
        self.end_the_chunk();
        self.data.push(END_OF_LZMA2);
        (self.data, self.symbols.decoded)
    }
}
