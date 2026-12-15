use crate::upack_packed_executables::locations::{
    Location, UpackImage, before_in_memory, widened, wrapped_to_the_address_space,
};

const TOP_OF_THE_RANGE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_ONE: u32 = 0x800;
const ADAPTATION_SHIFT: u32 = 5;
const FAILED_BIT: u32 = u32::MAX;

const IS_MATCH_AT: Location = 0x58;
const IS_REPEAT_AT: Location = 0x88;
const IS_REPEAT0_AT: Location = 0xb8;
const IS_REPEAT0_LONG_AT: Location = 0xe8;
const IS_REPEAT1_AT: Location = 0x118;
const IS_REPEAT2_AT: Location = 0x148;
const DISTANCE_SPECIAL_AT: Location = 0x178;
const DISTANCE_SLOTS_AT: Location = 0x378;
const REPEAT_LENGTHS_AT: Location = 0x778;
const MATCH_LENGTHS_AT: Location = 0xbc0;
const LITERALS_AT: u32 = 0x1008;
const ALIGNMENT_AT: Location = 0x18;
const LITERAL_CONTEXT_BYTES: u32 = 0xc00;
const REPEAT_DISTANCES_FROM: usize = 2;
const STATE_WORDS: usize = 6;
const DISTANCE_SLOTS: u32 = 0x40;
const LITERAL_SYMBOLS: u32 = 0x100;
const DIRECT_DISTANCE_SLOT: u32 = 4;
const MOST_SPECIAL_DISTANCE_BITS: u32 = 5;
const ALIGNMENT_BITS: u32 = 4;
const LONGEST_LENGTH_STATE: u32 = 3;
const LITERAL_STATES_BEFORE_SHORT: u32 = 4;
const LITERAL_STATES_BEFORE_LONG: u32 = 10;
const FIRST_STATE_AFTER_A_LITERAL: u32 = 7;
const STATE_AFTER_A_MATCH: u32 = 8;
const STATE_AFTER_A_MATCH_ONCE_MATCHED: u32 = 11;

#[derive(Clone, Copy)]
pub struct DecoderStart {
    pub probabilities: Location,
    pub out: Location,
    pub end: Location,
    pub shift: u32,
    pub input: Location,
}

struct RangeDecoder {
    input: Location,
    range: u32,
    low: u32,
}

impl RangeDecoder {
    fn bit(&mut self, image: &mut UpackImage<'_, '_>, probability_at: Location) -> Option<u32> {
        image.contained(probability_at, 4)?;
        image.contained(self.input, 4)?;
        let probability = image.word(probability_at)?;
        let bound = (self.range >> PROBABILITY_BITS).wrapping_mul(probability);
        let code = image.big_endian_word(self.input)?.wrapping_sub(self.low);
        let (bit, adapted) = if code < bound {
            self.range = bound;
            (
                0,
                probability
                    .wrapping_add(PROBABILITY_ONE.wrapping_sub(probability) >> ADAPTATION_SHIFT),
            )
        } else {
            self.low = self.low.wrapping_add(bound);
            self.range = self.range.wrapping_sub(bound);
            (1, probability.wrapping_sub(probability >> ADAPTATION_SHIFT))
        };
        image.put_word(probability_at, adapted)?;
        self.normalise();
        Some(bit)
    }

    fn direct_bit(&mut self, image: &mut UpackImage<'_, '_>) -> Option<u32> {
        let code = image.big_endian_word(self.input)?.wrapping_sub(self.low);
        self.range >>= 1;
        let bit = if code >= self.range {
            self.low = self.low.wrapping_add(self.range);
            1
        } else {
            0
        };
        self.normalise();
        Some(bit)
    }

    const fn normalise(&mut self) {
        if self.range < TOP_OF_THE_RANGE {
            self.low = self.low.wrapping_shl(8);
            self.range = self.range.wrapping_shl(8);
            self.input = self.input.wrapping_add(1);
        }
    }

    fn bit_or_one(&mut self, image: &mut UpackImage<'_, '_>, probability_at: Location) -> u32 {
        self.bit(image, probability_at).unwrap_or(1)
    }

    fn tree(
        &mut self,
        image: &mut UpackImage<'_, '_>,
        start: u32,
        limit: u32,
        nodes_at: Location,
    ) -> Option<u32> {
        let mut node = start;
        loop {
            let bit = self.bit(image, nodes_at.wrapping_add(widened(node.wrapping_mul(4))))?;
            node = node.wrapping_mul(2).wrapping_add(bit);
            if node >= limit {
                return Some(node.wrapping_sub(limit));
            }
        }
    }

    fn length(&mut self, image: &mut UpackImage<'_, '_>, coder_at: Location) -> Option<u32> {
        let (start, limit) = if self.bit_or_one(image, coder_at) == 0 {
            (1, 8)
        } else if self.bit_or_one(image, coder_at.wrapping_add(4)) == 0 {
            (9, 8)
        } else {
            (0x11, 0x100)
        };
        let nodes_at = coder_at
            .wrapping_add(4)
            .wrapping_add(widened(start).wrapping_mul(4));
        let value = self.tree(image, 1, limit, nodes_at)?;
        Some(start.wrapping_add(value))
    }

    fn distance(
        &mut self,
        image: &mut UpackImage<'_, '_>,
        probabilities: Location,
        length: u32,
    ) -> Option<u32> {
        let length_state = length.wrapping_sub(1).min(LONGEST_LENGTH_STATE);
        let slots_at = probabilities
            .wrapping_add(DISTANCE_SLOTS_AT)
            .wrapping_add(widened(length_state.wrapping_mul(0x100)));
        let slot = self.tree(image, 1, DISTANCE_SLOTS, slots_at)?;
        if slot < DIRECT_DISTANCE_SLOT {
            return Some(slot.wrapping_add(1));
        }
        let mut bits = (slot >> 1).wrapping_sub(1);
        let mut distance = (2 | (slot & 1)).wrapping_shl(bits);
        let mut nodes_at = probabilities
            .wrapping_add(widened(distance.wrapping_mul(4)))
            .wrapping_add(DISTANCE_SPECIAL_AT);
        if bits > MOST_SPECIAL_DISTANCE_BITS {
            let mut direct: u32 = 0;
            for _ in 0..bits.wrapping_sub(ALIGNMENT_BITS) {
                direct = direct.wrapping_shl(1) | self.direct_bit(image)?;
            }
            distance = distance.wrapping_add(direct.wrapping_shl(ALIGNMENT_BITS));
            nodes_at = probabilities.wrapping_add(ALIGNMENT_AT);
            bits = ALIGNMENT_BITS;
        }
        let mut coded = self.tree(image, 1, 1u32.wrapping_shl(bits), nodes_at)?;
        let mut reversed: u32 = 0;
        for _ in 0..bits {
            reversed = reversed.wrapping_mul(2).wrapping_add(coded & 1);
            coded >>= 1;
        }
        Some(distance.wrapping_add(reversed).wrapping_add(1))
    }
}

pub fn decoded(image: &mut UpackImage<'_, '_>, start: &DecoderStart) -> Option<()> {
    let probabilities = start.probabilities;
    let mut words = [0u32; STATE_WORDS];
    for (index, word) in (0u8..).zip(words.iter_mut()) {
        *word = image.word(probabilities.wrapping_add(Location::from(index).wrapping_mul(4)))?;
    }
    let [range, low, ..] = words;
    let mut repeats: [u32; 4] = words.get(REPEAT_DISTANCES_FROM..)?.try_into().ok()?;
    let mut coder = RangeDecoder {
        input: start.input,
        range,
        low,
    };
    let mut state: u32 = 0;
    let mut match_mode = false;
    let mut at = start.out;
    loop {
        image.charge(1)?;
        let row = probabilities.wrapping_add(widened(state.wrapping_mul(4)));
        let value = if coder.bit_or_one(image, row.wrapping_add(IS_MATCH_AT)) == 0 {
            state = literal_state(state);
            let literal = literal(image, &mut coder, start, at, match_mode, repeats[0])?;
            match_mode = false;
            literal
        } else {
            let after = if state >= FIRST_STATE_AFTER_A_LITERAL {
                STATE_AFTER_A_MATCH_ONCE_MATCHED
            } else {
                STATE_AFTER_A_MATCH
            };
            let rowed = |offset: Location| row.wrapping_add(offset);
            let (distance, length) = if coder.bit_or_one(image, rowed(IS_REPEAT_AT)) == 0 {
                state = after.wrapping_sub(1);
                repeats = [repeats[0], repeats[0], repeats[1], repeats[2]];
                let length = coder.length(image, probabilities.wrapping_add(MATCH_LENGTHS_AT))?;
                let distance = coder.distance(image, probabilities, length)?;
                (distance, length)
            } else {
                state = after;
                let distance = if coder.bit_or_one(image, rowed(IS_REPEAT0_AT)) == 1 {
                    if coder.bit_or_one(image, rowed(IS_REPEAT1_AT)) == 1 {
                        let third = coder.bit(image, rowed(IS_REPEAT2_AT));
                        let mut distance = repeats[2];
                        repeats = [repeats[0], repeats[0], repeats[1], repeats[3]];
                        if third != Some(0) {
                            (distance, repeats[3]) = (repeats[3], distance);
                        }
                        distance
                    } else {
                        let distance = repeats[1];
                        repeats[1] = repeats[0];
                        distance
                    }
                } else if coder.bit_or_one(image, rowed(IS_REPEAT0_LONG_AT)) == 0 {
                    state |= 1;
                    let byte = image.byte(at.wrapping_sub(widened(repeats[0])))?;
                    image.put(at, byte)?;
                    at = at.wrapping_add(1);
                    match_mode = true;
                    if before_in_memory(at, start.end) {
                        continue;
                    }
                    return Some(());
                } else {
                    repeats[0]
                };
                let length = coder.length(image, probabilities.wrapping_add(REPEAT_LENGTHS_AT))?;
                (distance, length)
            };
            image.contained(at, u64::from(length))?;
            let from = at.wrapping_sub(widened(distance));
            image.contained(from, u64::from(length).wrapping_add(1))?;
            repeats[0] = distance;
            for _ in 0..length {
                let byte = image.byte(at.wrapping_sub(widened(distance)))?;
                image.put(at, byte)?;
                at = at.wrapping_add(1);
            }
            match_mode = true;
            image.byte(at.wrapping_sub(widened(distance)))?
        };
        image.put(at, value)?;
        at = at.wrapping_add(1);
        if !before_in_memory(at, start.end) {
            return Some(());
        }
    }
}

const fn literal_state(state: u32) -> u32 {
    if state < LITERAL_STATES_BEFORE_SHORT {
        0
    } else if state < LITERAL_STATES_BEFORE_LONG {
        state.wrapping_sub(3)
    } else {
        state.wrapping_sub(6)
    }
}

fn literal(
    image: &mut UpackImage<'_, '_>,
    coder: &mut RangeDecoder,
    start: &DecoderStart,
    at: Location,
    match_mode: bool,
    repeat0: u32,
) -> Option<u8> {
    let follows_the_output = before_in_memory(start.out, at)
        && i128::from(wrapped_to_the_address_space(at).cast_signed()) < i128::from(image.size());
    let context = if follows_the_output {
        u32::from(image.byte(at.wrapping_sub(1))?).wrapping_shr(start.shift)
    } else {
        0
    };
    let literals_at = start.probabilities.wrapping_add(widened(
        context
            .wrapping_mul(LITERAL_CONTEXT_BYTES)
            .wrapping_add(LITERALS_AT),
    ));
    if !match_mode {
        let symbol = coder.tree(image, 1, LITERAL_SYMBOLS, literals_at)?;
        return u8::try_from(symbol).ok();
    }
    let matched_at = at.wrapping_sub(widened(repeat0));
    image.contained(matched_at, 1)?;
    let mut symbol: u32 = 1;
    let mut mask: u32 = 0x80;
    loop {
        let match_bit = u32::from(u32::from(image.byte(matched_at)?) & mask != 0);
        let node = (match_bit.wrapping_add(1).wrapping_shl(8) | symbol).wrapping_mul(4);
        let bit = coder
            .bit(image, literals_at.wrapping_add(widened(node)))
            .unwrap_or(FAILED_BIT);
        symbol = symbol.wrapping_mul(2).wrapping_add(bit) & 0xff;
        mask >>= 1;
        if mask == 0 {
            break;
        }
        if match_bit.wrapping_add(1).wrapping_add(symbol) & 1 == 0 {
            symbol = coder.tree(image, symbol, LITERAL_SYMBOLS, literals_at)?;
            break;
        }
    }
    u8::try_from(symbol).ok()
}
