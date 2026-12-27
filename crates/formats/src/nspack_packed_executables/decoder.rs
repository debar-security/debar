use debar_matching::UnpackingStep;

use crate::packed_executables::working_image::WorkingImage;

const PROPERTIES_ACCEPTED_BELOW: u8 = 0xe1;
const LITERAL_CONTEXT_CHOICES: u8 = 9;
const LITERAL_POSITION_CHOICES: u8 = 5;
const POSITION_AND_LITERAL_CHOICES: u8 = LITERAL_CONTEXT_CHOICES * LITERAL_POSITION_CHOICES;
const BITS_IN_A_BYTE: u32 = 8;
const STARTING_BYTES: usize = 5;
const TOP_OF_THE_RANGE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_ONE: u16 = 1 << PROBABILITY_BITS;
const ADAPTATION_SHIFT: u32 = 5;
const STARTING_PROBABILITY: u16 = PROBABILITY_ONE / 2;
const BYTE_READ_PAST_THE_STREAM: u32 = 0xff;
const STATE_ENTRIES: usize = 16;
const IS_MATCH_AT: usize = 0;
const IS_REPEAT_AT: usize = 0xc0;
const IS_FIRST_REPEAT_AT: usize = 0xcc;
const IS_SECOND_REPEAT_AT: usize = 0xd8;
const IS_THIRD_REPEAT_AT: usize = 0xe4;
const IS_LONG_FIRST_REPEAT_AT: usize = 0xf0;
const DISTANCE_SLOTS_AT: usize = 0x1b0;
const SPECIAL_DISTANCES_BEFORE: usize = 0x2af;
const ALIGNMENT_AT: usize = 0x322;
const MATCH_LENGTHS_AT: usize = 0x332;
const REPEAT_LENGTHS_AT: usize = 0x534;
const LITERALS_AT: usize = 0x736;
const LITERAL_CODER_ENTRIES: usize = 0x300;
const LITERAL_SYMBOLS: u32 = 0x100;
const DISTANCE_SLOT_BITS: u32 = 6;
const DISTANCE_SLOTS_PER_LENGTH: u32 = 1 << DISTANCE_SLOT_BITS;
const LENGTH_STATES: u32 = 4;
const DIRECT_DISTANCE_SLOTS: u32 = 4;
const FIRST_ALIGNED_DISTANCE_SLOT: u32 = 14;
const ALIGNMENT_BITS: u32 = 4;
const LOW_LENGTH_BITS: u32 = 3;
const LOW_LENGTHS: u32 = 1 << LOW_LENGTH_BITS;
const HIGH_LENGTH_BITS: u32 = 8;
const MIDDLE_LENGTHS_AT: usize = 0x82;
const HIGH_LENGTHS_AT: usize = 0x102;
const LOW_LENGTHS_AT: usize = 2;
const SHORTEST_MATCH: usize = 2;
const LITERAL_STATES_BEFORE_SHORT: u32 = 4;
const LITERAL_STATES_BEFORE_LONG: u32 = 10;
const FIRST_STATE_AFTER_A_MATCH: u32 = 7;
const STATE_AFTER_A_MATCH: u32 = 7;
const STATE_AFTER_A_MATCH_ONCE_MATCHED: u32 = 10;
const STATE_AFTER_A_REPEAT: u32 = 8;
const STATE_AFTER_A_SHORT_REPEAT: u32 = 9;
const STATE_AFTER_A_REPEAT_ONCE_MATCHED: u32 = 11;
const END_MARK_DISTANCE: u32 = u32::MAX;

#[derive(Clone, Copy)]
pub struct Properties {
    literal_context_bits: u32,
    literal_position_bits: u32,
    position_mask: usize,
}

impl Properties {
    pub fn of(byte: u8) -> Option<Self> {
        if byte >= PROPERTIES_ACCEPTED_BELOW {
            return None;
        }
        let literal_choices = byte.checked_rem(POSITION_AND_LITERAL_CHOICES)?;
        Some(Self {
            literal_context_bits: u32::from(literal_choices.checked_rem(LITERAL_CONTEXT_CHOICES)?),
            literal_position_bits: u32::from(literal_choices.checked_div(LITERAL_CONTEXT_CHOICES)?),
            position_mask: Self::mask(u32::from(byte.checked_div(POSITION_AND_LITERAL_CHOICES)?)),
        })
    }

    pub fn table_entries(self) -> usize {
        let literal_coders = 1_usize
            << self
                .literal_context_bits
                .saturating_add(self.literal_position_bits);
        LITERAL_CODER_ENTRIES
            .saturating_mul(literal_coders)
            .saturating_add(LITERALS_AT)
    }

    pub fn table_bytes(self) -> u64 {
        u64::try_from(self.table_entries())
            .unwrap_or(u64::MAX)
            .saturating_mul(2)
    }

    fn mask(bits: u32) -> usize {
        (1_usize << bits).wrapping_sub(1)
    }
}

pub fn decoded(
    properties: Properties,
    stream: &[u8],
    image: &mut WorkingImage<'_, '_>,
    length: usize,
) -> Option<()> {
    let entries = properties.table_entries();
    image.charge(u64::try_from(entries).ok()?)?;
    let mut decoder = Decoder {
        coder: RangeDecoder::started(stream),
        probabilities: vec![STARTING_PROBABILITY; entries],
        properties,
        state: 0,
        distances: [1; 4],
        written: 0,
        previous: 0,
        after_a_match: false,
    };
    decoder.decoded(image, length)
}

struct RangeDecoder<'s> {
    stream: &'s [u8],
    next: usize,
    range: u32,
    code: u32,
    ran_out: bool,
    bits_uncharged: u64,
}

impl<'s> RangeDecoder<'s> {
    fn started(stream: &'s [u8]) -> Self {
        let mut coder = Self {
            stream,
            next: 0,
            range: u32::MAX,
            code: 0,
            ran_out: false,
            bits_uncharged: 0,
        };
        for _ in 0..STARTING_BYTES {
            coder.code = coder.shifted_in(coder.code);
        }
        coder
    }

    fn shifted_in(&mut self, value: u32) -> u32 {
        let byte = if let Some(&byte) = self.stream.get(self.next) {
            self.next = self.next.saturating_add(1);
            u32::from(byte)
        } else {
            self.ran_out = true;
            BYTE_READ_PAST_THE_STREAM
        };
        value.wrapping_shl(BITS_IN_A_BYTE) | byte
    }

    fn bit(&mut self, probability: &mut u16) -> u32 {
        let bound = (self.range >> PROBABILITY_BITS).wrapping_mul(u32::from(*probability));
        let bit = if self.code < bound {
            self.range = bound;
            *probability = probability
                .wrapping_add(PROBABILITY_ONE.wrapping_sub(*probability) >> ADAPTATION_SHIFT);
            0
        } else {
            self.code = self.code.wrapping_sub(bound);
            self.range = self.range.wrapping_sub(bound);
            *probability = probability.wrapping_sub(*probability >> ADAPTATION_SHIFT);
            1
        };
        self.normalised();
        bit
    }

    fn direct_bit(&mut self) -> u32 {
        self.range >>= 1;
        let bit = if self.code >= self.range {
            self.code = self.code.wrapping_sub(self.range);
            1
        } else {
            0
        };
        self.normalised();
        bit
    }

    fn normalised(&mut self) {
        self.bits_uncharged = self.bits_uncharged.saturating_add(1);
        if self.range < TOP_OF_THE_RANGE {
            self.range = self.range.wrapping_shl(BITS_IN_A_BYTE);
            self.code = self.shifted_in(self.code);
        }
    }
}

struct Decoder<'s> {
    coder: RangeDecoder<'s>,
    probabilities: Vec<u16>,
    properties: Properties,
    state: u32,
    distances: [u32; 4],
    written: usize,
    previous: u8,
    after_a_match: bool,
}

enum Symbol {
    Written,
    EndMark,
}

impl Decoder<'_> {
    fn decoded(&mut self, image: &mut WorkingImage<'_, '_>, length: usize) -> Option<()> {
        while self.written < length {
            if self.coder.ran_out {
                return None;
            }
            let symbol = self.symbol(image, length)?;
            let bits = std::mem::take(&mut self.coder.bits_uncharged);
            image.taken(UnpackingStep::RangeCoderBitRead, bits)?;
            match symbol {
                Symbol::Written => {}
                Symbol::EndMark => return Some(()),
            }
        }
        Some(())
    }

    fn symbol(&mut self, image: &mut WorkingImage<'_, '_>, length: usize) -> Option<Symbol> {
        let position_state = self.written & self.properties.position_mask;
        let state = usize::try_from(self.state).ok()?;
        let by_state_and_position = state
            .checked_mul(STATE_ENTRIES)?
            .checked_add(position_state)?;
        if self.bit(IS_MATCH_AT.checked_add(by_state_and_position)?)? == 0 {
            return self.literal(image);
        }
        self.after_a_match = true;
        if self.bit(IS_REPEAT_AT.checked_add(state)?)? == 0 {
            return self.new_match(image, length, position_state);
        }
        if self.bit(IS_FIRST_REPEAT_AT.checked_add(state)?)? == 0 {
            if self.bit(IS_LONG_FIRST_REPEAT_AT.checked_add(by_state_and_position)?)? == 0 {
                return self.short_repeat(image);
            }
        } else {
            self.reuse_an_older_distance(state)?;
        }
        let shorter = self.length(REPEAT_LENGTHS_AT, position_state)?;
        self.state = if self.state < FIRST_STATE_AFTER_A_MATCH {
            STATE_AFTER_A_REPEAT
        } else {
            STATE_AFTER_A_REPEAT_ONCE_MATCHED
        };
        self.copied(image, length, shorter)
    }

    fn literal(&mut self, image: &mut WorkingImage<'_, '_>) -> Option<Symbol> {
        let context = u32::from(self.previous)
            >> BITS_IN_A_BYTE.checked_sub(self.properties.literal_context_bits)?;
        let position = (self.written & Properties::mask(self.properties.literal_position_bits))
            << self.properties.literal_context_bits;
        let coder = usize::try_from(context).ok()?.checked_add(position)?;
        let base = LITERALS_AT.checked_add(coder.checked_mul(LITERAL_CODER_ENTRIES)?)?;
        self.state = if self.state < LITERAL_STATES_BEFORE_SHORT {
            0
        } else if self.state < LITERAL_STATES_BEFORE_LONG {
            self.state.wrapping_sub(3)
        } else {
            self.state.wrapping_sub(6)
        };
        let symbol = if self.after_a_match {
            self.after_a_match = false;
            let matched = image.byte(self.written.checked_sub(self.rep0()?)?)?;
            self.matched_literal(base, matched)?
        } else {
            self.tree(base, BITS_IN_A_BYTE)?
        };
        let byte = u8::try_from(symbol & 0xff).ok()?;
        image.put(self.written, byte)?;
        self.written = self.written.checked_add(1)?;
        self.previous = byte;
        Some(Symbol::Written)
    }

    fn matched_literal(&mut self, base: usize, matched: u8) -> Option<u32> {
        let mut symbol = 1_u32;
        let mut matched = u32::from(matched);
        while symbol < LITERAL_SYMBOLS {
            let matched_bit = (matched >> 7) & 1;
            matched = (matched << 1) & 0xff;
            let at = base
                .checked_add(usize::try_from(matched_bit.wrapping_add(1) << BITS_IN_A_BYTE).ok()?)?
                .checked_add(usize::try_from(symbol).ok()?)?;
            let bit = self.bit(at)?;
            symbol = (symbol << 1) | bit;
            if bit != matched_bit {
                while symbol < LITERAL_SYMBOLS {
                    let at = base.checked_add(usize::try_from(symbol).ok()?)?;
                    symbol = (symbol << 1) | self.bit(at)?;
                }
            }
        }
        Some(symbol)
    }

    fn new_match(
        &mut self,
        image: &mut WorkingImage<'_, '_>,
        length: usize,
        position_state: usize,
    ) -> Option<Symbol> {
        self.distances = [
            self.distances[0],
            self.distances[0],
            self.distances[1],
            self.distances[2],
        ];
        self.state = if self.state < FIRST_STATE_AFTER_A_MATCH {
            STATE_AFTER_A_MATCH
        } else {
            STATE_AFTER_A_MATCH_ONCE_MATCHED
        };
        let shorter = self.length(MATCH_LENGTHS_AT, position_state)?;
        let distance = self.distance(shorter.min(LENGTH_STATES - 1))?;
        if distance == END_MARK_DISTANCE {
            return Some(Symbol::EndMark);
        }
        self.distances[0] = distance.wrapping_add(1);
        self.copied(image, length, shorter)
    }

    fn reuse_an_older_distance(&mut self, state: usize) -> Option<()> {
        let older = if self.bit(IS_SECOND_REPEAT_AT.checked_add(state)?)? == 0 {
            1
        } else if self.bit(IS_THIRD_REPEAT_AT.checked_add(state)?)? == 0 {
            2
        } else {
            3
        };
        self.distances.get_mut(..=older)?.rotate_right(1);
        Some(())
    }

    fn short_repeat(&mut self, image: &mut WorkingImage<'_, '_>) -> Option<Symbol> {
        if self.written == 0 {
            return None;
        }
        self.state = if self.state < FIRST_STATE_AFTER_A_MATCH {
            STATE_AFTER_A_SHORT_REPEAT
        } else {
            STATE_AFTER_A_REPEAT_ONCE_MATCHED
        };
        let byte = image.byte(self.written.checked_sub(self.rep0()?)?)?;
        image.put(self.written, byte)?;
        self.written = self.written.checked_add(1)?;
        self.previous = byte;
        Some(Symbol::Written)
    }

    fn copied(
        &mut self,
        image: &mut WorkingImage<'_, '_>,
        length: usize,
        shorter: u32,
    ) -> Option<Symbol> {
        let from = self.written.checked_sub(self.rep0()?)?;
        let copied = usize::try_from(shorter).ok()?.checked_add(SHORTEST_MATCH)?;
        let end = self.written.checked_add(copied)?;
        if end > length {
            return None;
        }
        image.copy_forward(from, self.written, copied)?;
        self.written = end;
        self.previous = image.byte(end.checked_sub(1)?)?;
        Some(Symbol::Written)
    }

    fn rep0(&self) -> Option<usize> {
        usize::try_from(self.distances[0]).ok()
    }

    fn distance(&mut self, length_state: u32) -> Option<u32> {
        let slots_at = DISTANCE_SLOTS_AT.checked_add(
            usize::try_from(length_state.checked_mul(DISTANCE_SLOTS_PER_LENGTH)?).ok()?,
        )?;
        let slot = self.tree(slots_at, DISTANCE_SLOT_BITS)?;
        if slot < DIRECT_DISTANCE_SLOTS {
            return Some(slot);
        }
        let direct_bits = (slot >> 1).checked_sub(1)?;
        let base = ((slot & 1) | 2).checked_shl(direct_bits)?;
        if slot < FIRST_ALIGNED_DISTANCE_SLOT {
            let at = SPECIAL_DISTANCES_BEFORE
                .checked_add(usize::try_from(base.checked_sub(slot)?).ok()?)?;
            return Some(base.wrapping_add(self.reverse_tree(at, direct_bits)?));
        }
        let mut middle = 0_u32;
        for _ in 0..direct_bits.checked_sub(ALIGNMENT_BITS)? {
            middle = middle.wrapping_shl(1) | self.coder.direct_bit();
        }
        let aligned = self.reverse_tree(ALIGNMENT_AT, ALIGNMENT_BITS)?;
        Some(
            base.wrapping_add(middle.wrapping_shl(ALIGNMENT_BITS))
                .wrapping_add(aligned),
        )
    }

    fn length(&mut self, coder_at: usize, position_state: usize) -> Option<u32> {
        let by_position = position_state.checked_mul(usize::try_from(LOW_LENGTHS).ok()?)?;
        if self.bit(coder_at)? == 0 {
            return self.tree(
                coder_at
                    .checked_add(LOW_LENGTHS_AT)?
                    .checked_add(by_position)?,
                LOW_LENGTH_BITS,
            );
        }
        if self.bit(coder_at.checked_add(1)?)? == 0 {
            let middle = self.tree(
                coder_at
                    .checked_add(MIDDLE_LENGTHS_AT)?
                    .checked_add(by_position)?,
                LOW_LENGTH_BITS,
            )?;
            return LOW_LENGTHS.checked_add(middle);
        }
        let high = self.tree(coder_at.checked_add(HIGH_LENGTHS_AT)?, HIGH_LENGTH_BITS)?;
        LOW_LENGTHS.checked_mul(2)?.checked_add(high)
    }

    fn tree(&mut self, base: usize, bits: u32) -> Option<u32> {
        let mut node = 1_u32;
        for _ in 0..bits {
            let bit = self.bit(base.checked_add(usize::try_from(node).ok()?)?)?;
            node = (node << 1) | bit;
        }
        node.checked_sub(1_u32.checked_shl(bits)?)
    }

    fn reverse_tree(&mut self, base: usize, bits: u32) -> Option<u32> {
        let mut node = 1_u32;
        let mut value = 0_u32;
        for place in 0..bits {
            let bit = self.bit(base.checked_add(usize::try_from(node).ok()?)?)?;
            node = (node << 1) | bit;
            value |= bit << place;
        }
        Some(value)
    }

    fn bit(&mut self, at: usize) -> Option<u32> {
        let probability = self.probabilities.get_mut(at)?;
        Some(self.coder.bit(probability))
    }
}
