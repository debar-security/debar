use debar_matching::Codec;

use crate::decoding_tally::DecodingTally;
use crate::packed_executables::working_image::WorkingImage;

const TABLE_BYTES: usize = 0x6e6c;
const STARTING_PROBABILITY: [u8; 2] = 0x400_u16.to_le_bytes();
const NORMAL_HEADER_BYTES: u64 = 16;
const SPECIAL_HEADER_BYTES: u64 = 12;
const STREAM_PAST_THE_HEADER: u64 = 13;
const STARTING_BYTES: u64 = 5;
const END_OF_THE_LIST: u32 = 0;
const SMALLEST_CALL_FIX: u32 = 5;
const CALLS: u8 = 0xe8;
const JUMPS: u8 = 0xe9;
const OPERAND_BYTES: u32 = 4;
const CALL_FIX_BYTES_BETWEEN_CHARGES: u32 = 64 * 1024;
const TOP_OF_THE_RANGE: u32 = 1 << 24;
const PROBABILITY_BITS: u32 = 11;
const PROBABILITY_ONE: i32 = 1 << PROBABILITY_BITS;
const ADAPTATION_SHIFT: u32 = 5;
const PROBABILITY_MASK: u32 = 0xffff;
const IS_MATCH_AT: u64 = 0;
const IS_REPEAT_AT: u64 = 0x180;
const IS_FIRST_REPEAT_AT: u64 = 0x198;
const IS_SECOND_REPEAT_AT: u64 = 0x1b0;
const IS_THIRD_REPEAT_AT: u64 = 0x1c8;
const IS_LONG_FIRST_REPEAT_AT: u64 = 0x1e0;
const DISTANCE_SLOTS_AT: u64 = 0x360;
const SPECIAL_DISTANCES_BEFORE: u64 = 0x55e;
const ALIGNMENT_AT: u64 = 0x644;
const MATCH_LENGTHS_AT: u64 = 0x664;
const REPEAT_LENGTHS_AT: u64 = 0xa68;
const LITERALS_AT: u64 = 0xe6c;
const LITERAL_CODER_BYTES: u64 = 0x600;
const LITERAL_CONTEXT_SHIFT: u32 = 4;
const POSITION_MASK: u32 = 3;
const STATE_BYTES: u64 = 32;
const LITERAL_SYMBOLS: u32 = 0x100;
const MATCHED_LITERAL_SHIFT: u32 = 9;
const DISTANCE_SLOT_BITS: u32 = 6;
const DISTANCE_SLOTS_SHIFT: u32 = 7;
const LENGTH_STATES: u32 = 4;
const DIRECT_DISTANCE_SLOTS: u32 = 4;
const FIRST_ALIGNED_DISTANCE_SLOT: u32 = 14;
const ALIGNMENT_BITS: u32 = 4;
const LOW_LENGTH_BITS: u32 = 3;
const LOW_LENGTHS: u32 = 1 << LOW_LENGTH_BITS;
const HIGH_LENGTH_BITS: u32 = 8;
const LENGTH_CHOICE_AT: u64 = 2;
const LOW_LENGTHS_AT: u64 = 4;
const MIDDLE_LENGTHS_AT: u64 = 0x104;
const HIGH_LENGTHS_AT: u64 = 0x204;
const LENGTHS_BY_POSITION_SHIFT: u32 = 4;
const SHORTEST_MATCH: u32 = 2;
const LITERAL_STATES_BEFORE_SHORT: u32 = 4;
const LITERAL_STATES_BEFORE_LONG: u32 = 10;
const FIRST_STATE_AFTER_A_MATCH: u32 = 7;
const STATE_AFTER_A_MATCH: u32 = 7;
const STATE_AFTER_A_MATCH_ONCE_MATCHED: u32 = 10;
const STATE_AFTER_A_REPEAT: u32 = 8;
const STATE_AFTER_A_SHORT_REPEAT: u32 = 9;
const STATE_AFTER_A_REPEAT_ONCE_MATCHED: u32 = 11;
const END_MARK_DISTANCE: u32 = 0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Normal,
    Special,
}

pub fn decoded(
    image: &mut WorkingImage<'_, '_>,
    data_at: u64,
    image_address: u32,
    variant: Variant,
) -> Option<()> {
    let mut buffer = Buffer { image };
    let mut at = data_at;
    let call_fix_length = match variant {
        Variant::Special => {
            let length = buffer.word(at)?;
            at = at.checked_add(4)?;
            Some(length)
        }
        Variant::Normal => None,
    };
    let table = u64::from(buffer.word(at)?.wrapping_sub(image_address));
    at = at.checked_add(4)?;
    loop {
        let header_bytes = match variant {
            Variant::Normal => NORMAL_HEADER_BYTES,
            Variant::Special => SPECIAL_HEADER_BYTES,
        };
        if !buffer.holds(at, header_bytes) {
            return None;
        }
        let block_length = buffer.word(at)?;
        if variant == Variant::Normal && block_length == END_OF_THE_LIST {
            return Some(());
        }
        let destination = u64::from(buffer.word(at.checked_add(4)?)?.wrapping_sub(image_address));
        let stream = at.checked_add(STREAM_PAST_THE_HEADER)?;
        at = stream.checked_add(u64::from(buffer.word(at.checked_add(8)?)?))?;
        buffer.reset(table)?;
        let coder = buffer.coder_at(stream)?;
        if block_length == 0 {
            continue;
        }
        let tally = DecodingTally::new(buffer.image.work(), Codec::MewLzma);
        let mut block = Block {
            buffer: Buffer {
                image: &mut *buffer.image,
            },
            table,
            coder,
            destination,
            length: block_length,
            written: 0,
            state: 0,
            distances: [1; 4],
            previous: 0,
            after_a_match: false,
            tally,
            bits_read: 0,
        };
        block.decoded()?;
        if let Some(call_fix_length) = call_fix_length {
            buffer.calls_fixed(destination, call_fix_length)?;
            return Some(());
        }
    }
}

struct Buffer<'b, 'w, 'o> {
    image: &'b mut WorkingImage<'w, 'o>,
}

impl Buffer<'_, '_, '_> {
    fn holds(&self, at: u64, length: u64) -> bool {
        let buffer_length = u64::try_from(self.image.length()).unwrap_or(u64::MAX);
        length > 0
            && at
                .checked_add(length)
                .is_some_and(|end| end <= buffer_length)
    }

    fn byte(&self, at: u64) -> Option<u8> {
        self.image.byte(usize::try_from(at).ok()?)
    }

    fn put(&mut self, at: u64, byte: u8) -> Option<()> {
        self.image.put(usize::try_from(at).ok()?, byte)
    }

    fn word(&self, at: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.four(at)?))
    }

    fn four(&self, at: u64) -> Option<[u8; 4]> {
        let mut bytes = [0u8; 4];
        for (offset, byte) in (0u64..).zip(&mut bytes) {
            *byte = self.byte(at.checked_add(offset)?)?;
        }
        Some(bytes)
    }

    fn reset(&mut self, table: u64) -> Option<()> {
        if !self.holds(table, u64::try_from(TABLE_BYTES).ok()?) {
            return None;
        }
        let start = usize::try_from(table).ok()?;
        let entries = self
            .image
            .bytes_mut()
            .get_mut(start..start.checked_add(TABLE_BYTES)?)?;
        for entry in entries.as_chunks_mut::<2>().0 {
            *entry = STARTING_PROBABILITY;
        }
        self.image.charge(u64::try_from(TABLE_BYTES).ok()?)
    }

    fn coder_at(&self, stream: u64) -> Option<RangeCoder> {
        if !self.holds(stream, STARTING_BYTES) {
            return None;
        }
        Some(RangeCoder {
            range: u32::MAX,
            code: u32::from_be_bytes(self.four(stream.checked_add(1)?)?),
            next: stream.checked_add(STARTING_BYTES)?,
        })
    }

    fn calls_fixed(&mut self, destination: u64, length: u32) -> Option<()> {
        if length < SMALLEST_CALL_FIX || !self.holds(destination, u64::from(length)) {
            return Some(());
        }
        let mut tally = DecodingTally::new(self.image.work(), Codec::MewLzma);
        let mut at = 0u32;
        let mut charged_up_to = 0u32;
        while at < length.wrapping_sub(SMALLEST_CALL_FIX) {
            if at >= charged_up_to {
                let piece = length
                    .saturating_sub(charged_up_to)
                    .min(CALL_FIX_BYTES_BETWEEN_CHARGES);
                let searched = u64::from(piece);
                let counted = tally.calls_translated(0, searched);
                self.image.while_within_the_budget(counted)?;
                self.image.charge(searched)?;
                charged_up_to = charged_up_to.saturating_add(piece);
            }
            let byte = self.byte(destination.checked_add(u64::from(at))?)?;
            if byte == CALLS || byte == JUMPS {
                let counted = tally.calls_translated(1, 0);
                self.image.while_within_the_budget(counted)?;
                let operand_at = destination.checked_add(u64::from(at))?.checked_add(1)?;
                let stored = u32::from_be_bytes(self.four(operand_at)?);
                let target = stored.wrapping_sub(at).wrapping_sub(1);
                for (offset, byte) in (0u64..).zip(target.to_le_bytes()) {
                    self.put(operand_at.checked_add(offset)?, byte)?;
                }
                at = at.wrapping_add(OPERAND_BYTES);
            }
            at = at.wrapping_add(1);
        }
        Some(())
    }
}

struct RangeCoder {
    range: u32,
    code: u32,
    next: u64,
}

struct Block<'b, 'w, 'o> {
    buffer: Buffer<'b, 'w, 'o>,
    table: u64,
    coder: RangeCoder,
    destination: u64,
    length: u32,
    written: u32,
    state: u32,
    distances: [u32; 4],
    previous: u8,
    after_a_match: bool,
    tally: DecodingTally,
    bits_read: u32,
}

impl Block<'_, '_, '_> {
    fn decoded(&mut self) -> Option<()> {
        loop {
            let position_state = self.written & POSITION_MASK;
            let by_state_and_position = u64::from(self.state)
                .checked_mul(STATE_BYTES)?
                .checked_add(u64::from(position_state).checked_mul(2)?)?;
            if self.bit(IS_MATCH_AT.checked_add(by_state_and_position)?)? == 0 {
                self.literal()?;
            } else {
                self.after_a_match = true;
                let by_state = u64::from(self.state).checked_mul(2)?;
                if self.bit(IS_REPEAT_AT.checked_add(by_state)?)? == 0 {
                    let shorter = self.new_match(position_state)?;
                    if self.distances[0] == END_MARK_DISTANCE {
                        return Some(());
                    }
                    self.copied(shorter)?;
                } else {
                    let first = self.bit(IS_FIRST_REPEAT_AT.checked_add(by_state)?)? == 0;
                    if first
                        && self.bit(IS_LONG_FIRST_REPEAT_AT.checked_add(by_state_and_position)?)?
                            == 0
                    {
                        self.short_repeat()?;
                    } else {
                        let shorter = self.repeat(first, by_state, position_state)?;
                        self.copied(shorter)?;
                    }
                }
            }
            self.symbol_counted()?;
            if self.written >= self.length {
                return Some(());
            }
        }
    }

    fn symbol_counted(&mut self) -> Option<()> {
        let bits = std::mem::take(&mut self.bits_read);
        let counted = self.tally.symbol_read(bits);
        self.buffer.image.while_within_the_budget(counted)
    }

    fn literal(&mut self) -> Option<()> {
        let context = u64::from(self.previous >> LITERAL_CONTEXT_SHIFT);
        let base = LITERALS_AT.checked_add(context.checked_mul(LITERAL_CODER_BYTES)?)?;
        self.state = if self.state < LITERAL_STATES_BEFORE_SHORT {
            0
        } else if self.state < LITERAL_STATES_BEFORE_LONG {
            self.state.wrapping_sub(3)
        } else {
            self.state.wrapping_sub(6)
        };
        let symbol = if self.after_a_match {
            let matched_at = self.behind()?;
            if !self.buffer.holds(matched_at, 1) {
                return None;
            }
            let matched = self.buffer.byte(matched_at)?;
            self.after_a_match = false;
            self.matched_literal(base, matched)?
        } else {
            self.plain_literal(base)?
        };
        let byte = symbol.to_le_bytes()[0];
        self.written_byte(byte)
    }

    fn plain_literal(&mut self, base: u64) -> Option<u32> {
        let mut symbol = 1_u32;
        while symbol < LITERAL_SYMBOLS {
            symbol =
                (symbol << 1) | self.bit(base.checked_add(u64::from(symbol).checked_mul(2)?)?)?;
        }
        Some(symbol)
    }

    fn matched_literal(&mut self, base: u64, matched: u8) -> Option<u32> {
        let mut symbol = 1_u32;
        let mut matched = u32::from(matched);
        while symbol < LITERAL_SYMBOLS {
            let matched_bit = (matched >> 7) & 1;
            matched = (matched << 1) & 0xff;
            let at = base
                .checked_add(u64::from(matched_bit.wrapping_add(1)) << MATCHED_LITERAL_SHIFT)?
                .checked_add(u64::from(symbol).checked_mul(2)?)?;
            let bit = self.bit(at)?;
            symbol = (symbol << 1) | bit;
            if bit != matched_bit {
                return self.rest_of_a_literal(base, symbol);
            }
        }
        Some(symbol)
    }

    fn rest_of_a_literal(&mut self, base: u64, mut symbol: u32) -> Option<u32> {
        while symbol < LITERAL_SYMBOLS {
            symbol =
                (symbol << 1) | self.bit(base.checked_add(u64::from(symbol).checked_mul(2)?)?)?;
        }
        Some(symbol)
    }

    fn new_match(&mut self, position_state: u32) -> Option<u32> {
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
        let shorter = self.length_coded(MATCH_LENGTHS_AT, position_state)?;
        let distance = self.distance(shorter.min(LENGTH_STATES - 1))?;
        self.distances[0] = distance.wrapping_add(1);
        Some(shorter)
    }

    fn repeat(&mut self, first: bool, by_state: u64, position_state: u32) -> Option<u32> {
        if !first {
            let older = if self.bit(IS_SECOND_REPEAT_AT.checked_add(by_state)?)? == 0 {
                1
            } else if self.bit(IS_THIRD_REPEAT_AT.checked_add(by_state)?)? == 0 {
                2
            } else {
                3
            };
            self.distances.get_mut(..=older)?.rotate_right(1);
        }
        let shorter = self.length_coded(REPEAT_LENGTHS_AT, position_state)?;
        self.state = if self.state < FIRST_STATE_AFTER_A_MATCH {
            STATE_AFTER_A_REPEAT
        } else {
            STATE_AFTER_A_REPEAT_ONCE_MATCHED
        };
        Some(shorter)
    }

    fn short_repeat(&mut self) -> Option<()> {
        self.state = if self.state < FIRST_STATE_AFTER_A_MATCH {
            STATE_AFTER_A_SHORT_REPEAT
        } else {
            STATE_AFTER_A_REPEAT_ONCE_MATCHED
        };
        let from = self.behind()?;
        if !self.buffer.holds(from, 1) {
            return None;
        }
        let byte = self.buffer.byte(from)?;
        self.written_byte(byte)
    }

    fn copied(&mut self, shorter: u32) -> Option<()> {
        let length = shorter.wrapping_add(SHORTEST_MATCH);
        let left = self.length.wrapping_sub(self.written);
        let from = self.behind()?;
        let to = self.here()?;
        if !self.buffer.holds(from, u64::from(left)) || !self.buffer.holds(to, u64::from(left)) {
            return None;
        }
        let copied = length.min(left);
        self.buffer.image.copy_forward(
            usize::try_from(from).ok()?,
            usize::try_from(to).ok()?,
            usize::try_from(copied).ok()?,
        )?;
        let counted = self.tally.match_copied(1, u64::from(copied));
        self.buffer.image.while_within_the_budget(counted)?;
        self.written = self.written.checked_add(copied)?;
        self.previous = self
            .buffer
            .byte(to.checked_add(u64::from(copied))?.checked_sub(1)?)?;
        Some(())
    }

    fn written_byte(&mut self, byte: u8) -> Option<()> {
        let at = self.here()?;
        if !self.buffer.holds(at, 1) {
            return None;
        }
        self.buffer.put(at, byte)?;
        self.previous = byte;
        self.written = self.written.checked_add(1)?;
        Some(())
    }

    fn here(&self) -> Option<u64> {
        self.destination.checked_add(u64::from(self.written))
    }

    fn behind(&self) -> Option<u64> {
        self.destination
            .checked_add(u64::from(self.written.wrapping_sub(self.distances[0])))
    }

    fn distance(&mut self, length_state: u32) -> Option<u32> {
        let slots_at =
            DISTANCE_SLOTS_AT.checked_add(u64::from(length_state) << DISTANCE_SLOTS_SHIFT)?;
        let slot = self.tree(slots_at, DISTANCE_SLOT_BITS)?;
        if slot < DIRECT_DISTANCE_SLOTS {
            return Some(slot);
        }
        let direct_bits = (slot >> 1).checked_sub(1)?;
        let base = ((slot & 1) | 2).checked_shl(direct_bits)?;
        if slot < FIRST_ALIGNED_DISTANCE_SLOT {
            let at = SPECIAL_DISTANCES_BEFORE
                .checked_add(u64::from(base.wrapping_sub(slot)).checked_mul(2)?)?;
            return Some(base.wrapping_add(self.reverse_tree(at, direct_bits)?));
        }
        let middle = self.direct_bits(direct_bits.checked_sub(ALIGNMENT_BITS)?)?;
        let aligned = self.reverse_tree(ALIGNMENT_AT, ALIGNMENT_BITS)?;
        Some(
            base.wrapping_add(middle.wrapping_shl(ALIGNMENT_BITS))
                .wrapping_add(aligned),
        )
    }

    fn length_coded(&mut self, coder_at: u64, position_state: u32) -> Option<u32> {
        let by_position = u64::from(position_state << LENGTHS_BY_POSITION_SHIFT);
        if self.bit(coder_at)? == 0 {
            return self.tree(
                coder_at
                    .checked_add(LOW_LENGTHS_AT)?
                    .checked_add(by_position)?,
                LOW_LENGTH_BITS,
            );
        }
        if self.bit(coder_at.checked_add(LENGTH_CHOICE_AT)?)? == 0 {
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

    fn tree(&mut self, base: u64, bits: u32) -> Option<u32> {
        let mut node = 1_u32;
        for _ in 0..bits {
            let bit = self.bit(base.checked_add(u64::from(node).checked_mul(2)?)?)?;
            node = (node << 1) | bit;
        }
        node.checked_sub(1_u32.checked_shl(bits)?)
    }

    fn reverse_tree(&mut self, base: u64, bits: u32) -> Option<u32> {
        let mut node = 1_u32;
        let mut value = 0_u32;
        for place in 0..bits {
            let bit = self.bit(base.checked_add(u64::from(node).checked_mul(2)?)?)?;
            node = (node << 1) | bit;
            value |= bit.checked_shl(place)?;
        }
        Some(value)
    }

    fn direct_bits(&mut self, count: u32) -> Option<u32> {
        self.bits_read = self.bits_read.wrapping_add(count);
        let mut value = 0_u32;
        for _ in 0..count {
            self.coder.range >>= 1;
            value = value.wrapping_shl(1);
            if self.coder.code >= self.coder.range {
                self.coder.code = self.coder.code.wrapping_sub(self.coder.range);
                value |= 1;
            }
            if self.coder.range < TOP_OF_THE_RANGE {
                if !self.buffer.holds(self.coder.next, 1) {
                    return None;
                }
                self.normalised()?;
            }
        }
        Some(value)
    }

    fn bit(&mut self, at: u64) -> Option<u32> {
        self.bits_read = self.bits_read.wrapping_add(1);
        let probability_at = self.table.checked_add(at)?;
        if !self.buffer.holds(probability_at, 4) || !self.buffer.holds(self.coder.next, 1) {
            return None;
        }
        let entry = self.buffer.word(probability_at)?;
        let probability = entry & PROBABILITY_MASK;
        let bound = (self.coder.range >> PROBABILITY_BITS).wrapping_mul(probability);
        let (bit, updated) = if self.coder.code < bound {
            self.coder.range = bound;
            let signed = i32::try_from(probability).ok()?;
            let raised = (PROBABILITY_ONE.wrapping_sub(signed) >> ADAPTATION_SHIFT)
                .wrapping_add(signed)
                .cast_unsigned();
            (0, raised)
        } else {
            self.coder.range = self.coder.range.wrapping_sub(bound);
            self.coder.code = self.coder.code.wrapping_sub(bound);
            (1, probability.wrapping_sub(probability >> ADAPTATION_SHIFT))
        };
        let [low, high, ..] = updated.to_le_bytes();
        let low_at = usize::try_from(probability_at).ok()?;
        self.buffer
            .image
            .bytes_mut()
            .get_mut(low_at..low_at.checked_add(2)?)?
            .copy_from_slice(&[low, high]);
        if self.coder.range < TOP_OF_THE_RANGE {
            self.normalised()?;
        }
        Some(bit)
    }

    fn normalised(&mut self) -> Option<()> {
        let byte = self.buffer.byte(self.coder.next)?;
        self.coder.code = (self.coder.code << 8) | u32::from(byte);
        self.coder.range <<= 8;
        self.coder.next = self.coder.next.checked_add(1)?;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;
    use crate::object::Object;

    const FIXED_BYTES: usize = 8 << 20;
    const ALLOWED_UNITS: u64 = 100_000;
    const UNITS_FOR_A_PIECE: u64 = 12_000;
    const PIECE_BYTES: u32 = 1 << 16;
    const CALL_TARGET: u32 = 0x0001_0000;

    #[test]
    fn fixing_calls_stops_within_one_piece_of_its_allowance() {
        let object = Object::held(Vec::new(), WorkMeter::allowing(ALLOWED_UNITS));
        let mut image = WorkingImage::zeroed(FIXED_BYTES, &object);
        let mut buffer = Buffer { image: &mut image };
        assert!(
            buffer
                .calls_fixed(0, u32::try_from(FIXED_BYTES).unwrap())
                .is_none()
        );
        let unspent = ALLOWED_UNITS - object.work().spent();
        assert!(unspent < UNITS_FOR_A_PIECE, "{unspent} units left unspent");
    }

    #[test]
    fn fixing_calls_rewrites_a_call_across_a_piece_boundary() {
        let object = Object::held(Vec::new(), WorkMeter::unlimited());
        let length = PIECE_BYTES * 3;
        let length_in_memory = usize::try_from(length).unwrap();
        let call_at = PIECE_BYTES - 2;
        let call_in_memory = usize::try_from(call_at).unwrap();
        let mut image = WorkingImage::zeroed(length_in_memory, &object);
        image.bytes_mut()[call_in_memory] = CALLS;
        image.bytes_mut()[call_in_memory + 1..call_in_memory + 5]
            .copy_from_slice(&CALL_TARGET.to_be_bytes());
        let mut buffer = Buffer { image: &mut image };
        assert!(buffer.calls_fixed(0, length).is_some());
        let target = CALL_TARGET.wrapping_sub(call_at).wrapping_sub(1);
        assert_eq!(image.word(call_in_memory + 1), Some(target));
    }
}
