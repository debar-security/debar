use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};
use crate::rar::rar4_matches::Match;
use crate::rar::rar4_stream::Rar4Stream;

const PLACES: usize = 256;
const COUNT_MASK: u16 = 0x00ff;
const VALUE_SHIFT: u16 = 8;
const LITERAL_COUNT_LIMIT: u16 = 0xa1;
const RESCALE_STEPS: usize = 2 * PLACES;
const PLACES_PER_RESCALED_COUNT: usize = 32;
const PLACES_PER_RESCALED_COUNT_SHIFT: u32 = 5;
const HIGHEST_RESCALED_COUNT: usize = 7;
const NUMBER_BITS_KEPT: u32 = 0xfff0;
const FLAG_TESTED: u32 = 0x80;
const FLAGS_IN_A_BYTE: i32 = 8;
const PLACE_KEEPING_THE_FLAGS: u32 = 256;
const LITERALS_BEFORE_THE_LITERAL_ONLY_MODE: u32 = 16;
const AVERAGE_PLACE_AT_THE_START: u32 = 0x3500;
const FAR_DISTANCE_AT_THE_START: u32 = 0x2001;
const FAR_DISTANCE_RAISED: u32 = 0x7f00;
const WEIGHT_AT_THE_START: u32 = 0x80;
const WEIGHT_STEP: u32 = 16;
const WEIGHT_AFTER_A_RESCALE: u32 = 0x90;
const LARGEST_WEIGHT: u32 = 0xff;
const SHORT_LENGTH_TABLE_FROM: u32 = 37;
const REPEATS_BEFORE_THE_ONE_BIT_REPEAT: u32 = 2;
const SHORT_INDEX_PEEKED_BITS: u32 = 8;
const LAST_PLAIN_SHORT_INDEX: usize = 8;
const REPEAT_INDEX: usize = 9;
const FIRST_OLD_DISTANCE_INDEX: usize = 10;
const LAST_OLD_DISTANCE_INDEX: usize = 13;
const SHORTEST_SHORT_MATCH: u32 = 2;
const SHORTEST_OLD_DISTANCE_MATCH: u32 = 2;
const SHORTEST_FAR_SHORT_MATCH: u32 = 5;
const FAR_SHORT_DISTANCE: u32 = 0x8000;
const FAR_SHORT_DISTANCE_BITS: u32 = 15;
const LENGTH_TOGGLING_THE_FAR_CODE: u32 = 255;
const NEAR_DISTANCE: u32 = 256;
const LONG_LENGTH_BY_L2_FROM: u32 = 122;
const LONG_LENGTH_BY_L1_FROM: u32 = 64;
const LONG_LENGTH_IN_SIXTEEN_BITS_BELOW: u32 = 0x100;
const LONG_DISTANCE_BY_HF2_ABOVE: u32 = 0x28ff;
const LONG_DISTANCE_BY_HF1_ABOVE: u32 = 0x6ff;
const LONG_DISTANCE_LOW_BITS: u32 = 7;
const SHORTEST_LONG_MATCH: u32 = 3;
const NEAR_LONG_MATCH_BONUS: u32 = 8;
const RAW_LENGTHS_LEAVING_THE_AVERAGE: [u32; 2] = [1, 4];
const FAR_AVERAGE_ABOVE: u32 = 0xb0;
const FAR_AVERAGE_PLACE_FROM: u32 = 0x2a00;
const FAR_AVERAGE_LENGTH_BELOW: u32 = 0x40;
const ESCAPED_MATCH_DISTANCE_LOW_BITS: u32 = 5;
const ESCAPED_SHORT_LENGTH: u32 = 3;
const ESCAPED_LONG_LENGTH: u32 = 4;
const LITERAL_CODE_ABOVE: [(u32, usize); 4] = [(0x75ff, 4), (0x5dff, 3), (0x35ff, 2), (0x0dff, 1)];

pub const BYTES_OF_A_RAR15_STEP_AT_MOST: u32 =
    LENGTH_TOGGLING_THE_FAR_CODE + SHORTEST_LONG_MATCH + NEAR_LONG_MATCH_BONUS;

struct FixedCode {
    start: u32,
    bounds: &'static [u32],
    bases: [u32; 13],
}

const L1: FixedCode = FixedCode {
    start: 2,
    bounds: &[
        0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff,
    ],
    bases: [0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32],
};
const L2: FixedCode = FixedCode {
    start: 3,
    bounds: &[
        0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff,
    ],
    bases: [0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36],
};
const HF0: FixedCode = FixedCode {
    start: 4,
    bounds: &[
        0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff,
    ],
    bases: [0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33],
};
const HF1: FixedCode = FixedCode {
    start: 5,
    bounds: &[
        0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff,
    ],
    bases: [0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127],
};
const HF2: FixedCode = FixedCode {
    start: 5,
    bounds: &[
        0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff,
    ],
    bases: [0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0],
};
const HF3: FixedCode = FixedCode {
    start: 6,
    bounds: &[0x0800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff],
    bases: [0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0],
};
const HF4: FixedCode = FixedCode {
    start: 8,
    bounds: &[0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff],
    bases: [0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0],
};
const PLACE_CODES: [&FixedCode; 5] = [&HF0, &HF1, &HF2, &HF3, &HF4];

struct ShortIndexCode {
    near: [(u8, u32); 15],
    far: [(u8, u32); 15],
}

const NEAR_SHORT_LENGTHS: ShortIndexCode = ShortIndexCode {
    near: [
        (0b0, 1),
        (0b101, 3),
        (0b1101, 4),
        (0b1110, 4),
        (0b1_1110, 5),
        (0b11_1110, 6),
        (0b111_1110, 7),
        (0b1111_1110, 8),
        (0b1111_1111, 8),
        (0b1100, 4),
        (0b1000, 4),
        (0b1_0010, 5),
        (0b10_0110, 6),
        (0b10_0111, 6),
        (0b1011, 4),
    ],
    far: [
        (0b0, 1),
        (0b1010, 4),
        (0b1101, 4),
        (0b1110, 4),
        (0b1_1110, 5),
        (0b11_1110, 6),
        (0b111_1110, 7),
        (0b1111_1110, 8),
        (0b1111_1111, 8),
        (0b1100, 4),
        (0b1000, 4),
        (0b1_0010, 5),
        (0b10_0110, 6),
        (0b10_0111, 6),
        (0b1011, 4),
    ],
};

const LONGER_SHORT_LENGTHS: ShortIndexCode = ShortIndexCode {
    near: [
        (0b00, 2),
        (0b010, 3),
        (0b011, 3),
        (0b101, 3),
        (0b1101, 4),
        (0b1110, 4),
        (0b1_1110, 5),
        (0b11_1110, 6),
        (0b11_1111, 6),
        (0b1100, 4),
        (0b1000, 4),
        (0b1_0010, 5),
        (0b10_0110, 6),
        (0b10_0111, 6),
        (0b1011, 4),
    ],
    far: [
        (0b00, 2),
        (0b010, 3),
        (0b011, 3),
        (0b1010, 4),
        (0b1101, 4),
        (0b1110, 4),
        (0b1_1110, 5),
        (0b11_1110, 6),
        (0b11_1111, 6),
        (0b1100, 4),
        (0b1000, 4),
        (0b1_0010, 5),
        (0b10_0110, 6),
        (0b10_0111, 6),
        (0b1011, 4),
    ],
};

#[derive(Clone, Copy)]
enum CountLimit {
    Above(u16),
    Wrapped,
}

#[derive(Clone)]
struct AdaptiveList {
    entries: [u16; PLACES],
    next_place: [u8; PLACES],
    limit: CountLimit,
}

impl AdaptiveList {
    fn of(value_at: impl Fn(usize) -> u8, limit: CountLimit) -> Self {
        let mut entries = [0u16; PLACES];
        for (place, entry) in entries.iter_mut().enumerate() {
            *entry = u16::from(value_at(place)) << VALUE_SHIFT;
        }
        Self {
            entries,
            next_place: [0; PLACES],
            limit,
        }
    }

    fn value_at(&self, place: usize) -> u8 {
        let entry = self.entries.get(place).copied().unwrap_or(0);
        u8::try_from(entry >> VALUE_SHIFT).unwrap_or(0)
    }

    fn used(&mut self, place: usize, packed: &Object<'_>) -> Result<(), ModuleError> {
        loop {
            let entry = self.entries.get(place).copied().unwrap_or(0);
            let count = usize::from(entry & COUNT_MASK);
            let next = self.next_place.get(count).copied().unwrap_or(0);
            if let Some(slot) = self.next_place.get_mut(count) {
                *slot = slot.wrapping_add(1);
            }
            let bumped = entry.wrapping_add(1);
            let passed = match self.limit {
                CountLimit::Above(limit) => bumped & COUNT_MASK > limit,
                CountLimit::Wrapped => bumped & COUNT_MASK == 0,
            };
            if passed {
                self.rescaled(packed)?;
                continue;
            }
            let moved = self.entries.get(usize::from(next)).copied().unwrap_or(0);
            if let Some(slot) = self.entries.get_mut(place) {
                *slot = moved;
            }
            if let Some(slot) = self.entries.get_mut(usize::from(next)) {
                *slot = bumped;
            }
            return Ok(());
        }
    }

    fn rescaled(&mut self, packed: &Object<'_>) -> Result<(), ModuleError> {
        packed.charge_decoded(RESCALE_STEPS)?;
        for (place, entry) in self.entries.iter_mut().enumerate() {
            let count =
                HIGHEST_RESCALED_COUNT.saturating_sub(place >> PLACES_PER_RESCALED_COUNT_SHIFT);
            *entry = (*entry & !COUNT_MASK) | u16::try_from(count).unwrap_or(0);
        }
        self.next_place = [0; PLACES];
        for (count, next) in self
            .next_place
            .iter_mut()
            .enumerate()
            .take(HIGHEST_RESCALED_COUNT)
        {
            *next = u8::try_from(
                HIGHEST_RESCALED_COUNT
                    .saturating_sub(count)
                    .saturating_mul(PLACES_PER_RESCALED_COUNT),
            )
            .unwrap_or(0);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Rar15State {
    literals: AdaptiveList,
    long_distances: AdaptiveList,
    flags: AdaptiveList,
    short_distances: [u8; PLACES],
    average_place: u32,
    average_long_place: u32,
    average_short_length: u32,
    average_long_length: u32,
    average_far_length: u32,
    literal_weight: u32,
    match_weight: u32,
    literals_in_a_row: u32,
    far_distance: u32,
    far_short_code: bool,
    repeats_in_a_row: u32,
    literal_only: bool,
    flag_bits: u32,
    flags_left: i32,
}

impl Rar15State {
    pub fn new(packed: &Object<'_>) -> Result<Self, ModuleError> {
        let mut long_distances = AdaptiveList::of(byte_of, CountLimit::Wrapped);
        long_distances.rescaled(packed)?;
        Ok(Self {
            literals: AdaptiveList::of(byte_of, CountLimit::Above(LITERAL_COUNT_LIMIT)),
            long_distances,
            flags: AdaptiveList::of(
                |place| byte_of(PLACES.wrapping_sub(place)),
                CountLimit::Wrapped,
            ),
            short_distances: std::array::from_fn(byte_of),
            average_place: AVERAGE_PLACE_AT_THE_START,
            average_long_place: 0,
            average_short_length: 0,
            average_long_length: 0,
            average_far_length: 0,
            literal_weight: WEIGHT_AT_THE_START,
            match_weight: WEIGHT_AT_THE_START,
            literals_in_a_row: 0,
            far_distance: FAR_DISTANCE_AT_THE_START,
            far_short_code: false,
            repeats_in_a_row: 0,
            literal_only: false,
            flag_bits: 0,
            flags_left: 0,
        })
    }

    pub fn entry_started(
        &mut self,
        bits: &mut PackedBits<'_>,
        declared: u64,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        self.flag_bits = 0;
        self.flags_left = 0;
        self.literal_only = false;
        self.repeats_in_a_row = 0;
        if declared >= 1 {
            self.flags_read(bits, packed)?;
            self.flags_left = FLAGS_IN_A_BYTE;
        }
        Ok(())
    }

    pub fn step(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        if self.literal_only {
            return self.literal_only_step(lz, bits, packed);
        }
        let matches_lead = self.match_weight > self.literal_weight;
        if self.next_flag(bits, packed)? {
            return if matches_lead {
                self.long_match(lz, bits, packed)
            } else {
                self.literal(lz, bits, packed)
            };
        }
        if self.next_flag(bits, packed)? {
            return if matches_lead {
                self.literal(lz, bits, packed)
            } else {
                self.long_match(lz, bits, packed)
            };
        }
        self.short_match(lz, bits)
    }

    fn next_flag(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        self.flags_left = self.flags_left.saturating_sub(1);
        if self.flags_left < 0 {
            self.flags_read(bits, packed)?;
            self.flags_left = FLAGS_IN_A_BYTE.saturating_sub(1);
        }
        let set = self.flag_bits & FLAG_TESTED != 0;
        self.flag_bits = self.flag_bits.wrapping_shl(1);
        Ok(set)
    }

    fn flags_read(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        let place = number(bits, &HF2)?;
        if place >= PLACE_KEEPING_THE_FLAGS {
            return Ok(());
        }
        let place = usize::try_from(place).unwrap_or(0);
        self.flag_bits = u32::from(self.flags.value_at(place));
        self.flags.used(place, packed)
    }

    fn literal_place(&self, bits: &mut PackedBits<'_>) -> Result<u32, ModuleError> {
        let code = LITERAL_CODE_ABOVE
            .iter()
            .find(|(above, _)| self.average_place > *above)
            .map_or(0, |(_, code)| *code);
        number(bits, PLACE_CODES.get(code).copied().unwrap_or(&HF0))
    }

    fn literal(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        let place = self.literal_place(bits)?;
        let counted = self.literals_in_a_row;
        self.literals_in_a_row = counted.wrapping_add(1);
        if counted >= LITERALS_BEFORE_THE_LITERAL_ONLY_MODE && self.flags_left == 0 {
            self.literal_only = true;
        }
        self.literal_at(
            lz,
            bits,
            usize::try_from(place).unwrap_or(0) & (PLACES - 1),
            packed,
        )
    }

    fn literal_only_step(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        let place = self.literal_place(bits)?;
        if let Some(index) = place.checked_sub(1) {
            return self.literal_at(lz, bits, usize::try_from(index).unwrap_or(0), packed);
        }
        if bits.bits(1)? == 1 {
            self.literal_only = false;
            self.literals_in_a_row = 0;
            return Ok(0);
        }
        let length = if bits.bits(1)? == 1 {
            ESCAPED_LONG_LENGTH
        } else {
            ESCAPED_SHORT_LENGTH
        };
        let distance = number(bits, &HF2)?
            .wrapping_shl(ESCAPED_MATCH_DISTANCE_LOW_BITS)
            .wrapping_add(bits.bits(ESCAPED_MATCH_DISTANCE_LOW_BITS)?);
        lz.copied(length, distance, bits)?;
        Ok(u64::from(length))
    }

    fn literal_at(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        index: usize,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        let byte = self.literals.value_at(index);
        self.average_place = self
            .average_place
            .wrapping_add(u32::try_from(index).unwrap_or(0));
        self.average_place = self.average_place.wrapping_sub(self.average_place >> 8);
        self.literal_weight = self.literal_weight.wrapping_add(WEIGHT_STEP);
        if self.literal_weight > LARGEST_WEIGHT {
            self.literal_weight = WEIGHT_AFTER_A_RESCALE;
            self.match_weight >>= 1;
        }
        lz.put(byte, bits);
        self.literals.used(index, packed)?;
        Ok(1)
    }

    fn short_match(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
    ) -> Result<u64, ModuleError> {
        self.literals_in_a_row = 0;
        if self.repeats_in_a_row == REPEATS_BEFORE_THE_ONE_BIT_REPEAT {
            if bits.bits(1)? == 1 {
                return repeated(lz, bits);
            }
            self.repeats_in_a_row = 0;
        }
        let index = self.short_index(bits)?;
        match index {
            plain if plain <= LAST_PLAIN_SHORT_INDEX => {
                self.repeats_in_a_row = 0;
                let plain = u32::try_from(plain).unwrap_or(0);
                let length = SHORTEST_SHORT_MATCH.wrapping_add(plain);
                self.average_short_length = self.average_short_length.wrapping_add(plain);
                self.average_short_length = self
                    .average_short_length
                    .wrapping_sub(self.average_short_length >> 4);
                let place = usize::try_from(number(bits, &HF2)?).unwrap_or(0) & (PLACES - 1);
                let value = self.short_distances.get(place).copied().unwrap_or(0);
                if let Some(before) = place.checked_sub(1) {
                    self.short_distances.swap(before, place);
                }
                let distance = u32::from(value).wrapping_add(1);
                matched(lz, length, distance, bits)
            }
            REPEAT_INDEX => {
                self.repeats_in_a_row = self.repeats_in_a_row.wrapping_add(1);
                repeated(lz, bits)
            }
            old if old <= LAST_OLD_DISTANCE_INDEX => {
                self.repeats_in_a_row = 0;
                let back = old.saturating_sub(REPEAT_INDEX);
                let distance = lz.matches.distance_back(back);
                let raw = number(bits, &L1)?;
                if old == FIRST_OLD_DISTANCE_INDEX && raw == LENGTH_TOGGLING_THE_FAR_CODE {
                    self.far_short_code = !self.far_short_code;
                    return Ok(0);
                }
                let mut length = SHORTEST_OLD_DISTANCE_MATCH.wrapping_add(raw);
                if distance > NEAR_DISTANCE {
                    length = length.wrapping_add(1);
                }
                if distance >= self.far_distance {
                    length = length.wrapping_add(1);
                }
                matched(lz, length, distance, bits)
            }
            _ => {
                self.repeats_in_a_row = 0;
                let length = SHORTEST_FAR_SHORT_MATCH.wrapping_add(number(bits, &L2)?);
                let distance = FAR_SHORT_DISTANCE.wrapping_add(bits.bits(FAR_SHORT_DISTANCE_BITS)?);
                lz.matches.set_last(Match { length, distance });
                lz.copied(length, distance, bits)?;
                Ok(u64::from(length))
            }
        }
    }

    fn short_index(&self, bits: &mut PackedBits<'_>) -> Result<usize, ModuleError> {
        let table = if self.average_short_length < SHORT_LENGTH_TABLE_FROM {
            &NEAR_SHORT_LENGTHS
        } else {
            &LONGER_SHORT_LENGTHS
        };
        let codes = if self.far_short_code {
            &table.far
        } else {
            &table.near
        };
        let peeked = bits.peek(SHORT_INDEX_PEEKED_BITS)?;
        for (index, (code, length)) in codes.iter().enumerate() {
            if peeked >> SHORT_INDEX_PEEKED_BITS.saturating_sub(*length) == u32::from(*code) {
                bits.skip(*length);
                return Ok(index);
            }
        }
        Ok(0)
    }

    fn long_match(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        self.literals_in_a_row = 0;
        self.match_weight = self.match_weight.wrapping_add(WEIGHT_STEP);
        if self.match_weight > LARGEST_WEIGHT {
            self.match_weight = WEIGHT_AFTER_A_RESCALE;
            self.literal_weight >>= 1;
        }
        let average_long_length_before = self.average_long_length;
        let raw = if self.average_long_length >= LONG_LENGTH_BY_L2_FROM {
            number(bits, &L2)?
        } else if self.average_long_length >= LONG_LENGTH_BY_L1_FROM {
            number(bits, &L1)?
        } else {
            let peeked = bits.peek(PEEKED_BITS)?;
            if peeked < LONG_LENGTH_IN_SIXTEEN_BITS_BELOW {
                bits.skip(PEEKED_BITS);
                peeked
            } else {
                let zeros = u16::try_from(peeked).unwrap_or(u16::MAX).leading_zeros();
                bits.skip(zeros.saturating_add(1));
                zeros
            }
        };
        self.average_long_length = self.average_long_length.wrapping_add(raw);
        self.average_long_length = self
            .average_long_length
            .wrapping_sub(self.average_long_length >> 5);
        let code = if self.average_long_place > LONG_DISTANCE_BY_HF2_ABOVE {
            &HF2
        } else if self.average_long_place > LONG_DISTANCE_BY_HF1_ABOVE {
            &HF1
        } else {
            &HF0
        };
        let place = number(bits, code)?;
        self.average_long_place = self.average_long_place.wrapping_add(place);
        self.average_long_place = self
            .average_long_place
            .wrapping_sub(self.average_long_place >> 8);
        let place = usize::try_from(place).unwrap_or(0) & (PLACES - 1);
        let high = u32::from(self.long_distances.value_at(place));
        self.long_distances.used(place, packed)?;
        let distance = high
            .wrapping_shl(LONG_DISTANCE_LOW_BITS)
            .wrapping_add(bits.bits(LONG_DISTANCE_LOW_BITS)?);
        let average_far_length_before = self.average_far_length;
        if !RAW_LENGTHS_LEAVING_THE_AVERAGE.contains(&raw) {
            if raw == 0 && distance <= self.far_distance {
                self.average_far_length = self.average_far_length.wrapping_add(1);
                self.average_far_length = self
                    .average_far_length
                    .wrapping_sub(self.average_far_length >> 8);
            } else if self.average_far_length > 0 {
                self.average_far_length = self.average_far_length.wrapping_sub(1);
            }
        }
        let mut length = raw.wrapping_add(SHORTEST_LONG_MATCH);
        if distance >= self.far_distance {
            length = length.wrapping_add(1);
        }
        if distance <= NEAR_DISTANCE {
            length = length.wrapping_add(NEAR_LONG_MATCH_BONUS);
        }
        self.far_distance = if average_far_length_before > FAR_AVERAGE_ABOVE
            || (self.average_place >= FAR_AVERAGE_PLACE_FROM
                && average_long_length_before < FAR_AVERAGE_LENGTH_BELOW)
        {
            FAR_DISTANCE_RAISED
        } else {
            FAR_DISTANCE_AT_THE_START
        };
        matched(lz, length, distance, bits)
    }
}

fn matched(
    lz: &mut Rar4Stream,
    length: u32,
    distance: u32,
    bits: &mut PackedBits<'_>,
) -> Result<u64, ModuleError> {
    lz.matches.remember_in_turn(Match { length, distance });
    lz.copied(length, distance, bits)?;
    Ok(u64::from(length))
}

fn repeated(lz: &mut Rar4Stream, bits: &mut PackedBits<'_>) -> Result<u64, ModuleError> {
    let Match { length, distance } = lz.matches.last();
    lz.copied(length, distance, bits)?;
    Ok(u64::from(length))
}

fn byte_of(place: usize) -> u8 {
    u8::try_from(place & (PLACES - 1)).unwrap_or(0)
}

fn number(bits: &mut PackedBits<'_>, code: &FixedCode) -> Result<u32, ModuleError> {
    let kept = bits.peek(PEEKED_BITS)? & NUMBER_BITS_KEPT;
    let passed = code
        .bounds
        .iter()
        .take_while(|bound| **bound <= kept)
        .count();
    let length = code
        .start
        .saturating_add(u32::try_from(passed).unwrap_or(0));
    bits.skip(length);
    let below = passed
        .checked_sub(1)
        .and_then(|last| code.bounds.get(last))
        .copied()
        .unwrap_or(0);
    let base = usize::try_from(length)
        .ok()
        .and_then(|length| code.bases.get(length))
        .copied()
        .unwrap_or(0);
    Ok(kept
        .wrapping_sub(below)
        .checked_shr(PEEKED_BITS.saturating_sub(length))
        .unwrap_or(0)
        .wrapping_add(base))
}
