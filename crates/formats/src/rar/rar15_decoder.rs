use debar_platform::input::InputError;

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};
use crate::rar::rar4_matches::Match;
use crate::rar::rar4_stream::Rar4Stream;
use crate::rar::rar15_averages::Average;
use crate::rar::rar15_numbers::{
    LENGTHS_WHILE_LONG, LENGTHS_WHILE_SHORT, NumberCode, PLACES_ANYWHERE, PLACES_AROUND_THE_MIDDLE,
    PLACES_IN_THE_FIRST_HALF, PLACES_NEAR_THE_FRONT, PLACES_NEAREST_THE_FRONT,
};
use crate::rar::rar15_operations::{Operation, Operations};
use crate::rar::rar15_short_forms::{LengthsAfterAZero, ShortForm, short_form};
use crate::rar::rar15_use_orders::{StepwiseOrder, UseOrder};

type LiteralPlace = Average<256>;
type LongPlace = Average<256>;
type ShortLength = Average<16>;
type LongLength = Average<32>;

const HIGHEST_COUNT_OF_A_LITERAL: u8 = 161;
const HIGHEST_COUNT_OF_A_DISTANCE: u8 = 255;
const LITERAL_PLACE_AT_THE_START: LiteralPlace = LiteralPlace::of(53, 0);
const LITERAL_PLACE_CODES: [(LiteralPlace, &NumberCode); 4] = [
    (LiteralPlace::of(14, 0), &PLACES_NEAREST_THE_FRONT),
    (LiteralPlace::of(54, 0), &PLACES_NEAR_THE_FRONT),
    (LiteralPlace::of(94, 0), &PLACES_IN_THE_FIRST_HALF),
    (LiteralPlace::of(118, 0), &PLACES_AROUND_THE_MIDDLE),
];
const LITERALS_BEFORE_THE_LITERAL_ONLY_MODE: u32 = 17;
const LITERAL_ONLY_ESCAPE: u32 = 0;
const ESCAPED_MATCH_LENGTH: u32 = 3;
const ESCAPED_DISTANCE_LOW_BITS: u32 = 5;
const REPEATS_BEFORE_THE_ONE_BIT_REPEAT: u32 = 2;
const SHORT_LENGTH_WITH_MORE_AFTER_A_ZERO: ShortLength = ShortLength::of(2, 5);
const SHORTEST_PLAIN_MATCH: u32 = 2;
const SHORTEST_REMEMBERED_MATCH: u32 = 2;
const NEWEST: usize = 1;
const LENGTH_THAT_SWITCHES_THE_FAR_FORM: u32 = 255;
const SHORTEST_FAR_MATCH: u32 = 5;
const NEAREST_FAR_MATCH: u32 = 1 << FAR_DISTANCE_BITS;
const FAR_DISTANCE_BITS: u32 = 15;
const LONG_LENGTH_READ_BY_A_CODE: LongLength = LongLength::of(2, 0);
const LONG_LENGTH_READ_BY_THE_LONG_CODE: LongLength = LongLength::of(3, 26);
const ZEROS_BEFORE_A_LENGTH_IN_FULL: u32 = 8;
const LENGTH_IN_FULL_BITS: u32 = 8;
const LONG_PLACE_PAST_THE_NEAREST: LongPlace = LongPlace::of(7, 0);
const LONG_PLACE_PAST_THE_NEAR: LongPlace = LongPlace::of(41, 0);
const LOW_DISTANCE_BITS: u32 = 7;
const SHORTEST_LONG_MATCH: u32 = 3;
const NEAR_DISTANCE: u32 = 256;
const BYTES_ADDED_TO_A_NEAR_LONG_MATCH: u32 = 8;
const FAR_FROM_AT_THE_START: u32 = 8_193;
const FAR_FROM_WHEN_CLOSE_MATCHES_ABOUND: u32 = 32_512;
const CLOSE_MATCHES_THAT_ABOUND: u8 = 177;
const LITERAL_PLACE_OF_VARIED_DATA: LiteralPlace = LiteralPlace::of(42, 0);
const HIGHEST_LENGTH_NUMBER: u32 = 255;

pub const BYTES_OF_A_RAR15_STEP_AT_MOST: u32 =
    HIGHEST_LENGTH_NUMBER + SHORTEST_LONG_MATCH + BYTES_ADDED_TO_A_NEAR_LONG_MATCH;

#[derive(Clone)]
pub struct Rar15State {
    operations: Operations,
    literals: UseOrder,
    literal_place: LiteralPlace,
    literals_in_a_row: u32,
    literal_only: bool,
    short_distances: StepwiseOrder,
    short_length: ShortLength,
    repeats_in_a_row: u32,
    far_form_in_use: bool,
    high_distances: UseOrder,
    long_place: LongPlace,
    long_length: LongLength,
    close_matches: u8,
    far_from: u32,
}

impl Rar15State {
    pub fn new(packed: &Object<'_>) -> Result<Self, ModuleError> {
        let mut high_distances = UseOrder::rising(HIGHEST_COUNT_OF_A_DISTANCE);
        high_distances.count_anew(packed)?;
        Ok(Self {
            operations: Operations::new(),
            literals: UseOrder::rising(HIGHEST_COUNT_OF_A_LITERAL),
            literal_place: LITERAL_PLACE_AT_THE_START,
            literals_in_a_row: 0,
            literal_only: false,
            short_distances: StepwiseOrder::rising(),
            short_length: ShortLength::of(0, 0),
            repeats_in_a_row: 0,
            far_form_in_use: false,
            high_distances,
            long_place: LongPlace::of(0, 0),
            long_length: LongLength::of(0, 0),
            close_matches: 0,
            far_from: FAR_FROM_AT_THE_START,
        })
    }

    pub const fn entry_started(&mut self) {
        self.operations.drop_the_flags_left();
        self.literal_only = false;
        self.repeats_in_a_row = 0;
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
        match self.operations.next(bits, packed)? {
            Operation::Literal => self.literal(lz, bits, packed),
            Operation::LongMatch => self.long_match(lz, bits, packed),
            Operation::ShortMatch => self.short_match(lz, bits),
        }
    }

    fn literal(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        let place = place_of(self.literal_place_code().read_from(bits)?);
        self.literals_in_a_row = self.literals_in_a_row.saturating_add(1);
        self.literal_only = self.literals_in_a_row >= LITERALS_BEFORE_THE_LITERAL_ONLY_MODE
            && self.operations.at_the_end_of_a_flag_byte();
        self.literal_at(place, lz, bits, packed)
    }

    fn literal_only_step(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        let number = self.literal_place_code().read_from(bits)?;
        if number != LITERAL_ONLY_ESCAPE {
            return self.literal_at(place_of(number.saturating_sub(1)), lz, bits, packed);
        }
        if bits.bits(1)? == 1 {
            self.literal_only = false;
            self.literals_in_a_row = 0;
            return Ok(0);
        }
        let length = ESCAPED_MATCH_LENGTH.saturating_add(bits.bits(1)?);
        let high = PLACES_IN_THE_FIRST_HALF.read_from(bits)?;
        let distance = with_low_bits(high, ESCAPED_DISTANCE_LOW_BITS, bits)?;
        copied(Match { length, distance }, lz, bits)
    }

    fn literal_place_code(&self) -> &'static NumberCode {
        LITERAL_PLACE_CODES
            .iter()
            .find(|(below, _)| self.literal_place < *below)
            .map_or(&PLACES_ANYWHERE, |(_, code)| code)
    }

    fn literal_at(
        &mut self,
        place: u8,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        self.literal_place.take_in(u32::from(place));
        self.operations.literal_decoded();
        lz.put(self.literals.use_at(place, packed)?, bits);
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
                return copied(lz.matches.last(), lz, bits);
            }
            self.repeats_in_a_row = 0;
        }
        let form = short_form(bits, self.lengths_after_a_zero(), self.far_form_in_use)?;
        self.repeats_in_a_row = match form {
            ShortForm::Repeat => self.repeats_in_a_row.saturating_add(1),
            ShortForm::PlainLength(_) | ShortForm::Remembered { .. } | ShortForm::Far => 0,
        };
        match form {
            ShortForm::Repeat => copied(lz.matches.last(), lz, bits),
            ShortForm::PlainLength(length) => self.plain_match(length, lz, bits),
            ShortForm::Remembered { back } => self.match_at_a_remembered_distance(back, lz, bits),
            ShortForm::Far => far_match(lz, bits),
        }
    }

    fn lengths_after_a_zero(&self) -> LengthsAfterAZero {
        if self.short_length < SHORT_LENGTH_WITH_MORE_AFTER_A_ZERO {
            LengthsAfterAZero::Two
        } else {
            LengthsAfterAZero::TwoToFour
        }
    }

    fn plain_match(
        &mut self,
        length: u32,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
    ) -> Result<u64, ModuleError> {
        self.short_length
            .take_in(length.saturating_sub(SHORTEST_PLAIN_MATCH));
        let place = place_of(PLACES_IN_THE_FIRST_HALF.read_from(bits)?);
        let distance = u32::from(self.short_distances.use_at(place)).saturating_add(1);
        remembered_and_copied(Match { length, distance }, lz, bits)
    }

    fn match_at_a_remembered_distance(
        &mut self,
        back: usize,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
    ) -> Result<u64, ModuleError> {
        let number = LENGTHS_WHILE_SHORT.read_from(bits)?;
        if back == NEWEST && number == LENGTH_THAT_SWITCHES_THE_FAR_FORM {
            self.far_form_in_use = !self.far_form_in_use;
            return Ok(0);
        }
        let distance = lz.matches.distance_back(back);
        let length = number
            .saturating_add(SHORTEST_REMEMBERED_MATCH)
            .saturating_add(u32::from(distance > NEAR_DISTANCE))
            .saturating_add(u32::from(distance >= self.far_from));
        remembered_and_copied(Match { length, distance }, lz, bits)
    }

    fn long_match(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u64, ModuleError> {
        self.literals_in_a_row = 0;
        self.operations.long_match_decoded();
        let far_from_afterwards = self.far_from_after_a_long_match();
        let number = self.long_length_number(bits)?;
        let distance = self.long_distance(bits, packed)?;
        let length = number
            .saturating_add(SHORTEST_LONG_MATCH)
            .saturating_add(if distance <= NEAR_DISTANCE {
                BYTES_ADDED_TO_A_NEAR_LONG_MATCH
            } else {
                0
            })
            .saturating_add(u32::from(distance >= self.far_from));
        self.close_matches = match number {
            0 if distance <= self.far_from => self.close_matches.saturating_add(1),
            1 | 4 => self.close_matches,
            _ => self.close_matches.saturating_sub(1),
        };
        self.far_from = far_from_afterwards;
        remembered_and_copied(Match { length, distance }, lz, bits)
    }

    fn far_from_after_a_long_match(&self) -> u32 {
        let varied_data_in_short_matches = self.literal_place >= LITERAL_PLACE_OF_VARIED_DATA
            && self.long_length < LONG_LENGTH_READ_BY_A_CODE;
        if self.close_matches >= CLOSE_MATCHES_THAT_ABOUND || varied_data_in_short_matches {
            FAR_FROM_WHEN_CLOSE_MATCHES_ABOUND
        } else {
            FAR_FROM_AT_THE_START
        }
    }

    fn long_length_number(&mut self, bits: &mut PackedBits<'_>) -> Result<u32, InputError> {
        let number = if self.long_length < LONG_LENGTH_READ_BY_A_CODE {
            zeros_or_a_length_in_full(bits)?
        } else if self.long_length < LONG_LENGTH_READ_BY_THE_LONG_CODE {
            LENGTHS_WHILE_SHORT.read_from(bits)?
        } else {
            LENGTHS_WHILE_LONG.read_from(bits)?
        };
        self.long_length.take_in(number);
        Ok(number)
    }

    fn long_distance(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u32, ModuleError> {
        let code = if self.long_place < LONG_PLACE_PAST_THE_NEAREST {
            &PLACES_NEAREST_THE_FRONT
        } else if self.long_place < LONG_PLACE_PAST_THE_NEAR {
            &PLACES_NEAR_THE_FRONT
        } else {
            &PLACES_IN_THE_FIRST_HALF
        };
        let number = code.read_from(bits)?;
        self.long_place.take_in(number);
        let high = self.high_distances.use_at(place_of(number), packed)?;
        Ok(with_low_bits(u32::from(high), LOW_DISTANCE_BITS, bits)?)
    }
}

fn place_of(number: u32) -> u8 {
    u8::try_from(number).unwrap_or(0)
}

fn with_low_bits(high: u32, low_bits: u32, bits: &mut PackedBits<'_>) -> Result<u32, InputError> {
    Ok(high.wrapping_shl(low_bits) | bits.bits(low_bits)?)
}

fn zeros_or_a_length_in_full(bits: &mut PackedBits<'_>) -> Result<u32, InputError> {
    let ahead = bits.peek(PEEKED_BITS)?;
    let zeros = ahead
        .leading_zeros()
        .saturating_sub(u32::BITS - PEEKED_BITS);
    if zeros < ZEROS_BEFORE_A_LENGTH_IN_FULL {
        bits.skip(zeros.saturating_add(1));
        return Ok(zeros);
    }
    bits.skip(ZEROS_BEFORE_A_LENGTH_IN_FULL);
    bits.bits(LENGTH_IN_FULL_BITS)
}

fn far_match(lz: &mut Rar4Stream, bits: &mut PackedBits<'_>) -> Result<u64, ModuleError> {
    let found = Match {
        length: LENGTHS_WHILE_LONG
            .read_from(bits)?
            .saturating_add(SHORTEST_FAR_MATCH),
        distance: bits
            .bits(FAR_DISTANCE_BITS)?
            .saturating_add(NEAREST_FAR_MATCH),
    };
    lz.matches.set_last(found);
    copied(found, lz, bits)
}

fn remembered_and_copied(
    found: Match,
    lz: &mut Rar4Stream,
    bits: &mut PackedBits<'_>,
) -> Result<u64, ModuleError> {
    lz.matches.remember_in_turn(found);
    copied(found, lz, bits)
}

fn copied(
    found: Match,
    lz: &mut Rar4Stream,
    bits: &mut PackedBits<'_>,
) -> Result<u64, ModuleError> {
    lz.copied(found.length, found.distance, bits)?;
    Ok(u64::from(found.length))
}
