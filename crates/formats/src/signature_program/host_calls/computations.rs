use debar_image::{Arguments, Computation};

use crate::exact_mathematics::{cosine, exponential, natural_logarithm, power, sine, whole_part};

use super::super::memory::Pointer;
use super::super::work_of_a_run::ByteWork;
use super::super::{ProgramFault, Run, RunStop, malformed};
use super::{FAILED, PointerCheck, checked_pointer, integer, read_object};

const NO_NUMBER: u32 = 0x7fff_ffff;
const PAST_THE_WORDS_RANGE: u32 = 0x8000_0000;
const PARTS_OF_A_UNIT: f64 = 67_108_864.0;
const LOGARITHM_OF_TWO: f64 = std::f64::consts::LN_2;
const LOGARITHM_WORK: u64 = 14;
const EXPONENTIAL_WORK: u64 = 14;
const POWER_WORK: u64 = 28;
const TURN_WORK: u64 = 12;
const BUFFER_REFILL_WORK: u64 = 2;
const BYTE_VALUES: usize = 256;
const BYTE_COUNTS_WORK: u64 = 40;
const SHARE_OF_ENTROPY_WORK: u64 = 24;
const COUNTED_PIECE: u32 = 1_024;
const COUNTED_PIECE_BYTES: usize = 1_024;
const SHARES_KEPT: usize = 32;
const NUMBERS_COMPARED_WORK: u64 = 4;
const TEXT_PIECE: u32 = 64;
const TEXT_PIECE_BYTES: usize = 64;

#[inline(never)]
pub fn compute(
    run: &mut Run<'_>,
    computation: Computation,
    arguments: Arguments<'_>,
) -> Result<u32, RunStop> {
    match computation {
        Computation::RefillBuffer => refill_buffer(run, arguments),
        Computation::ByteTwoDigitsSpell => byte_two_digits_spell(run, arguments),
        Computation::NumberATextStartsWith => number_a_text_starts_with(run, arguments),
        Computation::BinaryLogarithm => binary_logarithm(run, arguments),
        Computation::ScaledPower => scaled_power(run, arguments),
        Computation::ScaledExponential => scaled_exponential(run, arguments),
        Computation::ScaledSine => scaled_sine(run, arguments),
        Computation::ScaledCosine => scaled_cosine(run, arguments),
        Computation::EntropyOfBytes => entropy_of_bytes(run, arguments),
        Computation::CompareVersions => compare_versions(run, arguments),
        Computation::HostIsDescribedBy => host_is_described_by(run, arguments),
    }
}

fn refill_buffer(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let length = integer(run, arguments, 1)?;
    let buffer = checked_pointer(run, arguments, 0, length, PointerCheck::Length)?;
    let filled = integer(run, arguments, 2)?;
    let used = integer(run, arguments, 3)?;
    if length == 0 || filled > length {
        return Ok(FAILED);
    }
    if run.position >= run.input_length {
        return Ok(0);
    }
    let Some(kept) = filled.checked_sub(used) else {
        return Ok(FAILED);
    };
    let room = length.saturating_sub(kept);
    if room == 0 {
        return Ok(FAILED);
    }
    run.charge_work(BUFFER_REFILL_WORK)?;
    if kept > 0 {
        run.charge_bytes(ByteWork::Copy, u64::from(kept))?;
        let from = buffer.moved_within_region(used.cast_signed());
        run.charge_reaching_a_buffer(buffer, kept)?;
        run.charge_reaching_a_buffer(from, kept)?;
        run.memory.copy_bytes(buffer, from, kept)?;
    }
    let read = read_object(run, buffer.moved_within_region(kept.cast_signed()), room)?;
    Ok(kept.saturating_add(read))
}

fn byte_two_digits_spell(run: &Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let digit = |index| -> Result<Option<u32>, RunStop> {
        let [character, ..] = integer(run, arguments, index)?.to_le_bytes();
        Ok(char::from(character).to_digit(16))
    };
    let (Some(high), Some(low)) = (digit(0)?, digit(1)?) else {
        return Ok(FAILED);
    };
    let spelt = u8::try_from((high << 4) | low).map_err(|_| malformed())?;
    Ok(i32::from(spelt.cast_signed()).cast_unsigned())
}

fn number_a_text_starts_with(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let length = integer(run, arguments, 1)?;
    let start = checked_pointer(
        run,
        arguments,
        0,
        length,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    let length = length.cast_signed();
    let is_before_the_end = |at: u32| i64::from(at) < i64::from(length);
    let is_the_end = |at: u32| i64::from(at) == i64::from(length);
    let mut text = TextWalked::from(start);
    let mut at = 0u32;
    while is_before_the_end(at) {
        let piece = text.piece_starting_at(run, at)?;
        let first_other = piece.iter().position(|byte| !is_space(*byte));
        let are_all = first_other.is_none();
        let spaces = counted(0..first_other.unwrap_or(piece.len()));
        at = at.saturating_add(spaces).min(length.cast_unsigned());
        if !are_all {
            break;
        }
    }
    if is_the_end(at) {
        return Ok(FAILED);
    }
    if text.byte_at(run, at)? == b'+' {
        at = at.saturating_add(1);
        if is_the_end(at) {
            return Ok(FAILED);
        }
    }
    if !text.byte_at(run, at)?.is_ascii_digit() {
        return Ok(FAILED);
    }
    if is_before_the_end(at) {
        return Err(RunStop::Fault(ProgramFault::UnansweredCall));
    }
    Ok(0)
}

fn counted(bytes: impl Iterator) -> u32 {
    u32::try_from(bytes.count()).unwrap_or(u32::MAX)
}

const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

fn binary_logarithm(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let numerator = integer(run, arguments, 0)?;
    let denominator = integer(run, arguments, 1)?;
    if denominator == 0 {
        return Ok(NO_NUMBER);
    }
    run.charge_work(LOGARITHM_WORK)?;
    let logarithm = natural_logarithm(f64::from(numerator) / f64::from(denominator));
    Ok(signed_word_nearest(
        PARTS_OF_A_UNIT * logarithm / LOGARITHM_OF_TWO,
    ))
}

fn scaled_power(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let [base, exponent, scale] = signed_integers(run, arguments)?;
    if base == 0 && exponent < 0 {
        return Ok(NO_NUMBER);
    }
    run.charge_work(POWER_WORK)?;
    let magnitude = power(f64::from(base).abs(), f64::from(exponent));
    let is_negative = base < 0 && exponent & 1 == 1;
    let powered = if is_negative { -magnitude } else { magnitude };
    Ok(signed_word_nearest(f64::from(scale) * powered))
}

fn scaled_exponential(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let Some((quotient, scale)) = quotient_and_scale(run, arguments)? else {
        return Ok(NO_NUMBER);
    };
    run.charge_work(EXPONENTIAL_WORK)?;
    Ok(low_word_of_the_nearest_long(scale * exponential(quotient)))
}

fn scaled_sine(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    scaled_by_a_turn(run, arguments, sine)
}

fn scaled_cosine(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    scaled_by_a_turn(run, arguments, cosine)
}

fn scaled_by_a_turn(
    run: &mut Run<'_>,
    arguments: Arguments<'_>,
    of_the_angle: fn(f64) -> Option<f64>,
) -> Result<u32, RunStop> {
    let Some((angle, scale)) = quotient_and_scale(run, arguments)? else {
        return Ok(NO_NUMBER);
    };
    run.charge_work(TURN_WORK)?;
    let turned = of_the_angle(angle).ok_or_else(malformed)?;
    Ok(signed_word_nearest(scale * turned))
}

fn quotient_and_scale(
    run: &Run<'_>,
    arguments: Arguments<'_>,
) -> Result<Option<(f64, f64)>, RunStop> {
    let [numerator, denominator, scale] = signed_integers(run, arguments)?;
    Ok((denominator != 0).then(|| {
        (
            f64::from(numerator) / f64::from(denominator),
            f64::from(scale),
        )
    }))
}

fn signed_integers(run: &Run<'_>, arguments: Arguments<'_>) -> Result<[i32; 3], RunStop> {
    Ok([
        integer(run, arguments, 0)?.cast_signed(),
        integer(run, arguments, 1)?.cast_signed(),
        integer(run, arguments, 2)?.cast_signed(),
    ])
}

fn half_further_from_zero(value: f64) -> f64 {
    if value < 0.0 {
        value - 0.5
    } else {
        value + 0.5
    }
}

fn signed_word_nearest(value: f64) -> u32 {
    let value = half_further_from_zero(value);
    whole_part(value.abs())
        .and_then(|whole| i64::try_from(whole).ok())
        .map(|whole| {
            if value < 0.0 {
                whole.wrapping_neg()
            } else {
                whole
            }
        })
        .and_then(|whole| i32::try_from(whole).ok())
        .map_or(PAST_THE_WORDS_RANGE, i32::cast_unsigned)
}

fn low_word_of_the_nearest_long(value: f64) -> u32 {
    let value = half_further_from_zero(value);
    let long = whole_part(value.abs())
        .and_then(|whole| i64::try_from(whole).ok())
        .map_or(i64::MIN, |whole| {
            if value < 0.0 {
                whole.wrapping_neg()
            } else {
                whole
            }
        });
    low_word(long.cast_unsigned())
}

fn low_word(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0)
}

fn entropy_of_bytes(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let length = integer(run, arguments, 1)?;
    let start = checked_pointer(
        run,
        arguments,
        0,
        length,
        PointerCheck::LengthUnlessFrameVariable,
    )?;
    if length.cast_signed() <= 0 {
        return Ok(FAILED);
    }
    run.memory.check(start, length)?;
    run.charge_work(BYTE_COUNTS_WORK)?;
    let counts = bytes_counted_by_value(run, start, length)?;
    let mut shares = SharesOfEntropy::of_bytes(length);
    let mut entropy = 0.0;
    for count in counts.into_iter().filter(|count| *count > 0) {
        entropy += shares.of_a_value_held(run, count)?;
    }
    Ok(whole_part(entropy * PARTS_OF_A_UNIT).map_or(0, low_word))
}

fn bytes_counted_by_value(
    run: &mut Run<'_>,
    start: Pointer,
    length: u32,
) -> Result<[u32; BYTE_VALUES], RunStop> {
    let mut counts = [0u32; BYTE_VALUES];
    let mut piece = [0u8; COUNTED_PIECE_BYTES];
    let mut walked = 0u32;
    while walked < length {
        let taken = length.saturating_sub(walked).min(COUNTED_PIECE);
        let from = start.moved_within_region(walked.cast_signed());
        run.charge_bytes(ByteWork::CountByValue, u64::from(taken))?;
        run.charge_reaching_a_buffer(from, taken)?;
        let held = piece
            .get_mut(..usize::try_from(taken).map_err(|_| malformed())?)
            .ok_or_else(malformed)?;
        run.memory.read(from, held)?;
        for byte in held {
            if let Some(count) = counts.get_mut(usize::from(*byte)) {
                *count = count.saturating_add(1);
            }
        }
        walked = walked.saturating_add(taken);
    }
    Ok(counts)
}

struct SharesOfEntropy {
    bytes: f64,
    kept: [(u32, f64); SHARES_KEPT],
}

impl SharesOfEntropy {
    fn of_bytes(length: u32) -> Self {
        Self {
            bytes: f64::from(length),
            kept: [(0, 0.0); SHARES_KEPT],
        }
    }

    fn of_a_value_held(&mut self, run: &mut Run<'_>, times: u32) -> Result<f64, RunStop> {
        let place = usize::try_from(times).map_or(0, |times| times % SHARES_KEPT);
        let kept = self.kept.get_mut(place).ok_or_else(malformed)?;
        if kept.0 != times {
            run.charge_work(SHARE_OF_ENTROPY_WORK)?;
            let part = f64::from(times) / self.bytes;
            let share = -part * natural_logarithm(part) / LOGARITHM_OF_TWO;
            *kept = (times, share);
        }
        Ok(kept.1)
    }
}

const LOWER: u32 = u32::MAX;
const SAME: u32 = 0;
const HIGHER: u32 = 1;

fn compare_versions(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let mut left = VersionWalked::given(run, arguments, 0, 1)?;
    let mut right = VersionWalked::given(run, arguments, 2, 3)?;
    loop {
        let (ours, theirs) = (left.rest(run)?, right.rest(run)?);
        let alike = counted(
            ours.iter()
                .zip(theirs)
                .take_while(|(ours, theirs)| ours == theirs && !ours.is_ascii_digit()),
        );
        if alike > 0 {
            left.at = left.at.saturating_add(alike);
            right.at = right.at.saturating_add(alike);
            continue;
        }
        match (ours.first(), theirs.first()) {
            (None, None) => return Ok(SAME),
            (None, Some(_)) => return Ok(LOWER),
            (Some(_), None) => return Ok(HIGHER),
            (Some(ours), Some(theirs)) if ours.is_ascii_digit() && theirs.is_ascii_digit() => {
                run.charge_work(NUMBERS_COMPARED_WORK)?;
                left.read_on_with_the_number(run)?;
                right.read_on_with_the_number(run)?;
                if left.number != right.number {
                    return Ok(order(left.number < right.number));
                }
            }
            (Some(ours), Some(theirs)) => return Ok(order(ours < theirs)),
        }
    }
}

const fn order(is_lower: bool) -> u32 {
    if is_lower { LOWER } else { HIGHER }
}

struct VersionWalked {
    text: TextWalked,
    length: u32,
    at: u32,
    number: u64,
}

impl VersionWalked {
    fn given(
        run: &Run<'_>,
        arguments: Arguments<'_>,
        text: usize,
        length: usize,
    ) -> Result<Self, RunStop> {
        let length = integer(run, arguments, length)?;
        let start = checked_pointer(run, arguments, text, length, PointerCheck::Length)?;
        Ok(Self {
            text: TextWalked::from(start),
            length,
            at: 0,
            number: 0,
        })
    }

    fn rest(&mut self, run: &mut Run<'_>) -> Result<&[u8], RunStop> {
        let left = self.length.saturating_sub(self.at);
        if left == 0 {
            return Ok(&[]);
        }
        let piece = self.text.piece_starting_at(run, self.at)?;
        Ok(usize::try_from(left)
            .ok()
            .and_then(|left| piece.get(..left))
            .unwrap_or(piece))
    }

    fn read_on_with_the_number(&mut self, run: &mut Run<'_>) -> Result<(), RunStop> {
        loop {
            let mut number = self.number;
            let rest = self.rest(run)?;
            let mut read = 0u32;
            for digit in rest.iter().map(|byte| byte.wrapping_sub(b'0')) {
                if digit > 9 {
                    break;
                }
                number = number.wrapping_mul(10).wrapping_add(u64::from(digit));
                read = read.saturating_add(1);
            }
            let is_all = read > 0 && read == counted(rest.iter());
            self.number = number;
            self.at = self.at.saturating_add(read);
            if !is_all {
                return Ok(());
            }
        }
    }
}

struct TextWalked {
    start: Pointer,
    piece: [u8; TEXT_PIECE_BYTES],
    piece_at: u32,
    piece_length: u32,
}

impl TextWalked {
    const fn from(start: Pointer) -> Self {
        Self {
            start,
            piece: [0; TEXT_PIECE_BYTES],
            piece_at: 0,
            piece_length: 0,
        }
    }

    fn byte_at(&mut self, run: &mut Run<'_>, at: u32) -> Result<u8, RunStop> {
        self.piece_starting_at(run, at)?
            .first()
            .copied()
            .ok_or_else(malformed)
    }

    fn piece_starting_at(&mut self, run: &mut Run<'_>, at: u32) -> Result<&[u8], RunStop> {
        if at < self.piece_at || at.saturating_sub(self.piece_at) >= self.piece_length {
            self.read_the_piece_at(run, at)?;
        }
        let within = |place: u32| usize::try_from(place).map_err(|_| malformed());
        self.piece
            .get(within(at.saturating_sub(self.piece_at))?..within(self.piece_length)?)
            .ok_or_else(malformed)
    }

    fn read_the_piece_at(&mut self, run: &mut Run<'_>, at: u32) -> Result<(), RunStop> {
        let from = self.start.moved_within_region(at.cast_signed());
        run.memory.check(from, 1)?;
        let left = run
            .memory
            .region_length(from)?
            .saturating_sub(from.offset());
        let length = left.min(TEXT_PIECE);
        run.charge_bytes(ByteWork::TextWalk, u64::from(length))?;
        run.charge_reaching_a_buffer(from, length)?;
        let piece = self
            .piece
            .get_mut(..usize::try_from(length).map_err(|_| malformed())?)
            .ok_or_else(malformed)?;
        run.memory.read(from, piece)?;
        self.piece_at = at;
        self.piece_length = length;
        Ok(())
    }
}

fn host_is_described_by(run: &Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let hooks = &run.rules.hooks;
    for (index, word) in hooks.host_answers.host_words.iter().enumerate() {
        let asked = integer(run, arguments, index)?;
        let told = usize::try_from(word.offset)
            .ok()
            .and_then(|offset| hooks.host_description.get(offset..))
            .and_then(<[u8]>::first_chunk::<4>)
            .map(|bytes| u32::from_le_bytes(*bytes))
            .ok_or_else(malformed)?;
        let agrees = word
            .fields
            .iter()
            .all(|field| asked & field == *field || asked & field == told & field);
        if !agrees {
            return Ok(0);
        }
    }
    Ok(1)
}
