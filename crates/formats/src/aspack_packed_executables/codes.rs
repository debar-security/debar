use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::aspack_packed_executables::block_bits::BlockBits;
use crate::prefix_codes::{PrefixCode, Shape};

pub const CODED_LENGTHS: usize = 757;
const TOKEN_SYMBOLS: usize = 721;
const LONG_LENGTH_SYMBOLS: usize = 28;
const CODE_LENGTH_SYMBOLS: usize = 19;
const CODE_LENGTH_BITS: u32 = 4;
const LENGTH_MASK: u8 = 0x0f;
const SHORTEST_CODE_COUNT_WRAPS_AT: usize = 512;
const UNCODED_DISTANCE_LOW_BITS: u8 = 3;
const LAST_DELTA: u16 = 15;
const REPEAT_THE_LAST: u16 = 16;
const SHORT_ZERO_RUN: u16 = 17;

pub enum Undecoded {
    Damaged,
    Stopped(InputError),
}

impl From<InputError> for Undecoded {
    fn from(error: InputError) -> Self {
        Self::Stopped(error)
    }
}

pub fn found<T>(value: Option<T>) -> Result<T, Undecoded> {
    value.ok_or(Undecoded::Damaged)
}

pub struct Codes {
    pub tokens: PrefixCode,
    pub long_lengths: PrefixCode,
    pub distance_low_bits: PrefixCode,
    pub low_bits_coded: bool,
}

pub fn read_codes(
    bits: &mut BlockBits<'_>,
    previous: &mut [u8; CODED_LENGTHS],
    work: &WorkMeter,
) -> Result<Codes, Undecoded> {
    if found(bits.small(1))? == 0 {
        previous.fill(0);
    }
    let mut code_length_lengths = [0u8; CODE_LENGTH_SYMBOLS];
    for length in &mut code_length_lengths {
        *length = found(
            bits.small(CODE_LENGTH_BITS)
                .and_then(|value| u8::try_from(value).ok()),
        )?;
    }
    let code_length_code = complete_code(&code_length_lengths, work)?;
    let lengths = coded_lengths(bits, &code_length_code, previous)?;
    let (tokens, rest) = lengths.split_at(TOKEN_SYMBOLS);
    let (long_lengths, distance_low_bits) = rest.split_at(LONG_LENGTH_SYMBOLS);
    let codes = Codes {
        tokens: complete_code(tokens, work)?,
        long_lengths: complete_code(long_lengths, work)?,
        distance_low_bits: complete_code(distance_low_bits, work)?,
        low_bits_coded: distance_low_bits
            .iter()
            .any(|length| *length != UNCODED_DISTANCE_LOW_BITS),
    };
    *previous = lengths;
    Ok(codes)
}

fn coded_lengths(
    bits: &mut BlockBits<'_>,
    code_length_code: &PrefixCode,
    previous: &[u8; CODED_LENGTHS],
) -> Result<[u8; CODED_LENGTHS], Undecoded> {
    let mut lengths = [0u8; CODED_LENGTHS];
    let mut filled = 0usize;
    while filled < CODED_LENGTHS {
        let symbol = found(bits.symbol(code_length_code)?)?;
        let (value, run) = match symbol {
            0..=LAST_DELTA => {
                let before = found(previous.get(filled).copied())?;
                let delta = found(u8::try_from(symbol).ok())?;
                (before.wrapping_add(delta) & LENGTH_MASK, 1)
            }
            REPEAT_THE_LAST => {
                let last = filled
                    .checked_sub(1)
                    .and_then(|at| lengths.get(at).copied())
                    .unwrap_or(0);
                (last, found(bits.small(2))?.saturating_add(3))
            }
            SHORT_ZERO_RUN => (0, found(bits.small(3))?.saturating_add(3)),
            _ => (0, found(bits.small(7))?.saturating_add(11)),
        };
        let run = found(usize::try_from(run).ok())?;
        let end = filled.saturating_add(run).min(CODED_LENGTHS);
        found(lengths.get_mut(filled..end))?.fill(value);
        filled = end;
    }
    Ok(lengths)
}

fn complete_code(lengths: &[u8], work: &WorkMeter) -> Result<PrefixCode, Undecoded> {
    let mut kept = lengths.to_vec();
    let shortest: usize = kept.iter().map(|length| usize::from(*length == 1)).sum();
    let mut shortest_left = found(shortest.checked_rem(SHORTEST_CODE_COUNT_WRAPS_AT))?;
    for length in kept.iter_mut().filter(|length| **length == 1) {
        match shortest_left.checked_sub(1) {
            Some(left) => shortest_left = left,
            None => *length = 0,
        }
    }
    let code = PrefixCode::canonical(&kept, work)?;
    match code.shape() {
        Shape::Complete => Ok(code),
        Shape::Incomplete | Shape::Oversubscribed => Err(Undecoded::Damaged),
    }
}
