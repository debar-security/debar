use super::{EXPONENT_BIAS, EXPONENT_MASK, IMPLICIT_BIT, MANTISSA_BITS, whole_part};

const FRACTION_BITS: u32 = 126;
const ONE: u128 = 1 << FRACTION_BITS;
const QUARTER_TURN: u128 = 0x6487_ED51_10B4_611A_6263_3145_C06E_0E68;
const QUARTER_TURN_BELOW_ITS_LAST_BIT: u128 = 0x9481_2704_4533_E63A;
const QUARTER_TURNS_IN_ONE: f64 = std::f64::consts::FRAC_2_PI;
const LOW_HALF: u128 = (1 << 64) - 1;
const HALF_BITS: u32 = 64;
const LARGEST_ARGUMENT: f64 = 4_294_967_296.0;
const SIGNIFICANT_BITS: u32 = MANTISSA_BITS + 1;
const BITS_ROUNDED_AWAY: u32 = u128::BITS - SIGNIFICANT_BITS;
const HALF_OF_THE_LAST_PLACE: u128 = 1 << (BITS_ROUNDED_AWAY - 1);
const SINE_TERMS: [u128; 17] = [
    one_over_factorial(1),
    one_over_factorial(3),
    one_over_factorial(5),
    one_over_factorial(7),
    one_over_factorial(9),
    one_over_factorial(11),
    one_over_factorial(13),
    one_over_factorial(15),
    one_over_factorial(17),
    one_over_factorial(19),
    one_over_factorial(21),
    one_over_factorial(23),
    one_over_factorial(25),
    one_over_factorial(27),
    one_over_factorial(29),
    one_over_factorial(31),
    one_over_factorial(33),
];
const COSINE_TERMS: [u128; 17] = [
    one_over_factorial(0),
    one_over_factorial(2),
    one_over_factorial(4),
    one_over_factorial(6),
    one_over_factorial(8),
    one_over_factorial(10),
    one_over_factorial(12),
    one_over_factorial(14),
    one_over_factorial(16),
    one_over_factorial(18),
    one_over_factorial(20),
    one_over_factorial(22),
    one_over_factorial(24),
    one_over_factorial(26),
    one_over_factorial(28),
    one_over_factorial(30),
    one_over_factorial(32),
];

const fn one_over_factorial(of: u128) -> u128 {
    let mut result = ONE;
    let mut factor = 2;
    while factor <= of {
        result = match result.checked_div(factor) {
            Some(divided) => divided,
            None => 0,
        };
        factor = factor.saturating_add(1);
    }
    result
}

pub fn sine(angle: f64) -> Option<f64> {
    let turned = Turned::by(angle.abs())?;
    let sine = match turned.quarters & 3 {
        0 => turned.sine_of_the_rest(),
        1 => turned.cosine_of_the_rest(),
        2 => -turned.sine_of_the_rest(),
        _ => -turned.cosine_of_the_rest(),
    };
    Some(if angle < 0.0 { -sine } else { sine })
}

pub fn cosine(angle: f64) -> Option<f64> {
    let turned = Turned::by(angle.abs())?;
    Some(match turned.quarters & 3 {
        0 => turned.cosine_of_the_rest(),
        1 => -turned.sine_of_the_rest(),
        2 => -turned.cosine_of_the_rest(),
        _ => turned.sine_of_the_rest(),
    })
}

struct Turned {
    quarters: u64,
    rest: u128,
    is_past_the_rest: bool,
}

impl Turned {
    fn by(angle: f64) -> Option<Self> {
        if !(0.0..LARGEST_ARGUMENT).contains(&angle) {
            return None;
        }
        let quarters = whole_part(angle * QUARTER_TURNS_IN_ONE + 0.5)?;
        let whole = u128::from(quarters);
        let left = fixed_point_within_four(angle)
            .wrapping_sub(whole.wrapping_mul(QUARTER_TURN))
            .wrapping_sub(whole.wrapping_mul(QUARTER_TURN_BELOW_ITS_LAST_BIT) >> HALF_BITS)
            .cast_signed();
        Some(Self {
            quarters,
            rest: left.unsigned_abs(),
            is_past_the_rest: left < 0,
        })
    }

    fn sine_of_the_rest(&self) -> f64 {
        let ratio = alternating_series(&SINE_TERMS, product(self.rest, self.rest));
        let sine = nearest_double(product(self.rest, ratio));
        if self.is_past_the_rest { -sine } else { sine }
    }

    fn cosine_of_the_rest(&self) -> f64 {
        nearest_double(alternating_series(
            &COSINE_TERMS,
            product(self.rest, self.rest),
        ))
    }
}

fn fixed_point_within_four(value: f64) -> u128 {
    let bits = value.to_bits();
    let biased = (bits >> MANTISSA_BITS) & EXPONENT_MASK;
    let significand = u128::from((bits & IMPLICIT_BIT.wrapping_sub(1)) | IMPLICIT_BIT);
    let places = i64::try_from(biased)
        .unwrap_or(0)
        .saturating_sub(EXPONENT_BIAS)
        .saturating_add(i64::from(FRACTION_BITS.saturating_sub(MANTISSA_BITS)));
    let distance = u32::try_from(places.unsigned_abs()).unwrap_or(u32::MAX);
    if places < 0 {
        significand.checked_shr(distance).unwrap_or(0)
    } else {
        significand.checked_shl(distance).unwrap_or(0)
    }
}

fn alternating_series(terms: &[u128; 17], square: u128) -> u128 {
    terms
        .iter()
        .rev()
        .fold(0, |sum, term| term.saturating_sub(product(square, sum)))
}

fn product(first: u128, second: u128) -> u128 {
    high_half(first << 1, second << 1)
}

fn high_half(first: u128, second: u128) -> u128 {
    let (first_high, first_low) = (first >> HALF_BITS, first & LOW_HALF);
    let (second_high, second_low) = (second >> HALF_BITS, second & LOW_HALF);
    let low = first_low.wrapping_mul(second_low) >> HALF_BITS;
    let middle = first_high.wrapping_mul(second_low).wrapping_add(low);
    let other_middle = first_low
        .wrapping_mul(second_high)
        .wrapping_add(middle & LOW_HALF);
    first_high
        .wrapping_mul(second_high)
        .wrapping_add(middle >> HALF_BITS)
        .wrapping_add(other_middle >> HALF_BITS)
}

fn nearest_double(fixed: u128) -> f64 {
    if fixed == 0 {
        return 0.0;
    }
    let shift = fixed.leading_zeros();
    let leading = fixed.wrapping_shl(shift);
    let significand = leading >> BITS_ROUNDED_AWAY;
    let rest = leading & ((1 << BITS_ROUNDED_AWAY) - 1);
    let is_nearer_the_next =
        rest > HALF_OF_THE_LAST_PLACE || (rest == HALF_OF_THE_LAST_PLACE && significand & 1 == 1);
    let rounded = significand.saturating_add(u128::from(is_nearer_the_next));
    let exponent = u64::try_from(EXPONENT_BIAS)
        .unwrap_or(0)
        .saturating_add(u64::from(u128::BITS - 1 - FRACTION_BITS))
        .saturating_sub(u64::from(shift));
    let below_the_implicit_bit = exponent.saturating_sub(1) << MANTISSA_BITS;
    f64::from_bits(
        below_the_implicit_bit.saturating_add(u64::try_from(rounded).unwrap_or(IMPLICIT_BIT)),
    )
}
