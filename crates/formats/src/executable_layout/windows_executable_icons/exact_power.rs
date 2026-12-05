const SPLITTER: f64 = 134_217_729.0;
const LN_2_HIGH: f64 = f64::from_bits(0x3FE6_2E42_FEFA_39EF);
const LN_2_LOW: f64 = f64::from_bits(0x3C7A_BC9E_3B39_803F);
const SQRT_2: f64 = std::f64::consts::SQRT_2;
const MANTISSA_BITS: u32 = 52;
const EXPONENT_MASK: u64 = 0x7FF;
const EXPONENT_BIAS: i64 = 1023;
const LOGARITHM_TERMS: u32 = 30;
const EXPONENTIAL_TERMS: u32 = 30;
const IMPLICIT_BIT: u64 = 1 << MANTISSA_BITS;
const TWO_TO_THE_64: f64 = 18_446_744_073_709_551_616.0;
const SUBNORMAL_SHIFT: i64 = 64;
const TWO_TO_THE_SUBNORMAL_SHIFT: f64 = TWO_TO_THE_64;

#[derive(Clone, Copy)]
struct Extended {
    high: f64,
    low: f64,
}

impl Extended {
    const fn exact(value: f64) -> Self {
        Self {
            high: value,
            low: 0.0,
        }
    }

    fn sum_of(first: f64, second: f64) -> Self {
        let high = first + second;
        let second_part = high - first;
        let low = (first - (high - second_part)) + (second - second_part);
        Self { high, low }
    }

    fn quick_sum_of(larger: f64, smaller: f64) -> Self {
        let high = larger + smaller;
        Self {
            high,
            low: smaller - (high - larger),
        }
    }

    fn product_of(first: f64, second: f64) -> Self {
        let high = first * second;
        let (first_high, first_low) = split(first);
        let (second_high, second_low) = split(second);
        let low =
            ((first_high * second_high - high) + first_high * second_low + first_low * second_high)
                + first_low * second_low;
        Self { high, low }
    }

    fn plus(self, other: Self) -> Self {
        let sum = Self::sum_of(self.high, other.high);
        Self::quick_sum_of(sum.high, sum.low + self.low + other.low)
    }

    fn minus(self, other: Self) -> Self {
        self.plus(Self {
            high: -other.high,
            low: -other.low,
        })
    }

    fn times(self, other: Self) -> Self {
        let product = Self::product_of(self.high, other.high);
        Self::quick_sum_of(
            product.high,
            product.low + self.high * other.low + self.low * other.high,
        )
    }

    fn over(self, other: Self) -> Self {
        let first = self.high / other.high;
        let remainder = self.minus(other.times(Self::exact(first)));
        let second = remainder.high / other.high;
        let remainder = remainder.minus(other.times(Self::exact(second)));
        let third = remainder.high / other.high;
        Self::quick_sum_of(first, second).plus(Self::exact(third))
    }

    fn scaled_by(self, factor: f64) -> Self {
        Self {
            high: self.high * factor,
            low: self.low * factor,
        }
    }
}

fn split(value: f64) -> (f64, f64) {
    let spread = SPLITTER * value;
    let high = spread - (spread - value);
    (high, value - high)
}

#[must_use]
pub fn power(base: f64, exponent: f64) -> f64 {
    if base.is_nan() || exponent.is_nan() || base < 0.0 {
        return f64::NAN;
    }
    if exponent == 0.0 {
        return 1.0;
    }
    if base == 0.0 || base.is_infinite() {
        return if (exponent > 0.0) == (base > 0.0) {
            f64::INFINITY
        } else {
            0.0
        };
    }
    let logarithm = natural_logarithm(base);
    let scaled = logarithm.times(Extended::exact(exponent));
    exponential(scaled)
}

fn natural_logarithm(value: f64) -> Extended {
    let (value, subnormal_shift) = if value.is_subnormal() {
        (value * TWO_TO_THE_SUBNORMAL_SHIFT, SUBNORMAL_SHIFT)
    } else {
        (value, 0)
    };
    let bits = value.to_bits();
    let biased = i64::try_from((bits >> MANTISSA_BITS) & EXPONENT_MASK).unwrap_or(EXPONENT_BIAS);
    let mut exponent = biased
        .saturating_sub(EXPONENT_BIAS)
        .saturating_sub(subnormal_shift);
    let mut fraction = f64::from_bits(
        (bits & !(EXPONENT_MASK << MANTISSA_BITS)) | (EXPONENT_MASK >> 1 << MANTISSA_BITS),
    );
    if fraction > SQRT_2 {
        fraction /= 2.0;
        exponent = exponent.saturating_add(1);
    }
    let numerator = Extended::exact(fraction - 1.0);
    let denominator = Extended::sum_of(fraction, 1.0);
    let ratio = numerator.over(denominator);
    let ratio_squared = ratio.times(ratio);
    let mut series = Extended::exact(0.0);
    let mut odd_power = ratio;
    for term in 0..LOGARITHM_TERMS {
        let divisor = f64::from(term.saturating_mul(2).saturating_add(1));
        series = series.plus(odd_power.over(Extended::exact(divisor)));
        odd_power = odd_power.times(ratio_squared);
    }
    let whole = Extended {
        high: LN_2_HIGH,
        low: LN_2_LOW,
    };
    let exponent = f64::from(i32::try_from(exponent).unwrap_or(0));
    series
        .scaled_by(2.0)
        .plus(whole.times(Extended::exact(exponent)))
}

fn exponential(value: Extended) -> f64 {
    let ln_2 = Extended {
        high: LN_2_HIGH,
        low: LN_2_LOW,
    };
    let halvings = (value.high / LN_2_HIGH).round();
    let reduced = value.minus(ln_2.times(Extended::exact(halvings)));
    let mut series = Extended::exact(1.0);
    let mut term = Extended::exact(1.0);
    for index in 1..=EXPONENTIAL_TERMS {
        term = term.times(reduced).over(Extended::exact(f64::from(index)));
        series = series.plus(term);
    }
    let result = series.high + series.low;
    let halvings = whole_part(halvings.abs()).map_or(0, |whole| {
        let whole = i64::try_from(whole).unwrap_or(i64::MAX);
        if halvings < 0.0 {
            whole.saturating_neg()
        } else {
            whole
        }
    });
    let biased = halvings.saturating_add(EXPONENT_BIAS);
    if !(1..i64::try_from(EXPONENT_MASK).unwrap_or(0)).contains(&biased) {
        return if halvings < 0 { 0.0 } else { f64::INFINITY };
    }
    let bits = u64::try_from(biased).unwrap_or(0) << MANTISSA_BITS;
    result * f64::from_bits(bits)
}

pub fn whole_part(value: f64) -> Option<u64> {
    if !(0.0..TWO_TO_THE_64).contains(&value) {
        return None;
    }
    let bits = value.to_bits();
    let biased = i64::try_from((bits >> MANTISSA_BITS) & EXPONENT_MASK).unwrap_or(0);
    let exponent = biased.saturating_sub(EXPONENT_BIAS);
    if exponent < 0 {
        return Some(0);
    }
    let significand = (bits & IMPLICIT_BIT.wrapping_sub(1)) | IMPLICIT_BIT;
    let exponent = u32::try_from(exponent).ok()?;
    Some(if exponent >= MANTISSA_BITS {
        significand << exponent.saturating_sub(MANTISSA_BITS)
    } else {
        significand >> MANTISSA_BITS.saturating_sub(exponent)
    })
}

#[cfg(test)]
mod tests {
    use super::power;

    const CORRECTLY_ROUNDED_NEAR_A_MIDPOINT: [(u64, u64, u64); 6] = [
        (
            0x3FE4_F015_C385_634C,
            0x4003_3333_4000_0000,
            0x3FD7_1FA6_96F1_9B07,
        ),
        (
            0x3FEB_1F85_8611_C6B5,
            0x4003_3333_4000_0000,
            0x3FE5_84A7_A80A_23E6,
        ),
        (
            0x3FEE_7424_29E7_374F,
            0x4003_3333_4000_0000,
            0x3FEC_69DD_F45F_72F0,
        ),
        (
            0x3F8D_5F97_1167_4CEF,
            0x3FD5_5555_6000_0000,
            0x3FCF_196F_43C9_7D83,
        ),
        (
            0x3FDF_AD65_4BBF_2458,
            0x3FD5_5555_6000_0000,
            0x3FE9_5011_0199_FA3C,
        ),
        (
            0x3FE3_F9C3_59B8_8E49,
            0x3FD5_5555_6000_0000,
            0x3FEB_5937_5F41_F163,
        ),
    ];

    #[test]
    fn power_of_zero_a_subnormal_or_a_value_beyond_the_finite_ones_is_the_limit_it_tends_to() {
        let third = f64::from(1.0_f32 / 3.0_f32);
        assert_eq!(power(0.0, third).to_bits(), 0.0_f64.to_bits());
        assert!(power(f64::INFINITY, third).is_infinite());
        assert_eq!(power(f64::INFINITY, -third).to_bits(), 0.0_f64.to_bits());
        assert!(power(0.0, -third).is_infinite());
        assert_eq!(power(2.0, 0.0).to_bits(), 1.0_f64.to_bits());
        assert!(power(f64::NAN, third).is_nan());
        assert!(power(-1.0, third).is_nan());
        assert_eq!(
            power(f64::from_bits(1), third).to_bits(),
            0x298F_FFF0_7DAA_E9DA,
        );
        assert_eq!(power(1e-310, third).to_bits(), 0x2A7A_9D0E_AD3A_4B3B);
    }

    #[test]
    fn power_is_correctly_rounded_bit_for_bit_where_the_result_lies_nearest_a_rounding_midpoint() {
        for (base, exponent, expected) in CORRECTLY_ROUNDED_NEAR_A_MIDPOINT {
            let result = power(f64::from_bits(base), f64::from_bits(exponent));
            assert_eq!(result.to_bits(), expected, "{base:#X} ^ {exponent:#X}");
        }
    }
}
