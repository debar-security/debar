mod whole_number_sine;

pub use whole_number_sine::{cosine, sine};

const SPLITTER: f64 = 134_217_729.0;
const LN_2: Extended = Extended {
    high: f64::from_bits(0x3FE6_2E42_FEFA_39EF),
    low: f64::from_bits(0x3C7A_BC9E_3B39_803F),
};
const SQRT_2: f64 = std::f64::consts::SQRT_2;
const MANTISSA_BITS: u32 = 52;
const EXPONENT_MASK: u64 = 0x7FF;
const EXPONENT_BIAS: i64 = 1023;
const IMPLICIT_BIT: u64 = 1 << MANTISSA_BITS;
const TWO_TO_THE_64: f64 = 18_446_744_073_709_551_616.0;
const SUBNORMAL_SHIFT: i64 = 64;
const TWO_TO_THE_SUBNORMAL_SHIFT: f64 = TWO_TO_THE_64;
const BEYOND_THE_LARGEST_EXPONENT: f64 = 800.0;
const FIRST_LOGARITHM_TERMS: [Extended; 12] = [
    Extended::exact(1.0),
    Extended::one_over(3.0),
    Extended::one_over(5.0),
    Extended::one_over(7.0),
    Extended::one_over(9.0),
    Extended::one_over(11.0),
    Extended::one_over(13.0),
    Extended::one_over(15.0),
    Extended::one_over(17.0),
    Extended::one_over(19.0),
    Extended::one_over(21.0),
    Extended::one_over(23.0),
];
const LATER_LOGARITHM_TERMS: [f64; 11] = [
    1.0 / 25.0,
    1.0 / 27.0,
    1.0 / 29.0,
    1.0 / 31.0,
    1.0 / 33.0,
    1.0 / 35.0,
    1.0 / 37.0,
    1.0 / 39.0,
    1.0 / 41.0,
    1.0 / 43.0,
    1.0 / 45.0,
];
const FIRST_EXPONENTIAL_TERMS: [Extended; 16] = [
    Extended::exact(1.0),
    Extended::exact(1.0),
    Extended::exact(0.5),
    Extended::one_over(6.0),
    Extended::one_over(24.0),
    Extended::one_over(120.0),
    Extended::one_over(720.0),
    Extended::one_over(5_040.0),
    Extended::one_over(40_320.0),
    Extended::one_over(362_880.0),
    Extended::one_over(3_628_800.0),
    Extended::one_over(39_916_800.0),
    Extended::one_over(479_001_600.0),
    Extended::one_over(6_227_020_800.0),
    Extended::one_over(87_178_291_200.0),
    Extended::one_over(1_307_674_368_000.0),
];
const LATER_EXPONENTIAL_TERMS: [f64; 11] = [
    1.0 / 20_922_789_888_000.0,
    1.0 / 355_687_428_096_000.0,
    1.0 / 6_402_373_705_728_000.0,
    1.0 / 121_645_100_408_832_000.0,
    1.0 / 2_432_902_008_176_640_000.0,
    1.0 / 51_090_942_171_709_440_000.0,
    1.0 / 1_124_000_727_777_607_680_000.0,
    1.0 / 25_852_016_738_884_976_640_000.0,
    1.0 / 620_448_401_733_239_439_360_000.0,
    1.0 / 15_511_210_043_330_985_984_000_000.0,
    1.0 / 403_291_461_126_605_635_584_000_000.0,
];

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

    const fn sum_of(first: f64, second: f64) -> Self {
        let high = first + second;
        let second_part = high - first;
        let low = (first - (high - second_part)) + (second - second_part);
        Self { high, low }
    }

    const fn quick_sum_of(larger: f64, smaller: f64) -> Self {
        let high = larger + smaller;
        Self {
            high,
            low: smaller - (high - larger),
        }
    }

    const fn product_of(first: f64, second: f64) -> Self {
        let high = first * second;
        let (first_high, first_low) = split(first);
        let (second_high, second_low) = split(second);
        let low =
            ((first_high * second_high - high) + first_high * second_low + first_low * second_high)
                + first_low * second_low;
        Self { high, low }
    }

    const fn plus(self, other: Self) -> Self {
        let sum = Self::sum_of(self.high, other.high);
        Self::quick_sum_of(sum.high, sum.low + self.low + other.low)
    }

    const fn minus(self, other: Self) -> Self {
        self.plus(Self {
            high: -other.high,
            low: -other.low,
        })
    }

    const fn times(self, other: Self) -> Self {
        let product = Self::product_of(self.high, other.high);
        Self::quick_sum_of(
            product.high,
            product.low + self.high * other.low + self.low * other.high,
        )
    }

    const fn one_over(divisor: f64) -> Self {
        Self::exact(1.0).over(Self::exact(divisor))
    }

    const fn over(self, other: Self) -> Self {
        let first = self.high / other.high;
        let remainder = self.minus(other.times(Self::exact(first)));
        let second = remainder.high / other.high;
        let remainder = remainder.minus(other.times(Self::exact(second)));
        let third = remainder.high / other.high;
        Self::quick_sum_of(first, second).plus(Self::exact(third))
    }

    const fn scaled_by(self, factor: f64) -> Self {
        Self {
            high: self.high * factor,
            low: self.low * factor,
        }
    }
}

const fn split(value: f64) -> (f64, f64) {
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
    let logarithm = extended_logarithm(base);
    exponential_of(logarithm.times(Extended::exact(exponent)))
}

pub fn natural_logarithm(value: f64) -> f64 {
    if value.is_nan() || value < 0.0 {
        return f64::NAN;
    }
    if value == 0.0 {
        return f64::NEG_INFINITY;
    }
    if value.is_infinite() {
        return value;
    }
    extended_logarithm(value).high
}

pub fn exponential(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    exponential_of(Extended::exact(value))
}

fn extended_logarithm(value: f64) -> Extended {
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
    let later_terms = LATER_LOGARITHM_TERMS
        .iter()
        .rev()
        .fold(0.0, |sum, term| sum * ratio_squared.high + term);
    let series = FIRST_LOGARITHM_TERMS
        .iter()
        .rev()
        .fold(Extended::exact(later_terms), |sum, term| {
            sum.times(ratio_squared).plus(*term)
        });
    let exponent = f64::from(i32::try_from(exponent).unwrap_or(0));
    ratio
        .times(series)
        .scaled_by(2.0)
        .plus(LN_2.times(Extended::exact(exponent)))
}

fn exponential_of(value: Extended) -> f64 {
    if value.high > BEYOND_THE_LARGEST_EXPONENT {
        return f64::INFINITY;
    }
    if value.high < -BEYOND_THE_LARGEST_EXPONENT {
        return 0.0;
    }
    let halvings = (value.high / LN_2.high).round();
    let reduced = value.minus(LN_2.times(Extended::exact(halvings)));
    let later_terms = LATER_EXPONENTIAL_TERMS
        .iter()
        .rev()
        .fold(0.0, |sum, term| sum * reduced.high + term);
    let series = FIRST_EXPONENTIAL_TERMS
        .iter()
        .rev()
        .fold(Extended::exact(later_terms), |sum, term| {
            sum.times(reduced).plus(*term)
        });
    let doubled_first = if halvings > 0.0 { 1.0 } else { 0.0 };
    let scale = power_of_two(halvings - doubled_first);
    (series.high + series.low) * (1.0 + doubled_first) * scale
}

fn power_of_two(exponent: f64) -> f64 {
    let whole = whole_part(exponent.abs())
        .and_then(|whole| i64::try_from(whole).ok())
        .unwrap_or(i64::MAX);
    let biased = if exponent < 0.0 {
        EXPONENT_BIAS.saturating_sub(whole)
    } else {
        EXPONENT_BIAS.saturating_add(whole)
    };
    match u64::try_from(biased) {
        Ok(biased) if (1..EXPONENT_MASK).contains(&biased) => {
            f64::from_bits(biased << MANTISSA_BITS)
        }
        Ok(biased) if biased >= EXPONENT_MASK => f64::INFINITY,
        _ => 0.0,
    }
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
    use super::{cosine, exponential, natural_logarithm, power, sine};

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

    const LOGARITHMS_NEAR_A_MIDPOINT: [(u64, u64); 5] = [
        (0x3FCC_DFD6_0600_05E9, 0xBFF7_D341_A594_910D),
        (0x4130_848D_98DD_C20A, 0x402B_CA22_419A_55BA),
        (0x3E70_D069_D010_63A6, 0xC030_95FD_B298_797F),
        (0x3F4B_F4F6_FBF2_0AF9, 0xC01C_4424_1543_563E),
        (0x3FD3_EE08_FB82_3EE1, 0xBFF2_AAA9_B51D_482F),
    ];

    const EXPONENTIALS_NEAR_A_MIDPOINT: [(u64, u64); 5] = [
        (0x4035_BBBB_BBBB_BBBC, 0x41E4_752B_FC6D_6DD3),
        (0x3FB3_7E0C_FEB3_5478, 0x3FF1_440F_1378_1741),
        (0x4033_6A30_FB17_2F60, 0x41B0_1B7D_4224_2DBB),
        (0xC043_B779_9346_2D78, 0x3C61_4364_C42B_D7E5),
        (0xC032_F286_BCA1_AF28, 0x3E39_5D40_937B_6328),
    ];

    const SINES_NEAR_A_MIDPOINT: [(u64, u64); 5] = [
        (0x4050_9E41_29E4_129E, 0xBFDE_A493_6BA2_EC22),
        (0x3EFA_F0B7_7165_1729, 0x3EFA_F0B7_7158_5C60),
        (0x4065_0ACE_D59D_AB3B, 0xBFEE_E749_FB4E_4F38),
        (0x3F5C_B455_C877_9516, 0x3F5C_B454_D21A_A0EE),
        (0x3F64_5D92_A5D4_C697, 0x3F64_5D91_45E2_CCF3),
    ];

    const COSINES_NEAR_A_MIDPOINT: [(u64, u64); 5] = [
        (0x3F1B_70CA_FCB1_ABD7, 0x3FEF_FFFF_FD0F_037C),
        (0x4052_38E3_8E38_E38E, 0xBFE9_D072_8C35_D844),
        (0x3F97_C72E_0316_8AF6, 0x3FEF_FDCA_A143_CE98),
        (0x40E0_AD66_822B_63CC, 0x3FEF_698F_E76C_FEA6),
        (0x40CA_8F00_0000_0000, 0x3FD7_F6F3_7689_1709),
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

    fn assert_each_correctly_rounded(cases: [(u64, u64); 5], answer: fn(f64) -> f64) {
        for (argument, expected) in cases {
            let result = answer(f64::from_bits(argument));
            assert_eq!(result.to_bits(), expected, "of {argument:#X}");
        }
    }

    #[test]
    fn a_logarithm_is_correctly_rounded_where_it_lies_nearest_a_rounding_midpoint() {
        assert_each_correctly_rounded(LOGARITHMS_NEAR_A_MIDPOINT, natural_logarithm);
    }

    #[test]
    fn an_exponential_is_correctly_rounded_where_it_lies_nearest_a_rounding_midpoint() {
        assert_each_correctly_rounded(EXPONENTIALS_NEAR_A_MIDPOINT, exponential);
    }

    #[test]
    fn a_sine_is_correctly_rounded_where_it_lies_nearest_a_rounding_midpoint() {
        assert_each_correctly_rounded(SINES_NEAR_A_MIDPOINT, |angle| sine(angle).unwrap());
    }

    #[test]
    fn a_cosine_is_correctly_rounded_where_it_lies_nearest_a_rounding_midpoint() {
        assert_each_correctly_rounded(COSINES_NEAR_A_MIDPOINT, |angle| cosine(angle).unwrap());
    }

    #[test]
    fn a_logarithm_an_exponential_a_sine_and_a_cosine_of_a_plain_argument_are_exact() {
        assert_eq!(natural_logarithm(1.0).to_bits(), 0.0_f64.to_bits());
        assert_eq!(exponential(0.0).to_bits(), 1.0_f64.to_bits());
        assert_eq!(sine(0.0), Some(0.0));
        assert_eq!(cosine(0.0), Some(1.0));
        assert!(exponential(710.0).is_infinite());
        assert_eq!(exponential(-746.0).to_bits(), 0.0_f64.to_bits());
    }
}
