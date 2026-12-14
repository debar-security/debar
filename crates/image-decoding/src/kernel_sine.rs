use crate::float_conversions::{nearest_single, truncated_toward_zero};

const QUARTER_TURN_INVERSE_SCALED: f64 = f64::from_bits(0x4164_5F30_6DC9_C883);
const QUARTER_TURN: f64 = f64::from_bits(0x3FF9_21FB_5444_2D18);
const QUARTER_PI_SINGLE_BITS: u32 = 0x3F49_0FDB;
const SMALLEST_REDUCED_SINGLE_BITS: u32 = 0x3980_0000;
const LARGEST_DIRECT_SINGLE_BITS: u32 = 0x42F0_0000;

const COSINE_TERMS: [f64; 5] = [
    f64::from_bits(0x3FF0_0000_0000_0000),
    f64::from_bits(0xBFDF_FFFF_FD0C_621C),
    f64::from_bits(0x3FA5_5553_E106_8F19),
    f64::from_bits(0xBF56_C087_E89A_359D),
    f64::from_bits(0x3EF9_9343_027B_F8C3),
];
const SINE_TERMS: [f64; 3] = [
    f64::from_bits(0xBFC5_5554_5995_A603),
    f64::from_bits(0x3F81_1076_0523_0BC4),
    f64::from_bits(0xBF29_94EB_3774_CF24),
];

const fn exponent_field(value: f32) -> u32 {
    (value.to_bits() >> 20) & 0x7ff
}

const fn exponent_field_of_bits(bits: u32) -> u32 {
    (bits >> 20) & 0x7ff
}

pub(crate) fn kernel_sine(angle: f32) -> f32 {
    let exponent = exponent_field(angle);
    let wide = f64::from(angle);
    if exponent < exponent_field_of_bits(QUARTER_PI_SINGLE_BITS) {
        if exponent < exponent_field_of_bits(SMALLEST_REDUCED_SINGLE_BITS) {
            return angle;
        }
        return polynomial(wide, wide * wide, 1.0, 0);
    }
    if exponent < exponent_field_of_bits(LARGEST_DIRECT_SINGLE_BITS) {
        let quarter_turns = (truncated_toward_zero(wide * QUARTER_TURN_INVERSE_SCALED)
            .wrapping_add(0x80_0000))
            >> 24;
        let reduced = wide - f64::from(quarter_turns) * QUARTER_TURN;
        let sign = if matches!(quarter_turns & 3, 1 | 2) {
            -1.0
        } else {
            1.0
        };
        let cosine_sign = if quarter_turns & 2 == 0 { 1.0 } else { -1.0 };
        return polynomial(
            reduced * sign,
            reduced * reduced,
            cosine_sign,
            quarter_turns,
        );
    }
    f32::NAN
}

fn polynomial(reduced: f64, square: f64, cosine_sign: f64, quarter_turns: i32) -> f32 {
    if quarter_turns & 1 == 0 {
        let cube = reduced * square;
        let higher = SINE_TERMS[1] + square * SINE_TERMS[2];
        let seventh = cube * square;
        let lower = reduced + cube * SINE_TERMS[0];
        nearest_single(lower + seventh * higher)
    } else {
        let [c0, c1, c2, c3, c4] = COSINE_TERMS.map(|term| term * cosine_sign);
        let fourth = square * square;
        let higher = c3 + square * c4;
        let lower = c0 + square * c1;
        let sixth = fourth * square;
        let middle = lower + fourth * c2;
        nearest_single(middle + sixth * higher)
    }
}

#[cfg(test)]
mod tests {
    use super::kernel_sine;

    const KERNEL_DOMAIN_LIMIT: f32 = 3.0 * std::f32::consts::PI;
    const FNV_OFFSET: u64 = 1_469_598_103_934_665_603;
    const FNV_PRIME: u64 = 1_099_511_628_211;

    fn fold(hash: u64, result: f32) -> u64 {
        result
            .to_bits()
            .to_le_bytes()
            .iter()
            .fold(hash, |hash, byte| {
                (hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME)
            })
    }

    fn fold_of_sines_over_kernel_arguments(stride: usize) -> (u64, u64) {
        let mut hash = FNV_OFFSET;
        let mut count = 0_u64;
        for bits in (0..=u32::MAX).step_by(stride) {
            let angle = f32::from_bits(bits);
            if angle.abs() < KERNEL_DOMAIN_LIMIT {
                hash = fold(hash, kernel_sine(angle));
                count = count.wrapping_add(1);
            }
        }
        (count, hash)
    }

    #[test]
    fn a_sample_of_kernel_arguments_gives_the_expected_sine() {
        assert_eq!(
            fold_of_sines_over_kernel_arguments(4099),
            (532_819, 0xd3fb_89a5_f894_0939)
        );
    }

    #[test]
    #[ignore = "walks every single-precision value; run on its own with --ignored"]
    fn every_kernel_argument_gives_the_expected_sine() {
        assert_eq!(
            fold_of_sines_over_kernel_arguments(1),
            (2_184_026_056, 0xff32_7432_4bb6_edf3)
        );
    }
}
