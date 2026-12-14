use std::f32::consts::FRAC_1_SQRT_2;

pub(crate) const SIDE: usize = 32;

#[derive(Clone, Copy)]
struct Twiddle {
    real: f32,
    imaginary: f32,
}

const fn conjugate_of_bits(real: u32, imaginary: u32) -> Twiddle {
    Twiddle {
        real: f32::from_bits(real),
        imaginary: f32::from_bits(imaginary ^ 0x8000_0000),
    }
}

const SPLIT_TWIDDLES: [Twiddle; 8] = [
    conjugate_of_bits(0x3f7f_b10f, 0xbd48_fb30),
    conjugate_of_bits(0x3f7d_3aac, 0xbe16_4083),
    conjugate_of_bits(0x3f78_53f8, 0xbe78_cfcc),
    conjugate_of_bits(0x3f71_0908, 0xbeac_7cd4),
    conjugate_of_bits(0x3f67_6bd8, 0xbeda_e880),
    conjugate_of_bits(0x3f5b_941a, 0xbf03_9c3d),
    conjugate_of_bits(0x3f4d_9f02, 0xbf18_7fc0),
    conjugate_of_bits(0x3f3d_aef9, 0xbf2b_eb4a),
];
const SIXTEEN_TWIDDLES: [Twiddle; 4] = [
    conjugate_of_bits(0x3f7e_c46d, 0xbdc8_bd36),
    conjugate_of_bits(0x3f74_fa0b, 0xbe94_a031),
    conjugate_of_bits(0x3f61_c598, 0xbef1_5aea),
    conjugate_of_bits(0x3f45_e403, 0xbf22_6799),
];
const EIGHT_TWIDDLES: [Twiddle; 2] = [
    conjugate_of_bits(0x3f7b_14be, 0xbe47_c5c2),
    conjugate_of_bits(0x3f54_db31, 0xbf0e_39da),
];
const FOUR_TWIDDLE: Twiddle = conjugate_of_bits(0x3f6c_835e, 0xbec3_ef15);

pub(crate) fn doubled_cosine_transform(samples: [f32; SIDE]) -> [f32; SIDE] {
    cosine_transform_32(samples).map(|value| value * 2.0)
}

fn cosine_transform_32(samples: [f32; SIDE]) -> [f32; SIDE] {
    let (lower_half, upper_half) = samples.split_at(16);
    let (bottoms, half_bottoms) = lower_half.split_at(8);
    let (half_tops, tops) = upper_half.split_at(8);

    let mut halves = [0.0_f32; 16];
    let mut quarter_evens = [0.0_f32; 8];
    let mut quarter_odds = [0.0_f32; 8];
    let (halves_low, halves_high) = halves.split_at_mut(8);
    let inputs = bottoms
        .iter()
        .zip(tops.iter().rev())
        .zip(half_bottoms.iter().rev())
        .zip(half_tops.iter())
        .zip(SPLIT_TWIDDLES.iter());
    let outputs = halves_low
        .iter_mut()
        .zip(halves_high.iter_mut().rev())
        .zip(quarter_evens.iter_mut())
        .zip(quarter_odds.iter_mut().rev());
    for (
        position,
        (((((bottom, top), half_bottom), half_top), twiddle), (((low, high), even), odd)),
    ) in inputs.zip(outputs).enumerate()
    {
        *low = top + bottom;
        *high = half_bottom + half_top;
        let lower = bottom - top;
        let upper = half_bottom - half_top;
        *even = lower * twiddle.real + upper * twiddle.imaginary;
        let sine_input = upper * twiddle.real - lower * twiddle.imaginary;
        *odd = if position % 2 == 0 {
            sine_input
        } else {
            -sine_input
        };
    }

    let halves = cosine_transform_16(halves);
    let quarter_evens = cosine_transform_8(quarter_evens);
    let quarter_odds = cosine_transform_8(quarter_odds);

    let mut transformed = [0.0_f32; SIDE];
    transformed[0] = halves[0];
    transformed[1] = quarter_evens[0];
    transformed[2] = halves[1];
    transformed[31] = -quarter_odds[0];
    let (_, after_head) = transformed.split_at_mut(3);
    let (groups, _) = after_head.split_at_mut(28);
    let (_, later_halves) = halves.split_at(2);
    let (_, later_evens) = quarter_evens.split_at(1);
    let (_, later_odds) = quarter_odds.split_at(1);
    for (position, (((group, half_pair), cosine_output), odd)) in groups
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(later_halves.as_chunks::<2>().0)
        .zip(later_evens)
        .zip(later_odds.iter().rev())
        .enumerate()
    {
        let sine_output = if position % 2 == 0 { *odd } else { -*odd };
        let [first, second, third, fourth] = group;
        let [half_first, half_second] = half_pair;
        *first = cosine_output + sine_output;
        *second = *half_first;
        *third = cosine_output - sine_output;
        *fourth = *half_second;
    }
    transformed
}

fn cosine_transform_16(samples: [f32; 16]) -> [f32; 16] {
    let b = samples;
    let evens = cosine_transform_8([
        b[0] + b[15],
        b[1] + b[14],
        b[2] + b[13],
        b[3] + b[12],
        b[4] + b[11],
        b[5] + b[10],
        b[6] + b[9],
        b[7] + b[8],
    ]);
    let d = [
        b[0] - b[15],
        b[7] - b[8],
        b[1] - b[14],
        b[6] - b[9],
        b[2] - b[13],
        b[5] - b[10],
        b[3] - b[12],
        b[4] - b[11],
    ];
    let t = SIXTEEN_TWIDDLES;
    let quarter_evens = cosine_transform_4([
        d[0] * t[0].real + d[1] * t[0].imaginary,
        d[2] * t[1].real + d[3] * t[1].imaginary,
        d[4] * t[2].real + d[5] * t[2].imaginary,
        d[6] * t[3].real + d[7] * t[3].imaginary,
    ]);
    let quarter_odds = sine_transform_4([
        d[7] * t[3].real - d[6] * t[3].imaginary,
        d[5] * t[2].real - d[4] * t[2].imaginary,
        d[3] * t[1].real - d[2] * t[1].imaginary,
        d[1] * t[0].real - d[0] * t[0].imaginary,
    ]);
    [
        evens[0],
        quarter_evens[0],
        evens[1],
        quarter_evens[1] - quarter_odds[0],
        evens[2],
        quarter_evens[1] + quarter_odds[0],
        evens[3],
        quarter_evens[2] + quarter_odds[1],
        evens[4],
        quarter_evens[2] - quarter_odds[1],
        evens[5],
        quarter_evens[3] - quarter_odds[2],
        evens[6],
        quarter_evens[3] + quarter_odds[2],
        evens[7],
        quarter_odds[3],
    ]
}

fn cosine_transform_8(samples: [f32; 8]) -> [f32; 8] {
    let b = samples;
    let evens = cosine_transform_4([b[0] + b[7], b[1] + b[6], b[2] + b[5], b[3] + b[4]]);
    let d = [b[0] - b[7], b[3] - b[4], b[1] - b[6], b[2] - b[5]];
    let t = EIGHT_TWIDDLES;
    let quarter_evens = cosine_transform_2([
        d[0] * t[0].real + d[1] * t[0].imaginary,
        d[2] * t[1].real + d[3] * t[1].imaginary,
    ]);
    let quarter_odds = sine_transform_2([
        d[3] * t[1].real - d[2] * t[1].imaginary,
        d[1] * t[0].real - d[0] * t[0].imaginary,
    ]);
    [
        evens[0],
        quarter_evens[0],
        evens[1],
        quarter_evens[1] - quarter_odds[0],
        evens[2],
        quarter_evens[1] + quarter_odds[0],
        evens[3],
        quarter_odds[1],
    ]
}

fn cosine_transform_4(samples: [f32; 4]) -> [f32; 4] {
    let b = samples;
    let lower = b[0] - b[3];
    let upper = b[2] - b[1];
    let [first, third] = cosine_transform_2([b[0] + b[3], b[2] + b[1]]);
    let t = FOUR_TWIDDLE;
    [
        first,
        lower * t.real - upper * t.imaginary,
        third,
        upper * t.real + lower * t.imaginary,
    ]
}

fn sine_transform_4(samples: [f32; 4]) -> [f32; 4] {
    let b = samples;
    let lower = b[0] + b[3];
    let upper = b[2] + b[1];
    let [fourth, second] = cosine_transform_2([b[0] - b[3], b[2] - b[1]]);
    let t = FOUR_TWIDDLE;
    [
        upper * t.real + lower * t.imaginary,
        second,
        lower * t.real - upper * t.imaginary,
        fourth,
    ]
}

fn cosine_transform_2([first, second]: [f32; 2]) -> [f32; 2] {
    [first + second, (first - second) * FRAC_1_SQRT_2]
}

fn sine_transform_2([first, second]: [f32; 2]) -> [f32; 2] {
    [(first + second) * FRAC_1_SQRT_2, first - second]
}

#[cfg(test)]
mod tests {
    use super::{SIDE, doubled_cosine_transform};

    fn direct_doubled_transform(samples: [f32; SIDE]) -> [f64; SIDE] {
        std::array::from_fn(|frequency| {
            samples
                .iter()
                .enumerate()
                .map(|(position, sample)| {
                    let angle = std::f64::consts::PI
                        * f64::from(u32::try_from(frequency).unwrap_or(0))
                        * (2.0 * f64::from(u32::try_from(position).unwrap_or(0)) + 1.0)
                        / 64.0;
                    2.0 * f64::from(*sample) * angle.cos()
                })
                .sum()
        })
    }

    #[test]
    fn the_transform_is_the_doubled_type_two_cosine_transform() {
        let samples: [f32; SIDE] = std::array::from_fn(|position| {
            let step = u8::try_from(position.wrapping_mul(37) % 251).unwrap_or(0);
            f32::from(step) / 255.0
        });
        let transformed = doubled_cosine_transform(samples);
        let direct = direct_doubled_transform(samples);
        for (fast, slow) in transformed.iter().zip(direct.iter()) {
            assert!(
                (f64::from(*fast) - slow).abs() < 1e-4,
                "{fast} against {slow}"
            );
        }
    }
}
