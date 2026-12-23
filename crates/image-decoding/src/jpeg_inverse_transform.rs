use debar_platform::widest_vectors::{VectorWork, with_the_widest_vectors};

use crate::jpeg_entropy::{BLOCK_SAMPLES, Block, CoefficientsRead};

pub(crate) const BLOCK_SIDE: usize = 8;

const FIRST_PASS_ROUNDING: i32 = 512;
const SECOND_PASS_ROUNDING: i32 = 512 + 65536 + (128 << 17);
const FIRST_PASS_SHIFT: u32 = 10;
const SECOND_PASS_SHIFT: u32 = 17;
const FIXED_POINT_SHIFT: u32 = 12;
const DC_ONLY_ROUNDING: i32 = 4 + 1024;
const DC_ONLY_SHIFT: u32 = 3;
const MOST_DC_ONLY_COEFFICIENTS_DECODED: usize = 1;
const MOST_COEFFICIENTS_IN_THE_TOP_LEFT_QUARTER: usize = 10;
const LARGEST_SAMPLE: i32 = 255;

pub(crate) type SampleBlock = [u8; BLOCK_SAMPLES];

pub(crate) enum Samples {
    Flat(u8),
    Varied(SampleBlock),
}

pub(crate) fn samples_of(coefficients: &Block, read: CoefficientsRead) -> Samples {
    let only_dc = read.up_to <= MOST_DC_ONLY_COEFFICIENTS_DECODED
        || (read.up_to > MOST_COEFFICIENTS_IN_THE_TOP_LEFT_QUARTER
            && read.all_but_the_first_are_zero());
    if only_dc {
        return flat_samples_of(coefficients[0]);
    }
    varied_samples_of(
        coefficients,
        read.lie_in_the_first_four_rows(),
        read.lie_in_the_first_four_columns(),
    )
}

pub(crate) fn varied_samples_of(
    coefficients: &Block,
    in_the_first_four_rows: bool,
    in_the_first_four_columns: bool,
) -> Samples {
    Samples::Varied(match (in_the_first_four_rows, in_the_first_four_columns) {
        (true, true) => with_the_widest_vectors(Transform::<4, 4>(coefficients)),
        (true, false) => with_the_widest_vectors(Transform::<4, 8>(coefficients)),
        (false, true) => with_the_widest_vectors(Transform::<8, 4>(coefficients)),
        (false, false) => with_the_widest_vectors(Transform::<8, 8>(coefficients)),
    })
}

struct Transform<'block, const ROWS: usize, const COLUMNS: usize>(&'block Block);

impl<const ROWS: usize, const COLUMNS: usize> VectorWork for Transform<'_, ROWS, COLUMNS> {
    type Outcome = SampleBlock;

    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn done(self) -> SampleBlock {
        transformed::<ROWS, COLUMNS>(self.0)
    }
}

pub(crate) fn flat_samples_of(first_coefficient: i32) -> Samples {
    let level = first_coefficient
        .wrapping_add(DC_ONLY_ROUNDING)
        .wrapping_shr(DC_ONLY_SHIFT);
    Samples::Flat(clamped(level))
}

#[expect(clippy::inline_always)]
#[inline(always)]
fn transformed<const ROWS: usize, const COLUMNS: usize>(coefficients: &Block) -> SampleBlock {
    let mut columns_done = [0_i32; BLOCK_SAMPLES];
    for column in 0..COLUMNS {
        let read = |row: usize| {
            if row < ROWS {
                sample(
                    coefficients,
                    row.wrapping_mul(BLOCK_SIDE).wrapping_add(column),
                )
            } else {
                0
            }
        };
        let outputs = one_dimension(
            [
                read(0),
                read(1),
                read(2),
                read(3),
                read(4),
                read(5),
                read(6),
                read(7),
            ],
            FIRST_PASS_ROUNDING,
            FIRST_PASS_SHIFT,
        );
        for (row, output) in outputs.into_iter().enumerate() {
            if let Some(slot) =
                columns_done.get_mut(row.wrapping_mul(BLOCK_SIDE).wrapping_add(column))
            {
                *slot = output;
            }
        }
    }
    let mut samples = [0_u8; BLOCK_SAMPLES];
    for (inputs, outputs) in columns_done
        .as_chunks::<BLOCK_SIDE>()
        .0
        .iter()
        .zip(samples.as_chunks_mut::<BLOCK_SIDE>().0.iter_mut())
    {
        let read = |index: usize| {
            if index < COLUMNS {
                inputs.get(index).copied().unwrap_or(0)
            } else {
                0
            }
        };
        let levels = one_dimension(
            [
                read(0),
                read(1),
                read(2),
                read(3),
                read(4),
                read(5),
                read(6),
                read(7),
            ],
            SECOND_PASS_ROUNDING,
            SECOND_PASS_SHIFT,
        );
        for (slot, level) in outputs.iter_mut().zip(levels) {
            *slot = clamped(level);
        }
    }
    samples
}

fn sample(coefficients: &Block, index: usize) -> i32 {
    coefficients.get(index).copied().unwrap_or(0)
}

#[expect(clippy::inline_always)]
#[inline(always)]
fn one_dimension(inputs: [i32; BLOCK_SIDE], rounding: i32, shift: u32) -> [i32; BLOCK_SIDE] {
    let [i0, i1, i2, i3, i4, i5, i6, i7] = inputs;
    let rotated = i2.wrapping_add(i6).wrapping_mul(2217);
    let even_low = rotated.wrapping_add(i6.wrapping_mul(-7567));
    let even_high = rotated.wrapping_add(i2.wrapping_mul(3135));
    let sum = i0.wrapping_add(i4).wrapping_shl(FIXED_POINT_SHIFT);
    let difference = i0.wrapping_sub(i4).wrapping_shl(FIXED_POINT_SHIFT);
    let x0 = sum.wrapping_add(even_high).wrapping_add(rounding);
    let x3 = sum.wrapping_sub(even_high).wrapping_add(rounding);
    let x1 = difference.wrapping_add(even_low).wrapping_add(rounding);
    let x2 = difference.wrapping_sub(even_low).wrapping_add(rounding);

    let p3 = i7.wrapping_add(i3);
    let p4 = i5.wrapping_add(i1);
    let p1 = i7.wrapping_add(i1);
    let p2 = i5.wrapping_add(i3);
    let p5 = p3.wrapping_add(p4).wrapping_mul(4816);
    let p1 = p5.wrapping_add(p1.wrapping_mul(-3685));
    let p2 = p5.wrapping_add(p2.wrapping_mul(-10497));
    let p3 = p3.wrapping_mul(-8034);
    let p4 = p4.wrapping_mul(-1597);
    let odd3 = i1.wrapping_mul(6149).wrapping_add(p1.wrapping_add(p4));
    let odd2 = i3.wrapping_mul(12586).wrapping_add(p2.wrapping_add(p3));
    let odd1 = i5.wrapping_mul(8410).wrapping_add(p2.wrapping_add(p4));
    let odd0 = i7.wrapping_mul(1223).wrapping_add(p1.wrapping_add(p3));

    [
        x0.wrapping_add(odd3) >> shift,
        x1.wrapping_add(odd2) >> shift,
        x2.wrapping_add(odd1) >> shift,
        x3.wrapping_add(odd0) >> shift,
        x3.wrapping_sub(odd0) >> shift,
        x2.wrapping_sub(odd1) >> shift,
        x1.wrapping_sub(odd2) >> shift,
        x0.wrapping_sub(odd3) >> shift,
    ]
}

fn clamped(level: i32) -> u8 {
    u8::try_from(level.clamp(0, LARGEST_SAMPLE)).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    use super::{Samples, samples_of, transformed};
    use crate::jpeg_entropy::{BLOCK_SAMPLES, Block, CoefficientsRead};

    #[test]
    fn a_block_is_transformed_the_same_whichever_of_its_coefficients_are_known_to_be_zero() {
        let mut state = 0x5eed_u64;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };
        for place in 0..BLOCK_SAMPLES {
            for others in 0..40 {
                let mut block: Block = [0; BLOCK_SAMPLES];
                for index in [Some(0), Some(place)]
                    .into_iter()
                    .chain((0..others).map(|_| None))
                {
                    let index =
                        index.unwrap_or_else(|| usize::try_from(next()).unwrap_or(0) & place);
                    if let Some(slot) = block.get_mut(index) {
                        *slot = i32::try_from(next() % 4_001)
                            .unwrap_or(0)
                            .wrapping_sub(2_000);
                    }
                }
                let whole = transformed::<8, 8>(&block);
                let mut read = CoefficientsRead::ONLY_THE_FIRST;
                read.up_to = BLOCK_SAMPLES;
                for (index, value) in block.iter().enumerate().skip(1) {
                    if *value != 0 {
                        read.add(index, *value);
                    }
                }
                match samples_of(&block, read) {
                    Samples::Flat(level) => assert_eq!([level; BLOCK_SAMPLES], whole, "{block:?}"),
                    Samples::Varied(samples) => assert_eq!(samples, whole, "{block:?}"),
                }
            }
        }
    }
}
