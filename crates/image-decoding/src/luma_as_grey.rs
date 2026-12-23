use debar_platform::widest_vectors::{VectorWork, with_the_widest_vectors};

use crate::pixel_colours::{PIXELS_AT_ONCE, grey_of_rgb, greys_of};

const RED_FROM_CR: i32 = 22970;
const BLUE_FROM_CB: i32 = 29032;
const GREEN_FROM_CR: i32 = -11700;
const GREEN_FROM_CB: i32 = -5638;
const COLOUR_PRECISION: u32 = 14;
const COLOUR_ROUNDING: i32 = (1 << (COLOUR_PRECISION - 1)) - 1;
const CHROMA_CENTRE: i32 = 128;
const LARGEST_LEVEL: i32 = 255;

#[derive(Clone, Copy)]
pub(crate) struct ColourOffsets {
    red: i32,
    green: i32,
    blue: i32,
}

impl ColourOffsets {
    #[inline]
    pub(crate) fn of(blue_chroma: u8, red_chroma: u8) -> Self {
        let blue_difference = i32::from(blue_chroma).wrapping_sub(CHROMA_CENTRE);
        let red_difference = i32::from(red_chroma).wrapping_sub(CHROMA_CENTRE);
        let offset = |from_blue: i32, from_red: i32| {
            blue_difference
                .wrapping_mul(from_blue)
                .wrapping_add(red_difference.wrapping_mul(from_red))
                .wrapping_add(COLOUR_ROUNDING)
                .wrapping_shr(COLOUR_PRECISION)
        };
        Self {
            red: offset(0, RED_FROM_CR),
            green: offset(GREEN_FROM_CB, GREEN_FROM_CR),
            blue: offset(BLUE_FROM_CB, 0),
        }
    }

    #[inline]
    pub(crate) fn colour_of(self, luma: u8) -> [u8; 3] {
        [self.red, self.green, self.blue].map(|offset| {
            let level = i32::from(luma).wrapping_add(offset);
            u8::try_from(level.clamp(0, LARGEST_LEVEL)).unwrap_or(u8::MAX)
        })
    }

    fn keep_every_channel_in_range(self, luma: Extremes) -> bool {
        [self.red, self.green, self.blue].into_iter().all(|offset| {
            i32::from(luma.lowest).wrapping_add(offset) >= 0
                && i32::from(luma.highest).wrapping_add(offset) <= LARGEST_LEVEL
        })
    }
}

pub(crate) fn grey_of_coloured_luma(luma: &[u8], blue: &[u8], red: &[u8], grey: &mut [u8]) {
    with_the_widest_vectors(ColouredLuma {
        luma,
        blue,
        red,
        grey,
    });
}

struct ColouredLuma<'rows> {
    luma: &'rows [u8],
    blue: &'rows [u8],
    red: &'rows [u8],
    grey: &'rows mut [u8],
}

impl VectorWork for ColouredLuma<'_> {
    type Outcome = ();

    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn done(self) {
        grey_of_each_coloured_luma(self.luma, self.blue, self.red, self.grey);
    }
}

#[expect(clippy::inline_always)]
#[inline(always)]
fn grey_of_each_coloured_luma(luma: &[u8], blue: &[u8], red: &[u8], grey: &mut [u8]) {
    let (greys, last_greys) = grey.as_chunks_mut::<PIXELS_AT_ONCE>();
    let (lumas, last_lumas) = luma.as_chunks::<PIXELS_AT_ONCE>();
    let (blues, last_blues) = blue.as_chunks::<PIXELS_AT_ONCE>();
    let (reds, last_reds) = red.as_chunks::<PIXELS_AT_ONCE>();
    for (((grey, luma), blue), red) in greys.iter_mut().zip(lumas).zip(blues).zip(reds) {
        let mut channels = [[0_u8; PIXELS_AT_ONCE]; 3];
        let [reds, greens, blues] = &mut channels;
        for (((((r, g), b), luma), blue), red) in reds
            .iter_mut()
            .zip(greens)
            .zip(blues)
            .zip(luma)
            .zip(blue)
            .zip(red)
        {
            [*r, *g, *b] = ColourOffsets::of(*blue, *red).colour_of(*luma);
        }
        *grey = greys_of(&channels);
    }
    for (((grey, luma), blue), red) in last_greys
        .iter_mut()
        .zip(last_lumas)
        .zip(last_blues)
        .zip(last_reds)
    {
        let [r, g, b] = ColourOffsets::of(*blue, *red).colour_of(*luma);
        *grey = grey_of_rgb(r, g, b);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extremes {
    pub(crate) lowest: u8,
    pub(crate) highest: u8,
}

impl Extremes {
    pub(crate) const NONE: Self = Self {
        lowest: u8::MAX,
        highest: u8::MIN,
    };

    #[inline]
    pub(crate) fn of(samples: &[u8]) -> Self {
        Self {
            lowest: samples.iter().copied().fold(u8::MAX, u8::min),
            highest: samples.iter().copied().fold(u8::MIN, u8::max),
        }
    }

    pub(crate) const fn only(sample: u8) -> Self {
        Self {
            lowest: sample,
            highest: sample,
        }
    }

    #[inline]
    pub(crate) fn joined_with(self, other: Self) -> Self {
        Self {
            lowest: self.lowest.min(other.lowest),
            highest: self.highest.max(other.highest),
        }
    }
}

#[inline]
pub(crate) fn luma_is_the_grey_within(
    luma: Extremes,
    blue_chroma: Extremes,
    red_chroma: Extremes,
) -> bool {
    ColourOffsets::of(blue_chroma.lowest, red_chroma.lowest).keep_every_channel_in_range(luma)
        && ColourOffsets::of(blue_chroma.highest, red_chroma.highest)
            .keep_every_channel_in_range(luma)
}

#[cfg(test)]
mod tests {
    use super::{ColourOffsets, Extremes, luma_is_the_grey_within};
    use crate::pixel_colours::grey_of_rgb;

    #[test]
    fn the_grey_of_a_colour_no_channel_of_which_is_clamped_is_its_luma() {
        for blue in 0..=u8::MAX {
            for red in 0..=u8::MAX {
                let offsets = ColourOffsets::of(blue, red);
                for luma in 0..=u8::MAX {
                    if luma_is_the_grey_within(
                        Extremes::only(luma),
                        Extremes::only(blue),
                        Extremes::only(red),
                    ) {
                        let [r, g, b] = offsets.colour_of(luma);
                        assert_eq!(grey_of_rgb(r, g, b), luma, "{luma} {blue} {red}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_range_is_accepted_only_where_every_colour_in_it_is_unclamped() {
        let levels = [0, 1, 16, 60, 100, 127, 128, 129, 150, 200, 240, 254, 255];
        let ranges: Vec<Extremes> = levels
            .into_iter()
            .flat_map(|lowest| levels.into_iter().map(move |highest| (lowest, highest)))
            .filter(|(lowest, highest)| lowest <= highest)
            .map(|(lowest, highest)| Extremes { lowest, highest })
            .collect();
        let within = |range: Extremes| {
            levels
                .into_iter()
                .filter(move |level| (range.lowest..=range.highest).contains(level))
        };
        let mut accepted = 0;
        for luma in &ranges {
            for blue in &ranges {
                for red in &ranges {
                    if !luma_is_the_grey_within(*luma, *blue, *red) {
                        continue;
                    }
                    accepted += 1;
                    for (blue, red) in within(*blue).flat_map(|b| within(*red).map(move |r| (b, r)))
                    {
                        for luma in within(*luma) {
                            assert!(luma_is_the_grey_within(
                                Extremes::only(luma),
                                Extremes::only(blue),
                                Extremes::only(red)
                            ));
                        }
                    }
                }
            }
        }
        assert!(accepted > 1_000, "{accepted}");
    }
}
