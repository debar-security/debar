use crate::float_conversions::saturated_byte;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PixelLayout {
    Grey8,
    GreyAlpha8,
    Grey16,
    GreyAlpha16,
    Rgb8,
    Rgba8,
    Rgb16,
    Rgba16,
}

impl PixelLayout {
    pub(crate) const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Grey8 => 1,
            Self::GreyAlpha8 | Self::Grey16 => 2,
            Self::Rgb8 => 3,
            Self::Rgba8 | Self::GreyAlpha16 => 4,
            Self::Rgb16 => 6,
            Self::Rgba16 => 8,
        }
    }
}

const RED_SHARE: f32 = 299.0 / 1000.0;
const GREEN_SHARE: f32 = 587.0 / 1000.0;
const BLUE_SHARE: f32 = 114.0 / 1000.0;
const HALF_A_LEVEL: f32 = 0.5;
const PICTURE_BYTES_CONVERTED_AT_ONCE: usize = 6 * 1024;

pub(crate) fn grey_row(layout: PixelLayout, decoded: &[u8], grey: &mut [u8]) {
    match layout {
        PixelLayout::Grey8 => grey_each(decoded, grey, |[level]| level),
        PixelLayout::GreyAlpha8 => grey_each(decoded, grey, |[level, _alpha]| level),
        PixelLayout::Grey16 => grey_each(decoded, grey, narrow_wide),
        PixelLayout::GreyAlpha16 => {
            grey_each(decoded, grey, |[high, low, _, _]| narrow_wide([high, low]));
        }
        PixelLayout::Rgb8 => {
            grey_each(decoded, grey, |[red, green, blue]| luma(red, green, blue));
        }
        PixelLayout::Rgba8 => {
            grey_each(decoded, grey, |[red, green, blue, _alpha]| {
                luma(red, green, blue)
            });
        }
        PixelLayout::Rgb16 => grey_each(decoded, grey, wide_luma),
        PixelLayout::Rgba16 => {
            grey_each(
                decoded,
                grey,
                |[
                    red_high,
                    red_low,
                    green_high,
                    green_low,
                    blue_high,
                    blue_low,
                    _,
                    _,
                ]| {
                    wide_luma([
                        red_high, red_low, green_high, green_low, blue_high, blue_low,
                    ])
                },
            );
        }
    }
}

fn grey_each<const BYTES: usize>(
    decoded: &[u8],
    grey: &mut [u8],
    grey_of: impl Fn([u8; BYTES]) -> u8,
) {
    let (pixels, _) = decoded.as_chunks::<BYTES>();
    for (slot, pixel) in grey.iter_mut().zip(pixels) {
        *slot = grey_of(*pixel);
    }
}

pub(crate) fn grey_in_place(layout: PixelLayout, mut picture: Vec<u8>) -> Vec<u8> {
    let bytes_per_pixel = layout.bytes_per_pixel();
    let mut converted = [0; PICTURE_BYTES_CONVERTED_AT_ONCE];
    let mut start = 0_usize;
    let mut pixels = 0_usize;
    while let Some(rest) = picture.get(start..) {
        let taken = rest.len().min(PICTURE_BYTES_CONVERTED_AT_ONCE);
        let grey_levels = taken.checked_div(bytes_per_pixel).unwrap_or(0);
        let (Some(decoded), Some(grey)) = (rest.get(..taken), converted.get_mut(..grey_levels))
        else {
            break;
        };
        if grey.is_empty() {
            break;
        }
        grey_row(layout, decoded, grey);
        let end = pixels.saturating_add(grey_levels);
        if let Some(slots) = picture.get_mut(pixels..end) {
            slots.copy_from_slice(grey);
        }
        pixels = end;
        start = start.saturating_add(taken);
    }
    picture.truncate(pixels);
    picture
}

fn wide_luma(
    [
        red_high,
        red_low,
        green_high,
        green_low,
        blue_high,
        blue_low,
    ]: [u8; 6],
) -> u8 {
    luma(
        narrow_wide([red_high, red_low]),
        narrow_wide([green_high, green_low]),
        narrow_wide([blue_high, blue_low]),
    )
}

fn narrow_wide(big_endian: [u8; 2]) -> u8 {
    let rounded = (u32::from(u16::from_be_bytes(big_endian)) + 128) / 257;
    u8::try_from(rounded).unwrap_or(u8::MAX)
}

pub(crate) fn grey_of_rgb(red: u8, green: u8, blue: u8) -> u8 {
    luma(red, green, blue)
}

pub(crate) fn narrowed(level: u16) -> u8 {
    narrow_wide(level.to_be_bytes())
}

pub(crate) fn level_of_unit_float(value: f32) -> u8 {
    let clamped = if value < 1.0 { value.max(0.0) } else { 1.0 };
    saturated_byte((clamped * 255.0).round())
}

pub(crate) const PIXELS_AT_ONCE: usize = 16;
const RED_SHARE_OF_65536: u32 = 19_595;
const GREEN_SHARE_OF_65536: u32 = 38_470;
const BLUE_SHARE_OF_65536: u32 = 7_471;
const HALF_OF_65536: u32 = 32_768;
const FRACTION: u32 = 0xffff;
const NEAR_A_HALF: u32 = 100;

pub(crate) fn greys_of(channels: &[[u8; PIXELS_AT_ONCE]; 3]) -> [u8; PIXELS_AT_ONCE] {
    let [reds, greens, blues] = channels;
    let mut sums = [0_u32; PIXELS_AT_ONCE];
    for (((sum, red), green), blue) in sums.iter_mut().zip(reds).zip(greens).zip(blues) {
        *sum = u32::from(*red)
            .wrapping_mul(RED_SHARE_OF_65536)
            .wrapping_add(u32::from(*green).wrapping_mul(GREEN_SHARE_OF_65536))
            .wrapping_add(u32::from(*blue).wrapping_mul(BLUE_SHARE_OF_65536))
            .wrapping_add(HALF_OF_65536);
    }
    let undecided = sums.iter().fold(0_u32, |any, sum| {
        any | u32::from(sum.wrapping_add(NEAR_A_HALF) & FRACTION < NEAR_A_HALF.wrapping_mul(2))
    });
    let mut greys = [0_u8; PIXELS_AT_ONCE];
    if undecided == 0 {
        for (grey, sum) in greys.iter_mut().zip(sums) {
            *grey = u8::try_from(sum >> 16).unwrap_or(u8::MAX);
        }
    } else {
        for (((grey, red), green), blue) in greys.iter_mut().zip(reds).zip(greens).zip(blues) {
            *grey = luma(*red, *green, *blue);
        }
    }
    greys
}

fn luma(red: u8, green: u8, blue: u8) -> u8 {
    let level =
        RED_SHARE * f32::from(red) + GREEN_SHARE * f32::from(green) + BLUE_SHARE * f32::from(blue);
    saturated_byte(level + HALF_A_LEVEL)
}

#[cfg(test)]
mod tests {
    use super::{PixelLayout, grey_in_place, grey_row};

    fn grey_of_one(layout: PixelLayout, pixel: &[u8]) -> u8 {
        let mut grey = [0];
        grey_row(layout, pixel, &mut grey);
        grey[0]
    }

    #[test]
    fn an_eight_bit_grey_level_is_kept() {
        for level in 0..=u8::MAX {
            assert_eq!(grey_of_one(PixelLayout::Grey8, &[level]), level);
        }
    }

    fn rounded_weighted_sum(red: u8, green: u8, blue: u8) -> u8 {
        let level = 299.0_f32 / 1000.0 * f32::from(red)
            + 587.0_f32 / 1000.0 * f32::from(green)
            + 114.0_f32 / 1000.0 * f32::from(blue);
        crate::float_conversions::saturated_byte(level.round())
    }

    #[test]
    fn every_colour_turns_to_its_weighted_sum_rounded() {
        let mut row = [0; 3 * 256];
        let mut expected = [0; 256];
        let mut grey = [0; 256];
        for red in 0..=u8::MAX {
            for green in 0..=u8::MAX {
                for ((pixel, expected), blue) in row
                    .as_chunks_mut::<3>()
                    .0
                    .iter_mut()
                    .zip(&mut expected)
                    .zip(0..=u8::MAX)
                {
                    *pixel = [red, green, blue];
                    *expected = rounded_weighted_sum(red, green, blue);
                }
                grey_row(PixelLayout::Rgb8, &row, &mut grey);
                assert_eq!(grey, expected, "red {red}, green {green}");
            }
        }
    }

    #[test]
    fn every_sixteen_bit_grey_level_turns_to_its_share_of_white_rounded() {
        for level in 0..=u16::MAX {
            let share = f32::from(level) * (1.0 / 65535.0);
            assert_eq!(
                grey_of_one(PixelLayout::Grey16, &level.to_be_bytes()),
                crate::float_conversions::saturated_byte((share * 255.0).round())
            );
        }
    }

    #[test]
    fn every_layout_of_one_colour_turns_to_the_same_grey() {
        for (layout, pixel) in [
            (PixelLayout::Rgb8, &[200, 100, 50][..]),
            (PixelLayout::Rgba8, &[200, 100, 50, 7]),
            (PixelLayout::Rgb16, &[200, 200, 100, 100, 50, 50]),
            (PixelLayout::Rgba16, &[200, 200, 100, 100, 50, 50, 7, 7]),
        ] {
            assert_eq!(grey_of_one(layout, pixel), 124, "{layout:?}");
        }
        for (layout, pixel) in [
            (PixelLayout::Grey8, &[200][..]),
            (PixelLayout::GreyAlpha8, &[200, 7]),
            (PixelLayout::Grey16, &[200, 200]),
            (PixelLayout::GreyAlpha16, &[200, 200, 7, 7]),
        ] {
            assert_eq!(grey_of_one(layout, pixel), 200, "{layout:?}");
        }
    }

    #[test]
    fn both_bytes_of_a_sixteen_bit_sample_count_in_their_order() {
        const LEVEL_ONE: [u8; 2] = [0x00, 0xff];
        const LEVEL_TWO: [u8; 2] = [0x01, 0xff];
        const LEVEL_FOURTEEN: [u8; 2] = [0x0d, 0xff];
        const NONE: [u8; 2] = [0, 0];
        const ALPHA: [u8; 2] = [0x12, 0x34];
        assert_eq!(grey_of_one(PixelLayout::Grey16, &LEVEL_ONE), 1);
        assert_eq!(
            grey_of_one(PixelLayout::GreyAlpha16, &[LEVEL_ONE, ALPHA].concat()),
            1
        );
        for colour in [
            [LEVEL_TWO, NONE, NONE],
            [NONE, LEVEL_ONE, NONE],
            [NONE, NONE, LEVEL_FOURTEEN],
        ] {
            let [red, green, blue] = colour;
            let expected = if blue == LEVEL_FOURTEEN { 2 } else { 1 };
            assert_eq!(
                grey_of_one(PixelLayout::Rgb16, &colour.concat()),
                expected,
                "{colour:?}"
            );
            assert_eq!(
                grey_of_one(PixelLayout::Rgba16, &[red, green, blue, ALPHA].concat()),
                expected,
                "{colour:?} with alpha"
            );
        }
    }

    #[test]
    fn a_picture_converted_in_place_matches_one_converted_by_rows() {
        const PIXELS: usize = 5_003;
        for layout in [
            PixelLayout::Grey8,
            PixelLayout::GreyAlpha8,
            PixelLayout::Grey16,
            PixelLayout::GreyAlpha16,
            PixelLayout::Rgb8,
            PixelLayout::Rgba8,
            PixelLayout::Rgb16,
            PixelLayout::Rgba16,
        ] {
            let picture: Vec<u8> = (0..=u8::MAX)
                .cycle()
                .take(layout.bytes_per_pixel() * PIXELS)
                .collect();
            let mut by_rows = vec![0; PIXELS];
            grey_row(layout, &picture, &mut by_rows);
            assert_eq!(grey_in_place(layout, picture), by_rows, "{layout:?}");
        }
    }

    #[test]
    fn alpha_is_dropped_without_compositing() {
        assert_eq!(
            grey_of_one(PixelLayout::Rgba8, &[200, 100, 50, 0]),
            grey_of_one(PixelLayout::Rgb8, &[200, 100, 50])
        );
    }

    #[test]
    fn a_float_level_is_clamped_to_one_with_not_a_number_white_and_rounded() {
        use super::level_of_unit_float;
        assert_eq!(level_of_unit_float(f32::NAN), 255);
        assert_eq!(level_of_unit_float(1.5), 255);
        assert_eq!(level_of_unit_float(-0.5), 0);
        assert_eq!(level_of_unit_float(0.5), 128);
        assert_eq!(level_of_unit_float(f32::NEG_INFINITY), 0);
    }

    #[test]
    fn a_sixteen_bit_colour_narrows_by_rounding_division() {
        assert_eq!(
            grey_of_one(PixelLayout::Rgb16, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            255
        );
        assert_eq!(
            grey_of_one(PixelLayout::Rgb16, &[0, 128, 0, 128, 0, 128]),
            0
        );
        assert_eq!(
            grey_of_one(PixelLayout::Rgb16, &[0, 129, 0, 129, 0, 129]),
            1
        );
    }

    #[test]
    fn sixteen_colours_at_once_get_the_grey_each_has_alone() {
        let mut blues = [0; super::PIXELS_AT_ONCE];
        for red in 0..=u8::MAX {
            for green in 0..=u8::MAX {
                for start in (0..=u8::MAX).step_by(super::PIXELS_AT_ONCE) {
                    for (slot, blue) in blues.iter_mut().zip(start..=u8::MAX) {
                        *slot = blue;
                    }
                    let channels = [
                        [red; super::PIXELS_AT_ONCE],
                        [green; super::PIXELS_AT_ONCE],
                        blues,
                    ];
                    assert_eq!(
                        super::greys_of(&channels),
                        blues.map(|blue| super::grey_of_rgb(red, green, blue)),
                        "{red} {green} {start}"
                    );
                }
            }
        }
    }
}
