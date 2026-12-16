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
const BYTE_STEP: f32 = 1.0 / 255.0;
const WIDE_STEP: f32 = 1.0 / 65535.0;

pub(crate) fn grey_row(layout: PixelLayout, decoded: &[u8], grey: &mut [u8]) {
    let pixels = decoded.chunks_exact(layout.bytes_per_pixel());
    for (slot, pixel) in grey.iter_mut().zip(pixels) {
        *slot = grey_of(layout, pixel);
    }
}

pub(crate) fn grey_in_place(layout: PixelLayout, mut picture: Vec<u8>) -> Vec<u8> {
    let bytes_per_pixel = layout.bytes_per_pixel();
    let mut pixels = 0_usize;
    let mut start = 0_usize;
    while let Some(pixel) = picture.get(start..start.saturating_add(bytes_per_pixel)) {
        let grey = grey_of(layout, pixel);
        if let Some(slot) = picture.get_mut(pixels) {
            *slot = grey;
        }
        pixels = pixels.saturating_add(1);
        start = start.saturating_add(bytes_per_pixel);
    }
    picture.truncate(pixels);
    picture
}

fn grey_of(layout: PixelLayout, pixel: &[u8]) -> u8 {
    match (layout, pixel) {
        (PixelLayout::Grey8 | PixelLayout::GreyAlpha8, [value, ..]) => {
            let level = narrow_grey(f32::from(*value) * BYTE_STEP);
            luma(level, level, level)
        }
        (PixelLayout::Grey16 | PixelLayout::GreyAlpha16, [high, low, ..]) => {
            let level = narrow_grey(f32::from(u16::from_be_bytes([*high, *low])) * WIDE_STEP);
            luma(level, level, level)
        }
        (PixelLayout::Rgb8 | PixelLayout::Rgba8, [red, green, blue, ..]) => {
            luma(*red, *green, *blue)
        }
        (
            PixelLayout::Rgb16 | PixelLayout::Rgba16,
            [
                red_high,
                red_low,
                green_high,
                green_low,
                blue_high,
                blue_low,
                ..,
            ],
        ) => luma(
            narrow_wide([*red_high, *red_low]),
            narrow_wide([*green_high, *green_low]),
            narrow_wide([*blue_high, *blue_low]),
        ),
        _ => 0,
    }
}

fn narrow_grey(share: f32) -> u8 {
    saturated_byte((share * 255.0).round())
}

fn narrow_wide(big_endian: [u8; 2]) -> u8 {
    let rounded = (u32::from(u16::from_be_bytes(big_endian)) + 128) / 257;
    u8::try_from(rounded).unwrap_or(u8::MAX)
}

pub(crate) fn grey_of_rgb(red: u8, green: u8, blue: u8) -> u8 {
    luma(red, green, blue)
}

pub(crate) fn grey_of_grey(level: u8) -> u8 {
    grey_of(PixelLayout::Grey8, &[level])
}

pub(crate) fn grey_of_wide_grey(level: u16) -> u8 {
    grey_of(PixelLayout::Grey16, &level.to_be_bytes())
}

pub(crate) fn narrowed(level: u16) -> u8 {
    narrow_wide(level.to_be_bytes())
}

pub(crate) fn level_of_unit_float(value: f32) -> u8 {
    let clamped = if value < 1.0 { value.max(0.0) } else { 1.0 };
    saturated_byte((clamped * 255.0).round())
}

fn luma(red: u8, green: u8, blue: u8) -> u8 {
    let level =
        RED_SHARE * f32::from(red) + GREEN_SHARE * f32::from(green) + BLUE_SHARE * f32::from(blue);
    saturated_byte(level.round())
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

    #[test]
    fn a_picture_converted_in_place_matches_one_converted_by_rows() {
        let picture: Vec<u8> = (0..=u8::MAX).cycle().take(3 * 41).collect();
        let mut by_rows = vec![0; 41];
        grey_row(PixelLayout::Rgb8, &picture, &mut by_rows);
        assert_eq!(grey_in_place(PixelLayout::Rgb8, picture), by_rows);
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
}
