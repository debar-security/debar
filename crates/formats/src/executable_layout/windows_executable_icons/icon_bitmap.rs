use debar_matching::ProgramResourceWork;
use debar_platform::input::InputError;

use crate::executable_layout::version_information::AddressMap;
use crate::executable_layout::version_information::resource_pages::ResourcePages;

const HEADER_BYTES: u64 = 40;
const WIDTH_AT: usize = 4;
const HEIGHT_AT: usize = 8;
const DEPTH_AT: usize = 14;
const SMALLEST_SIDE: u32 = 16;
const LARGEST_SIDE: u32 = 256;
const PALETTE_ENTRY_BYTES: u64 = 4;
const ROW_ALIGNMENT_BITS: u64 = 32;
const ROW_ALIGNMENT_BYTES: u64 = 4;
const OPAQUE: u32 = 0xFF00_0000;
const CHANNEL_MAXIMUM: u32 = 255;

pub struct DecodedIcon {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Depth {
    Indexed { bits: u32 },
    HighColour,
    TrueColour,
    TrueColourWithAlpha,
}

impl Depth {
    fn of(bits: u16) -> Option<Self> {
        match bits {
            1 | 4 | 8 => Some(Self::Indexed {
                bits: u32::from(bits),
            }),
            16 => Some(Self::HighColour),
            24 => Some(Self::TrueColour),
            32 => Some(Self::TrueColourWithAlpha),
            _ => None,
        }
    }

    const fn bits(self) -> u32 {
        match self {
            Self::Indexed { bits } => bits,
            Self::HighColour => 16,
            Self::TrueColour => 24,
            Self::TrueColourWithAlpha => 32,
        }
    }
}

struct Shape {
    width: u32,
    height: u32,
    depth: Depth,
    pixels_at: u64,
    palette: Vec<u32>,
}

pub fn decoded_icon(
    pages: &mut ResourcePages<'_>,
    addresses: &dyn AddressMap,
    data_entry: u32,
) -> Result<Option<DecodedIcon>, InputError> {
    let Some(shape) = shape(pages, addresses, data_entry)? else {
        return Ok(None);
    };
    let (width, height) = (
        usize::try_from(shape.width).unwrap_or(0),
        usize::try_from(shape.height).unwrap_or(0),
    );
    let row_bytes = padded_row_bytes(u64::from(shape.width), u64::from(shape.depth.bits()));
    let mask_row_bytes = padded_row_bytes(u64::from(shape.width), 1);
    let mask_in_the_area = shape.depth != Depth::TrueColourWithAlpha;
    let area_row_bytes = if mask_in_the_area {
        row_bytes.saturating_add(mask_row_bytes)
    } else {
        row_bytes
    };
    let rows = u64::from(shape.height);
    let Some(area) = pages.bytes(shape.pixels_at, rows.saturating_mul(area_row_bytes))? else {
        return Ok(None);
    };
    pages.charge(ProgramResourceWork::IconDecoded {
        pixels: width.saturating_mul(height),
    })?;
    let colour_bytes = usize::try_from(rows.saturating_mul(row_bytes)).unwrap_or(usize::MAX);
    let mut pixels = colours(
        &shape,
        area.get(..colour_bytes).unwrap_or_default(),
        row_bytes,
    );
    let mask = match shape.depth {
        Depth::TrueColourWithAlpha if pixels.iter().any(|pixel| pixel & OPAQUE != 0) => None,
        Depth::TrueColourWithAlpha => {
            let mask_at = shape
                .pixels_at
                .saturating_add(rows.saturating_mul(row_bytes));
            let mask = pages.bytes(mask_at, rows.saturating_mul(mask_row_bytes))?;
            if mask.is_none() {
                for pixel in &mut pixels {
                    *pixel |= OPAQUE;
                }
            }
            mask
        }
        Depth::Indexed { .. } | Depth::HighColour | Depth::TrueColour => {
            Some(area.get(colour_bytes..).unwrap_or_default().to_vec())
        }
    };
    if let Some(mask) = mask {
        apply_the_mask(&mut pixels, &mask, &shape, mask_row_bytes);
    }
    for pixel in &mut pixels {
        *pixel = blended_onto_white(*pixel);
    }
    Ok(Some(DecodedIcon {
        width,
        height,
        pixels,
    }))
}

fn shape(
    pages: &mut ResourcePages<'_>,
    addresses: &dyn AddressMap,
    data_entry: u32,
) -> Result<Option<Shape>, InputError> {
    let Some(entry_at) = pages.file_offset(addresses, data_entry)? else {
        return Ok(None);
    };
    let Some(data_address) = pages.u32_at(entry_at)? else {
        return Ok(None);
    };
    let Some(header_at) = pages.file_offset(addresses, data_address)? else {
        return Ok(None);
    };
    let Some(header) = pages.bytes(header_at, HEADER_BYTES)? else {
        return Ok(None);
    };
    let field = |at: usize| {
        header
            .get(at..at.saturating_add(4))
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map_or(0, u32::from_le_bytes)
    };
    let header_size = field(0);
    let width = field(WIDTH_AT);
    let height = field(HEIGHT_AT) / 2;
    let depth_bits = header
        .get(DEPTH_AT..DEPTH_AT.saturating_add(2))
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .map_or(0, u16::from_le_bytes);
    if u64::from(header_size) < HEADER_BYTES
        || !(SMALLEST_SIDE..=LARGEST_SIDE).contains(&width)
        || !(SMALLEST_SIDE..=LARGEST_SIDE).contains(&height)
        || width < height.saturating_mul(3) / 4
        || height < width.saturating_mul(3) / 4
    {
        return Ok(None);
    }
    let Some(depth) = Depth::of(depth_bits) else {
        return Ok(None);
    };
    let palette_at = header_at.saturating_add(u64::from(header_size));
    let (palette, pixels_at) = match depth {
        Depth::Indexed { bits } => {
            let entries = 1u64 << bits;
            let palette_bytes = entries.saturating_mul(PALETTE_ENTRY_BYTES);
            let Some(palette) = pages.bytes(palette_at, palette_bytes)? else {
                return Ok(None);
            };
            let palette = palette
                .as_chunks::<4>()
                .0
                .iter()
                .map(|entry| u32::from_le_bytes(*entry))
                .collect();
            (palette, palette_at.saturating_add(palette_bytes))
        }
        Depth::HighColour | Depth::TrueColour | Depth::TrueColourWithAlpha => {
            (Vec::new(), palette_at)
        }
    };
    Ok(Some(Shape {
        width,
        height,
        depth,
        pixels_at,
        palette,
    }))
}

fn padded_row_bytes(width: u64, bits_per_pixel: u64) -> u64 {
    width
        .saturating_mul(bits_per_pixel)
        .div_ceil(ROW_ALIGNMENT_BITS)
        .saturating_mul(ROW_ALIGNMENT_BYTES)
}

fn colours(shape: &Shape, stored: &[u8], row_bytes: u64) -> Vec<u32> {
    let width = usize::try_from(shape.width).unwrap_or(0);
    let height = usize::try_from(shape.height).unwrap_or(0);
    let row_bytes = usize::try_from(row_bytes).unwrap_or(0);
    let mut pixels = vec![0u32; width.saturating_mul(height)];
    for (stored_row, row) in stored.chunks(row_bytes.max(1)).take(height).enumerate() {
        let image_row = height.saturating_sub(1).saturating_sub(stored_row);
        let start = image_row.saturating_mul(width);
        let Some(target) = pixels.get_mut(start..start.saturating_add(width)) else {
            continue;
        };
        for (x, pixel) in target.iter_mut().enumerate() {
            *pixel = colour_at(shape, row, x);
        }
    }
    pixels
}

fn colour_at(shape: &Shape, row: &[u8], x: usize) -> u32 {
    let byte = |at: usize| u32::from(row.get(at).copied().unwrap_or(0));
    match shape.depth {
        Depth::Indexed { bits } => {
            let bits = usize::try_from(bits).unwrap_or(8);
            let first_bit = x.saturating_mul(bits);
            let packed = byte(first_bit / 8);
            let shift = 8usize.saturating_sub(first_bit % 8).saturating_sub(bits);
            let index = (packed >> shift) & (1u32 << bits).wrapping_sub(1);
            shape
                .palette
                .get(usize::try_from(index).unwrap_or(0))
                .copied()
                .unwrap_or(0)
        }
        Depth::HighColour => {
            let at = x.saturating_mul(2);
            high_colour_with_red_and_green_on_overlapping_bits(byte(at), byte(at.saturating_add(1)))
        }
        Depth::TrueColour => {
            let at = x.saturating_mul(3);
            byte(at) | (byte(at.saturating_add(1)) << 8) | (byte(at.saturating_add(2)) << 16)
        }
        Depth::TrueColourWithAlpha => {
            let at = x.saturating_mul(4);
            byte(at)
                | (byte(at.saturating_add(1)) << 8)
                | (byte(at.saturating_add(2)) << 16)
                | (byte(at.saturating_add(3)) << 24)
        }
    }
}

fn apply_the_mask(pixels: &mut [u32], mask: &[u8], shape: &Shape, mask_row_bytes: u64) {
    let width = usize::try_from(shape.width).unwrap_or(0);
    let height = usize::try_from(shape.height).unwrap_or(0);
    let mask_row_bytes = usize::try_from(mask_row_bytes).unwrap_or(0);
    for (stored_row, row) in mask.chunks(mask_row_bytes.max(1)).take(height).enumerate() {
        let image_row = height.saturating_sub(1).saturating_sub(stored_row);
        let start = image_row.saturating_mul(width);
        let Some(target) = pixels.get_mut(start..start.saturating_add(width)) else {
            continue;
        };
        for (x, pixel) in target.iter_mut().enumerate() {
            let packed = row.get(x / 8).copied().unwrap_or(0);
            if (packed << (x % 8)) & 0x80 == 0 {
                *pixel |= OPAQUE;
            }
        }
    }
}

fn blended_onto_white(pixel: u32) -> u32 {
    let alpha = pixel >> 24;
    let blend = |shift: u32| {
        let channel = (pixel >> shift) & 0xFF;
        CHANNEL_MAXIMUM
            .saturating_sub(alpha)
            .saturating_add(alpha.saturating_mul(channel) / CHANNEL_MAXIMUM)
    };
    OPAQUE | (blend(16) << 16) | (blend(8) << 8) | blend(0)
}

const fn high_colour_with_red_and_green_on_overlapping_bits(low: u32, high: u32) -> u32 {
    let blue = low & 0x1F;
    let green = (low >> 5) | ((high & 3) << 3);
    let red = high & 0xFC;
    (((red << 3) | (red >> 2)) << 17)
        | (((green << 3) | (green >> 2)) << 11)
        | ((blue << 3) | (blue >> 2))
}

#[cfg(test)]
mod tests {
    use super::high_colour_with_red_and_green_on_overlapping_bits;

    #[test]
    fn a_high_colour_pixel_puts_red_and_green_on_overlapping_bits_reaching_the_alpha_byte() {
        let pixel = |value: u32| {
            high_colour_with_red_and_green_on_overlapping_bits(value & 0xFF, value >> 8)
        };
        assert_eq!(pixel(0x001F), 0x0000_00FF);
        assert_eq!(pixel(0x03E0), 0x0007_F800);
        assert_eq!(pixel(0x7C00), 0x07FE_0000);
        assert_eq!(pixel(0xFC00), 0x0FFE_0000);
    }
}
