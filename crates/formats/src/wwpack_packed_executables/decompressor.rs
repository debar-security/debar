use crate::packed_executables::working_image::WorkingImage;
use crate::wwpack_packed_executables::stream_bits::StreamBits;

const TWO_BYTE_COPY: u32 = 3;
const TWO_BYTE_COPY_BYTES: usize = 2;
const END_MARK: u32 = 0x1ff;
const DISTANCE_BIAS: u32 = 31;
const WIDER_TWO_BYTE_DISTANCE_BIAS: u32 = 0x80;
const SHORTEST_COPY_BEYOND_THE_KIND: u32 = 2;
const LENGTH_ESCAPES: [(u32, u32); 3] = [(5, 29), (6, 61), (7, 125)];
const WIDE_LENGTH_BITS: u32 = 14;

enum TwoByteCode {
    Copy(u32),
    EndMark,
}

pub fn decoded(image: &mut WorkingImage<'_, '_>, input: &[u8], start: usize) -> Option<()> {
    let mut bits = StreamBits::new(input)?;
    let mut at = start;
    loop {
        bits.charged_to(image)?;
        if bits.bit()? == 0 {
            let byte = bits.literal()?;
            image.put(at, byte)?;
            at = at.checked_add(1)?;
            continue;
        }
        let kind = bits.bits(2)?;
        let (distance, length) = if kind == TWO_BYTE_COPY {
            match two_byte_code(&mut bits)? {
                TwoByteCode::Copy(distance) => (distance, TWO_BYTE_COPY_BYTES),
                TwoByteCode::EndMark => return Some(()),
            }
        } else {
            let distance = block_distance(&mut bits)?;
            let length = if kind == 0 {
                coded_length(&mut bits)?
            } else {
                kind.checked_add(SHORTEST_COPY_BEYOND_THE_KIND)?
            };
            (distance, usize::try_from(length).ok()?)
        };
        copied(image, at, usize::try_from(distance).ok()?, length)?;
        at = at.checked_add(length)?;
    }
}

fn two_byte_code(bits: &mut StreamBits<'_>) -> Option<TwoByteCode> {
    let form = bits.bits(2)?;
    let wider = form >= 2;
    let width = form.checked_add(5)?.checked_add(u32::from(wider))?;
    let mut base = 1u32.checked_shl(width)?.checked_sub(DISTANCE_BIAS)?;
    if wider {
        base = base.checked_sub(WIDER_TWO_BYTE_DISTANCE_BIAS)?;
    }
    let value = bits.bits(width)?;
    if value == END_MARK {
        return Some(TwoByteCode::EndMark);
    }
    Some(TwoByteCode::Copy(base.checked_add(value)?))
}

fn block_distance(bits: &mut StreamBits<'_>) -> Option<u32> {
    let form = bits.bits(3)?;
    let (width, base) = match form {
        0..=2 => (form.checked_add(5)?, None),
        3 => (bits.bit()?.checked_add(8)?, None),
        4 => (bits.bit()?.checked_add(10)?, None),
        5 => (12, None),
        6 => (14, Some(0x1fe1)),
        _ => (15, Some(0x5fe1)),
    };
    let base = match base {
        Some(base) => base,
        None => 1u32.checked_shl(width)?.checked_sub(DISTANCE_BIAS)?,
    };
    bits.bits(width)?.checked_add(base)
}

fn coded_length(bits: &mut StreamBits<'_>) -> Option<u32> {
    if bits.bit()? == 0 {
        return bits.bit()?.checked_add(5);
    }
    let short = bits.bits(3)?;
    if short != 0 {
        return short.checked_add(6);
    }
    let middle = bits.bits(4)?;
    if middle != 0 {
        return middle.checked_add(13);
    }
    for (width, base) in LENGTH_ESCAPES {
        if bits.bit()? == 1 {
            return bits.bits(width)?.checked_add(base);
        }
    }
    bits.bits(WIDE_LENGTH_BITS)
}

fn copied(
    image: &mut WorkingImage<'_, '_>,
    at: usize,
    distance: usize,
    length: usize,
) -> Option<()> {
    let from = at.checked_sub(distance)?;
    let end = at.checked_add(length)?;
    if length == 0 || end > image.length() {
        return None;
    }
    image.copy_forward(from, at, length)
}
