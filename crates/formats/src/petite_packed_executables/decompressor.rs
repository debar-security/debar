use crate::packed_executables::tag_bit_stream::{Input, Stream};
use crate::packed_executables::working_image::WorkingImage;

const OFFSET_CODE_REFUSED_FROM: u32 = 0x3fff_ffff;
const REPEATS_THE_LAST_OFFSET: u32 = 2;
const NEW_OFFSET_CODES_FROM: u32 = 3;
const SHORTEST_LONG_LENGTH: u32 = 2;

struct SizeClass {
    offset_bits: u32,
    one_longer_from: u32,
    two_longer_from: u32,
}

const SIZE_CLASSES: [(u32, SizeClass); 2] = [
    (
        0x1_0000,
        SizeClass {
            offset_bits: 5,
            one_longer_from: 0x3a0,
            two_longer_from: 0x3fa0,
        },
    ),
    (
        0x4_0000,
        SizeClass {
            offset_bits: 7,
            one_longer_from: 0x680,
            two_longer_from: 0x7e80,
        },
    ),
];
const LARGE_SECTIONS: SizeClass = SizeClass {
    offset_bits: 8,
    one_longer_from: 0x500,
    two_longer_from: 0x7d00,
};

impl SizeClass {
    fn of(size: u32) -> &'static Self {
        SIZE_CLASSES
            .iter()
            .find(|(below, _)| size < *below)
            .map_or(&LARGE_SECTIONS, |(_, class)| class)
    }

    fn extra_length(&self, code: u32) -> u32 {
        1u32.wrapping_add(u32::from(code >= self.one_longer_from))
            .wrapping_add(u32::from(code >= self.two_longer_from))
    }
}

enum Offset {
    Repeated,
    New(u32),
}

pub fn decoded(
    image: &mut WorkingImage<'_, '_>,
    stream_at: usize,
    output_at: usize,
    size: u32,
) -> Option<usize> {
    let class = SizeClass::of(size);
    let first = image.byte(stream_at)?;
    image.put(output_at, first)?;
    let mut output = output_at.checked_add(1)?;
    let mut left = size.checked_sub(1)?;
    let input = Input::InTheImage {
        start: 0,
        length: image.length(),
    };
    let mut stream = Stream::starting_at(input, stream_at.checked_add(1)?);
    let mut last_distance = 0u32;
    while left > 0 {
        if stream.tag_bit(image)? == 0 {
            let [low, ..] = left.to_le_bytes();
            let byte = stream.data_byte(image)?;
            image.put(output, byte ^ low)?;
            output = output.checked_add(1)?;
            left = left.checked_sub(1)?;
            continue;
        }
        let extra = match offset(&mut stream, image, class.offset_bits)? {
            Offset::Repeated => 0,
            Offset::New(code) => {
                last_distance = code.checked_add(1)?;
                class.extra_length(code)
            }
        };
        let length = match_length(&mut stream, image)?.wrapping_add(extra);
        left = left.wrapping_sub(length);
        output = copied(image, output, last_distance, length)?;
    }
    Some(output)
}

fn offset(
    stream: &mut Stream<'_>,
    image: &mut WorkingImage<'_, '_>,
    offset_bits: u32,
) -> Option<Offset> {
    let mut code = 1u32;
    loop {
        code = doubled_below_the_refusal(code, stream.tag_bit(image)?)?;
        if stream.tag_bit(image)? == 0 {
            break;
        }
    }
    if code == REPEATS_THE_LAST_OFFSET {
        return Some(Offset::Repeated);
    }
    let mut code = code.checked_sub(NEW_OFFSET_CODES_FROM)?;
    for _ in 0..offset_bits {
        code = doubled_below_the_refusal(code, stream.tag_bit(image)?)?;
    }
    Some(Offset::New(code))
}

fn doubled_below_the_refusal(code: u32, bit: u32) -> Option<u32> {
    if code >= OFFSET_CODE_REFUSED_FROM {
        return None;
    }
    code.checked_mul(2)?.checked_add(bit)
}

fn match_length(stream: &mut Stream<'_>, image: &mut WorkingImage<'_, '_>) -> Option<u32> {
    let high = stream.tag_bit(image)?;
    let short = high.checked_mul(2)?.checked_add(stream.tag_bit(image)?)?;
    if short != 0 {
        return Some(short);
    }
    let mut length = 1u32;
    loop {
        length = length.wrapping_mul(2).wrapping_add(stream.tag_bit(image)?);
        if stream.tag_bit(image)? == 0 {
            return Some(length.wrapping_add(SHORTEST_LONG_LENGTH));
        }
    }
}

fn copied(
    image: &mut WorkingImage<'_, '_>,
    output: usize,
    distance: u32,
    length: u32,
) -> Option<usize> {
    let length = usize::try_from(length).ok()?;
    let from = output.checked_sub(usize::try_from(distance).ok()?)?;
    let end = output.checked_add(length)?;
    if length == 0 || end > image.length() {
        return None;
    }
    image.copy_forward(from, output, length)?;
    Some(end)
}
