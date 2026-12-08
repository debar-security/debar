use crate::upx_packed_executables::image_fields::{u32_at, within};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NrvStream {
    TwoB,
    TwoD,
    TwoE,
}

pub const EVERY_NRV_STREAM: [NrvStream; 3] = [NrvStream::TwoB, NrvStream::TwoD, NrvStream::TwoE];

const LARGEST_OFFSET_STEP: u32 = 0x3fff_ffff;
const LARGEST_LENGTH_STEP: u32 = 0x7fff_ffff;
const LARGEST_LENGTH_BEFORE_ITS_TWO: u32 = u32::MAX - 2;
const LARGEST_OFFSET_HIGH_PART: u32 = 0x00ff_ffff;
const OFFSET_GAMMA_OF_THE_LAST_OFFSET: u32 = 2;
const OFFSET_GAMMA_BEYOND_THE_HIGH_PART: u32 = 3;
const TAG_WORD_BYTES: usize = 4;
const TOP_BIT: u32 = 0x8000_0000;

impl NrvStream {
    pub const fn import_pointer_places(self) -> &'static [u32] {
        match self {
            Self::TwoB => &[0x108, 0x110, 0xd5],
            Self::TwoD => &[0x11c, 0x124],
            Self::TwoE => &[0x128, 0x130],
        }
    }

    const fn far_below(self) -> u32 {
        match self {
            Self::TwoB => 0xffff_f300,
            Self::TwoD | Self::TwoE => 0xffff_fb00,
        }
    }

    const fn length_beyond_its_code(self) -> u32 {
        match self {
            Self::TwoB | Self::TwoD => 1,
            Self::TwoE => 2,
        }
    }

    const fn carries_a_length_bit_in_the_offset(self) -> bool {
        match self {
            Self::TwoB => false,
            Self::TwoD | Self::TwoE => true,
        }
    }
}

pub struct Decoding {
    pub written: u32,
    pub end: Option<u32>,
}

pub fn decoded(stream: NrvStream, packed: &[u8], image: &mut [u8], room: u32) -> Decoding {
    let mut written: u32 = 0;
    let end = decoded_into(stream, packed, image, room, &mut written);
    Decoding { written, end }
}

fn decoded_into(
    stream: NrvStream,
    packed: &[u8],
    image: &mut [u8],
    room: u32,
    written: &mut u32,
) -> Option<u32> {
    let mut bits = Bits {
        packed,
        at: 0,
        register: 0,
    };
    let mut last_offset: u32 = u32::MAX;
    loop {
        while bits.next()? {
            let literal = bits.byte()?;
            if *written >= room {
                return None;
            }
            *image.get_mut(usize::try_from(*written).ok()?)? = literal;
            *written = written.checked_add(1)?;
        }
        let gamma = offset_gamma(stream, &mut bits)?;
        let first_length_bit = if gamma == OFFSET_GAMMA_OF_THE_LAST_OFFSET {
            if stream.carries_a_length_bit_in_the_offset() {
                Some(bits.next()?)
            } else {
                None
            }
        } else {
            let high_part = gamma.checked_sub(OFFSET_GAMMA_BEYOND_THE_HIGH_PART)?;
            let low_part = bits.byte()?;
            if high_part > LARGEST_OFFSET_HIGH_PART {
                return None;
            }
            let coded = !(high_part.checked_shl(8)? | u32::from(low_part));
            if coded == 0 {
                return Some(*written);
            }
            if stream.carries_a_length_bit_in_the_offset() {
                last_offset = arithmetic_half(coded);
                Some(coded & 1 == 1)
            } else {
                last_offset = coded;
                None
            }
        };
        let code = length_code(stream, &mut bits, first_length_bit)?;
        let far = u32::from(last_offset < stream.far_below());
        let length = code
            .wrapping_add(far)
            .wrapping_add(stream.length_beyond_its_code());
        let from = i64::from(*written).checked_add(i64::from(signed(last_offset)))?;
        if signed(last_offset) >= 0
            || !within(room, from, length)
            || !within(room, i64::from(*written), length)
        {
            return None;
        }
        copy_forward(image, usize::try_from(from).ok()?, *written, length)?;
        *written = written.checked_add(length)?;
    }
}

fn copy_forward(image: &mut [u8], from: usize, to: u32, length: u32) -> Option<()> {
    let to = usize::try_from(to).ok()?;
    for step in 0..usize::try_from(length).ok()? {
        let byte = *image.get(from.checked_add(step)?)?;
        *image.get_mut(to.checked_add(step)?)? = byte;
    }
    Some(())
}

const fn signed(value: u32) -> i32 {
    i32::from_le_bytes(value.to_le_bytes())
}

const fn arithmetic_half(value: u32) -> u32 {
    u32::from_le_bytes((signed(value) >> 1).to_le_bytes())
}

fn length_code(stream: NrvStream, bits: &mut Bits<'_>, first: Option<bool>) -> Option<u32> {
    match stream {
        NrvStream::TwoB => {
            let first = bits.next()?;
            two_bit_code(first, bits)
        }
        NrvStream::TwoD => two_bit_code(first?, bits),
        NrvStream::TwoE => {
            if first? {
                return Some(u32::from(bits.next()?));
            }
            if bits.next()? {
                return Some(u32::from(bits.next()?) | 2);
            }
            long_length(bits)
        }
    }
}

fn two_bit_code(first: bool, bits: &mut Bits<'_>) -> Option<u32> {
    let code = (u32::from(first) << 1) | u32::from(bits.next()?);
    if code == 0 {
        return long_length(bits);
    }
    Some(code)
}

fn long_length(bits: &mut Bits<'_>) -> Option<u32> {
    let mut value: u32 = 1;
    loop {
        value = doubled(value, LARGEST_LENGTH_STEP, bits)?;
        if bits.next()? {
            break;
        }
    }
    if value > LARGEST_LENGTH_BEFORE_ITS_TWO {
        return None;
    }
    value.checked_add(2)
}

fn offset_gamma(stream: NrvStream, bits: &mut Bits<'_>) -> Option<u32> {
    let mut value: u32 = 1;
    loop {
        value = doubled(value, LARGEST_OFFSET_STEP, bits)?;
        if bits.next()? {
            return Some(value);
        }
        if stream.carries_a_length_bit_in_the_offset() {
            value = doubled(value.checked_sub(1)?, LARGEST_OFFSET_STEP, bits)?;
        }
    }
}

fn doubled(value: u32, largest: u32, bits: &mut Bits<'_>) -> Option<u32> {
    let bit = u32::from(bits.next()?);
    if value.checked_add(bit)? > largest {
        return None;
    }
    value.checked_mul(2)?.checked_add(bit)
}

struct Bits<'p> {
    packed: &'p [u8],
    at: usize,
    register: u32,
}

impl Bits<'_> {
    fn next(&mut self) -> Option<bool> {
        let before = self.register;
        self.register = before << 1;
        if before & !TOP_BIT != 0 {
            return Some(before & TOP_BIT != 0);
        }
        let word = u32_at(self.packed, self.at)?;
        self.register = (word << 1) | 1;
        self.at = self.at.checked_add(TAG_WORD_BYTES)?;
        Some(word & TOP_BIT != 0)
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.packed.get(self.at)?;
        self.at = self.at.checked_add(1)?;
        Some(byte)
    }
}
