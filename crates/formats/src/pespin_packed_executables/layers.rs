use crate::packed_executables::working_image::WorkingImage;

const PROGRAM_LENGTH: usize = 0x24;
const PROGRAM_END: u8 = 0xaa;
const PROGRAM_STEP_WORK: u64 = 16;
const CHECKSUMMED_BYTE_WORK: u64 = 32;
const CHECKSUM_START: u32 = u32::MAX;
const CHECKSUM_ROUNDS: usize = 4;
const CHECKSUM_ADDEND: u32 = 0x7801_a108;

#[derive(Clone, Copy)]
pub enum KeyStep {
    OnOdd,
    OnEven,
}

#[derive(Clone, Copy)]
pub struct KeyStream {
    pub key: u32,
    pub mixed_in: u32,
    pub step: KeyStep,
}

impl KeyStream {
    fn next_byte(&mut self) -> u8 {
        let low_bit_set = self.key & 1 == 1;
        self.key >>= 1;
        let mixes = match self.step {
            KeyStep::OnOdd => low_bit_set,
            KeyStep::OnEven => !low_bit_set,
        };
        if mixes {
            self.key ^= self.mixed_in;
        }
        self.key.to_le_bytes()[0]
    }
}

pub fn xored_by_stream(
    image: &mut WorkingImage<'_, '_>,
    start: usize,
    length: usize,
    mut stream: KeyStream,
) -> Option<()> {
    for at in start..start.checked_add(length)? {
        let byte = image.byte(at)? ^ stream.next_byte();
        image.put(at, byte)?;
    }
    Some(())
}

pub fn xored_downward(
    image: &mut WorkingImage<'_, '_>,
    top: usize,
    length: usize,
    first_key: u8,
) -> Option<()> {
    let mut key = first_key;
    for below in 0..length {
        let at = top.checked_sub(below)?;
        let byte = image.byte(at)? ^ key;
        image.put(at, byte)?;
        key = key.wrapping_sub(1);
    }
    Some(())
}

pub fn programmed(
    image: &mut WorkingImage<'_, '_>,
    start: usize,
    length: usize,
    count_from: usize,
    program_at: usize,
) -> Option<()> {
    for step in 0..length {
        let at = start.checked_add(step)?;
        let count = count_from.checked_sub(step)?.to_le_bytes()[0];
        let byte = run(image, image.byte(at)?, count, program_at)?;
        image.put(at, byte)?;
    }
    Some(())
}

fn run(
    image: &mut WorkingImage<'_, '_>,
    mut value: u8,
    count: u8,
    program_at: usize,
) -> Option<u8> {
    let operand =
        |image: &WorkingImage<'_, '_>, index: usize| image.byte(program_at.checked_add(index)?);
    let mut index = 0usize;
    let mut steps = 0u64;
    while index < PROGRAM_LENGTH {
        let opcode = operand(image, index)?;
        index = index.checked_add(1)?;
        steps = steps.saturating_add(1);
        let (changed, operands) = match opcode {
            0x90 | 0xf8 | 0xf9 => (value, 0),
            0x0a => (value, 1),
            0xeb => (value, 2),
            0x02 => (value.wrapping_add(count), 1),
            0x2a => (value.wrapping_sub(count), 1),
            0x32 => (value ^ count, 1),
            0x04 => (value.wrapping_add(operand(image, index)?), 1),
            0x2c => (value.wrapping_sub(operand(image, index)?), 1),
            0x34 => (value ^ operand(image, index)?, 1),
            0xfe if operand(image, index)? == 0xc0 => (value.wrapping_add(1), 1),
            0xfe => (value.wrapping_sub(1), 1),
            0xc0 => (
                rotated(
                    value,
                    operand(image, index)?,
                    operand(image, index.checked_add(1)?)?,
                ),
                2,
            ),
            _ => return None,
        };
        value = changed;
        index = index.checked_add(operands)?;
    }
    image.charge(steps.saturating_mul(PROGRAM_STEP_WORK))?;
    (index == PROGRAM_LENGTH && operand(image, PROGRAM_LENGTH)? == PROGRAM_END).then_some(value)
}

fn rotated(value: u8, direction: u8, count: u8) -> u8 {
    let count = u32::from(count & 7);
    if direction == 0xc0 {
        value.rotate_left(count)
    } else {
        value.rotate_right(count)
    }
}

pub struct Checksum {
    low: u32,
    high: u32,
}

impl Checksum {
    pub const fn started() -> Self {
        Self {
            low: CHECKSUM_START,
            high: CHECKSUM_START,
        }
    }

    pub fn with(mut self, bytes: &[u8], image: &mut WorkingImage<'_, '_>) -> Option<Self> {
        for &byte in bytes {
            self.low ^= u32::from(byte) << 8;
            self.low = (self.low >> 3) & 0x1fff_ffff;
            for _ in 0..CHECKSUM_ROUNDS {
                self.low ^= (self.high >> 8) & 0xff;
                self.low = self.low.wrapping_add(CHECKSUM_ADDEND);
                self.low ^= self.high;
                self.low = self.low.rotate_right(self.high & 31);
                std::mem::swap(&mut self.low, &mut self.high);
            }
        }
        image.charge(
            u64::try_from(bytes.len())
                .ok()?
                .saturating_mul(CHECKSUMMED_BYTE_WORK),
        )?;
        Some(self)
    }

    pub const fn value(&self) -> u32 {
        self.high
    }
}
