use crate::packed_executables::working_image::WorkingImage;

const WINDOW_BYTES: usize = 0x30;
const MOST_JUMPS_IN_A_CALL: u32 = 100_000_000;
const WINDOW_STEP_WORK: u64 = 16;
const SHORT_JUMP: u8 = 0xeb;
const ROTATES_LEFT_BY_AN_IMMEDIATE: u8 = 0xc0;
const ROTATES_RIGHT_BY_THE_COUNTER: u8 = 0xc8;

pub struct Call {
    pub decryptor: usize,
    pub data: usize,
    pub count: u32,
    pub cut: u32,
}

pub fn decrypted_in_place(image: &mut WorkingImage<'_, '_>, call: &Call) -> Option<()> {
    let mut counter = call.count.to_le_bytes()[0];
    let mut jumps_left = MOST_JUMPS_IN_A_CALL;
    for step in 0..call.count.min(call.cut) {
        let at = call.data.checked_add(usize::try_from(step).ok()?)?;
        let ran = window_run(
            image,
            call.decryptor,
            image.byte(at)?,
            counter,
            &mut jumps_left,
        )?;
        image.charge(ran.steps.saturating_mul(WINDOW_STEP_WORK))?;
        image.put(at, ran.value)?;
        counter = counter.wrapping_sub(1);
    }
    Some(())
}

struct Ran {
    value: u8,
    steps: u64,
}

fn window_run(
    image: &WorkingImage<'_, '_>,
    decryptor: usize,
    mut value: u8,
    counter: u8,
    jumps_left: &mut u32,
) -> Option<Ran> {
    let operand =
        |at: usize, after: usize| image.byte(decryptor.checked_add(at)?.checked_add(after)?);
    let mut at = 0usize;
    let mut already_run = 0u64;
    let mut steps = 0u64;
    while at < WINDOW_BYTES {
        let position = 1u64.checked_shl(u32::try_from(at).ok()?)?;
        if already_run & position != 0 {
            return None;
        }
        already_run |= position;
        steps = steps.saturating_add(1);
        let (changed, next) = match operand(at, 0)? {
            SHORT_JUMP => {
                let displacement = i8::from_le_bytes([operand(at, 1)?]);
                *jumps_left = jumps_left.checked_sub(1)?;
                (value, jump_target(at, displacement)?)
            }
            0xfe => (value.wrapping_sub(1), at.checked_add(2)?),
            0x2a => (value.wrapping_sub(counter), at.checked_add(2)?),
            0x02 => (value.wrapping_add(counter), at.checked_add(2)?),
            0x32 => (value ^ counter, at.checked_add(2)?),
            0x04 => (value.wrapping_add(operand(at, 1)?), at.checked_add(2)?),
            0x34 => (value ^ operand(at, 1)?, at.checked_add(2)?),
            0x2c => (value.wrapping_sub(operand(at, 1)?), at.checked_add(2)?),
            0xc0 => (
                rotated_by_an_immediate(value, operand(at, 1)?, operand(at, 2)?),
                at.checked_add(3)?,
            ),
            0xd2 => (
                rotated_by_the_counter(value, operand(at, 1)?, counter),
                at.checked_add(3)?,
            ),
            0x90 | 0xf8 | 0xf9 => (value, at.checked_add(1)?),
            _ => return None,
        };
        value = changed;
        at = next;
    }
    Some(Ran { value, steps })
}

fn jump_target(at: usize, displacement: i8) -> Option<usize> {
    let target = i64::try_from(at)
        .ok()?
        .checked_add(2)?
        .checked_add(i64::from(displacement))?;
    Some(usize::try_from(target).unwrap_or(WINDOW_BYTES))
}

fn rotated_by_an_immediate(value: u8, direction: u8, count: u8) -> u8 {
    let count = u32::from(count & 7);
    if direction == ROTATES_LEFT_BY_AN_IMMEDIATE {
        value.rotate_left(count)
    } else {
        value.rotate_right(count)
    }
}

fn rotated_by_the_counter(value: u8, direction: u8, counter: u8) -> u8 {
    let count = u32::from(counter & 7);
    if direction == ROTATES_RIGHT_BY_THE_COUNTER {
        value.rotate_right(count)
    } else {
        value.rotate_left(count)
    }
}
