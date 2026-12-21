use crate::packed_executables::working_image::WorkingImage;
use crate::upx_packed_executables::pack_header::CallFilter;

const CALL: u8 = 0xe8;
const JUMP: u8 = 0xe9;
const TWO_BYTE_OPCODE: u8 = 0x0f;
const CONDITIONAL_JUMPS: std::ops::RangeInclusive<u8> = 0x80..=0x8f;
const OPERAND_BYTES: usize = 4;
const LEAST_BYTES_AFTER_AN_OPCODE: usize = 5;

pub enum CallsRestored {
    Restored,
    UnknownFilter,
    OutsideTheDecodedData,
    WorkRanOut,
}

pub struct FilteredCode {
    pub start: usize,
    pub length: usize,
    pub address_added: u32,
}

pub fn calls_restored(
    filter: CallFilter,
    code: &FilteredCode,
    decoded_length: usize,
    image: &mut WorkingImage<'_, '_>,
) -> CallsRestored {
    let (mark, conditional_jumps_too) = match filter {
        CallFilter::None => return CallsRestored::Restored,
        CallFilter::Unknown => return CallsRestored::UnknownFilter,
        CallFilter::CallsAndJumps { mark } => (mark, false),
        CallFilter::CallsJumpsAndConditionalJumps { mark } => (mark, true),
    };
    let within = code
        .start
        .checked_add(code.length)
        .is_some_and(|end| end <= decoded_length);
    if !within {
        return CallsRestored::OutsideTheDecodedData;
    }
    let last_opcode_before = code.length.saturating_sub(LEAST_BYTES_AFTER_AN_OPCODE);
    let mut after_the_last_restored = 0usize;
    let restored =
        image.rewritten_in_steps(code.start, code.length, last_opcode_before, |region, at| {
            let names_a_target =
                opcode_names_a_target(region, at, after_the_last_restored, conditional_jumps_too);
            let marked = region.get(at.saturating_add(1)) == Some(&mark);
            if !(names_a_target && marked) {
                return at.saturating_add(1);
            }
            let operand_at = at.saturating_add(1);
            restore_operand(region, operand_at, mark, code.address_added);
            after_the_last_restored = operand_at.saturating_add(OPERAND_BYTES);
            after_the_last_restored
        });
    match restored {
        Some(()) => CallsRestored::Restored,
        None if image.work_ran_out() => CallsRestored::WorkRanOut,
        None => CallsRestored::OutsideTheDecodedData,
    }
}

fn opcode_names_a_target(
    region: &[u8],
    at: usize,
    after_the_last_restored: usize,
    conditional_jumps_too: bool,
) -> bool {
    let before = at
        .checked_sub(1)
        .and_then(|before| region.get(before))
        .copied();
    match region.get(at).copied() {
        Some(CALL | JUMP) => true,
        Some(opcode) => {
            conditional_jumps_too
                && at != after_the_last_restored
                && before == Some(TWO_BYTE_OPCODE)
                && CONDITIONAL_JUMPS.contains(&opcode)
        }
        None => false,
    }
}

fn restore_operand(region: &mut [u8], operand_at: usize, mark: u8, address_added: u32) {
    let Some(operand) = operand_at
        .checked_add(OPERAND_BYTES)
        .and_then(|end| region.get_mut(operand_at..end))
    else {
        return;
    };
    let Ok(stored) = <[u8; OPERAND_BYTES]>::try_from(&*operand) else {
        return;
    };
    let position = u32::try_from(operand_at).unwrap_or(u32::MAX);
    let target = u32::from_be_bytes(stored)
        .wrapping_sub(position)
        .wrapping_sub(address_added)
        .wrapping_sub(u32::from(mark) << 24);
    operand.copy_from_slice(&target.to_le_bytes());
}
