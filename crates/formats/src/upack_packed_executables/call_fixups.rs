use crate::upack_packed_executables::entry_walk::Walked;
use crate::upack_packed_executables::locations::{UpackImage, widened};

const CALL: u8 = 0xe8;
const JUMP: u8 = 0xe9;
const OPERAND_BYTES: u32 = 4;

pub fn calls_restored(image: &mut UpackImage<'_, '_>, walked: &Walked) -> Option<()> {
    let marker = image.byte(walked.marker_at)?;
    let mut calls = walked.calls;
    let mut scanned: u32 = 0;
    while calls > 0 {
        image.charge(1)?;
        let at = walked.out.wrapping_add(widened(scanned));
        if !matches!(image.byte(at)?, CALL | JUMP) {
            scanned = scanned.wrapping_add(1);
            continue;
        }
        let operand_at = at.wrapping_add(1);
        scanned = scanned.wrapping_add(1);
        let operand = image.word(operand_at)?;
        let [first_byte, high, middle, low] = operand.to_le_bytes();
        if first_byte != marker {
            continue;
        }
        let target = u32::from_be_bytes([0, high, middle, low]);
        image.put_word(
            operand_at,
            target.wrapping_sub(scanned).wrapping_sub(OPERAND_BYTES),
        )?;
        scanned = scanned.wrapping_add(OPERAND_BYTES);
        calls = calls.wrapping_sub(1);
    }
    Some(())
}
