use debar_platform::input::InputError;

use crate::decoding_tally::DecodingTally;

pub const CALL_BYTE: u8 = 0xe8;
const UNTRANSLATED_FRAME_TAIL: usize = 10;
const CALL_BYTES: usize = 5;
const OPERAND_BYTES: usize = 4;
const FRAMES_TRANSLATED: u64 = 32_768;

pub fn calls_translated_back(
    frame: &mut [u8],
    frame_number: u64,
    frame_start: u64,
    translation_size: u32,
    tally: &mut DecodingTally,
) -> Result<(), InputError> {
    each_operand(
        frame,
        frame_number,
        frame_start,
        translation_size,
        tally,
        relative_to,
    )
}

pub const fn translation_can_be_undone(translation_size: u32) -> bool {
    i32::from_ne_bytes(translation_size.to_ne_bytes()) >= 0
}

pub fn calls_translated_forth(
    frame: &mut [u8],
    frame_number: u64,
    frame_start: u64,
    translation_size: u32,
    tally: &mut DecodingTally,
) -> Result<(), InputError> {
    each_operand(
        frame,
        frame_number,
        frame_start,
        translation_size,
        tally,
        target_of,
    )
}

const fn relative_to(position: i32, target: i32, size: i32) -> Option<i32> {
    if target < position.wrapping_neg() || target >= size {
        return None;
    }
    Some(if target >= 0 {
        target.wrapping_sub(position)
    } else {
        target.wrapping_add(size)
    })
}

const fn target_of(position: i32, relative: i32, size: i32) -> Option<i32> {
    if relative < position.wrapping_neg() || relative >= size {
        return None;
    }
    Some(if relative < size.wrapping_sub(position) {
        relative.wrapping_add(position)
    } else {
        relative.wrapping_sub(size)
    })
}

fn each_operand(
    frame: &mut [u8],
    frame_number: u64,
    frame_start: u64,
    translation_size: u32,
    tally: &mut DecodingTally,
    changed: impl Fn(i32, i32, i32) -> Option<i32>,
) -> Result<(), InputError> {
    let size = i32::from_ne_bytes(translation_size.to_ne_bytes());
    if size == 0 || frame_number >= FRAMES_TRANSLATED || frame.len() <= UNTRANSLATED_FRAME_TAIL {
        return Ok(());
    }
    let frame_start = i32::try_from(frame_start).unwrap_or(i32::MAX);
    let searched = frame.len().saturating_sub(UNTRANSLATED_FRAME_TAIL);
    let mut at = 0usize;
    let mut calls = 0u64;
    while at < searched {
        if frame.get(at).copied() != Some(CALL_BYTE) {
            at = at.saturating_add(1);
            continue;
        }
        calls = calls.saturating_add(1);
        let position = frame_start.wrapping_add(i32::try_from(at).unwrap_or(i32::MAX));
        let operand_at = at.saturating_add(1);
        if let Some(operand) = frame.get_mut(operand_at..operand_at.saturating_add(OPERAND_BYTES)) {
            let mut bytes = [0u8; OPERAND_BYTES];
            bytes.copy_from_slice(operand);
            if let Some(changed) = changed(position, i32::from_le_bytes(bytes), size) {
                operand.copy_from_slice(&changed.to_le_bytes());
            }
        }
        at = at.saturating_add(CALL_BYTES);
    }
    tally.calls_translated(calls, u64::try_from(searched).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use debar_matching::{Codec, WorkMeter};

    use super::{CALL_BYTE, calls_translated_back, calls_translated_forth};
    use crate::decoding_tally::DecodingTally;

    const SIZE: u32 = 0x0010_0000;

    fn translated(frame: &mut [u8], frame_number: u64) {
        let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Lzx);
        calls_translated_back(frame, frame_number, 0, SIZE, &mut tally).unwrap();
    }

    fn a_call_at_100() -> Vec<u8> {
        let mut frame = vec![0u8; 32_768];
        frame[100] = CALL_BYTE;
        frame[101..105].copy_from_slice(&0x1000i32.to_le_bytes());
        frame
    }

    #[test]
    fn the_calls_translated_and_the_bytes_searched_for_them_are_tallied() {
        let mut frame = a_call_at_100();
        frame.truncate(1_000);
        frame[200] = CALL_BYTE;
        let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Lzx);
        calls_translated_back(&mut frame, 0, 0, SIZE, &mut tally).unwrap();
        let tallied = tally.uncharged();
        assert_eq!(
            (tallied.calls_translated, tallied.bytes_searched_for_calls),
            (2, 990)
        );
    }

    #[test]
    fn calls_in_the_first_32768_frames_are_translated() {
        let mut frame = a_call_at_100();
        translated(&mut frame, 32_767);
        assert_eq!(frame[101..105], (0x1000i32 - 100).to_le_bytes());
    }

    #[test]
    fn calls_in_frames_from_the_32768th_on_are_left_as_they_are() {
        let mut frame = a_call_at_100();
        translated(&mut frame, 32_768);
        assert_eq!(frame, a_call_at_100());
    }

    #[test]
    fn calls_translated_forth_are_those_that_were_translated_back() {
        const POSITION: i32 = 65_536;
        let size = i32::try_from(SIZE).unwrap();
        let edges = [
            -POSITION - 1_000,
            -POSITION,
            0,
            size - POSITION,
            size,
            size * 2,
        ];
        let operands = edges
            .into_iter()
            .flat_map(|edge| edge - 700..edge + 700)
            .chain([i32::MIN, i32::MAX]);
        for operands in operands.collect::<Vec<_>>().chunks(6_000) {
            let mut frame: Vec<u8> = operands
                .iter()
                .flat_map(|operand| std::iter::once(CALL_BYTE).chain(operand.to_le_bytes()))
                .collect();
            frame.resize(32_768, 0);
            let before = frame.clone();
            let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Lzx);
            calls_translated_back(&mut frame, 2, 65_536, SIZE, &mut tally).unwrap();
            assert_ne!(frame, before);
            calls_translated_forth(&mut frame, 2, 65_536, SIZE, &mut tally).unwrap();
            assert_eq!(frame, before);
        }
    }
}
