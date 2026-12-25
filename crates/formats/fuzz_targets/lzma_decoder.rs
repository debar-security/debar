#![forbid(unsafe_code)]
#![no_main]

use debar_matching::WorkMeter;
use std::alloc::System;

use cap::Cap;
use debar_formats::{DecoderMemory, LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const LARGEST_HISTORY: u64 = 1 << 20;
const LARGEST_OUTPUT: usize = 4 << 20;
const SETTINGS_BYTES: usize = 6;

struct Run {
    output: Vec<u8>,
    stop: LzmaStop,
}

#[expect(clippy::unwrap_used)]
fn decoded(properties: LzmaProperties, stream: &[u8], piece: usize, room: usize) -> Option<Run> {
    let bounds = LzmaBounds {
        most_output: u64::try_from(LARGEST_OUTPUT).unwrap_or(u64::MAX),
        history: DecoderMemory::of_its_own(LARGEST_HISTORY),
    };
    let mut decoder = LzmaDecoder::new(properties, bounds, WorkMeter::unlimited()).ok()?;
    let mut output = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0usize;
    loop {
        let end = fed.saturating_add(piece).min(stream.len());
        held.extend_from_slice(stream.get(fed..end).unwrap_or_default());
        fed = end;
        let left = LARGEST_OUTPUT.saturating_sub(output.len()).min(room);
        let before = output.len();
        let step = decoder.decode(&held, &mut output, left).unwrap();
        assert!(
            output.len().saturating_sub(before) <= left,
            "the decoder wrote past the room it was given"
        );
        assert!(
            step.consumed <= held.len(),
            "consumed more than it was given"
        );
        held.drain(..step.consumed);
        let more_input = fed < stream.len();
        let more_room = output.len() < LARGEST_OUTPUT;
        match step.stop {
            LzmaStop::InputShort if more_input => {}
            LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch if more_room => {}
            ended => {
                return Some(Run {
                    output,
                    stop: ended,
                });
            }
        }
    }
}

fn fuzzed(input: &[u8]) {
    let Some((settings, stream)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [lc_lp_pb, d0, d1, d2, d3, feeding] = *settings;
    let Some(properties) = LzmaProperties::read(lc_lp_pb, u32::from_le_bytes([d0, d1, d2, d3]))
    else {
        return;
    };
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .unwrap_or_default();
    let whole = decoded(properties, stream, stream.len().max(1), usize::MAX);
    let piece = usize::from(feeding % 32).saturating_add(1);
    let room = usize::from(feeding).saturating_mul(97).saturating_add(1);
    let pieces = decoded(properties, stream, piece, room);
    if let (Some(whole), Some(pieces)) = (whole, pieces) {
        assert!(
            whole.output == pieces.output && whole.stop == pieces.stop,
            "decoding in pieces of {piece} with room {room} gave a different result"
        );
    }
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
