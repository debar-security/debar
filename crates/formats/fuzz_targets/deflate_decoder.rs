#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{DeflateDecoder, DeflateStop};
use debar_matching::WorkMeter;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const LARGEST_OUTPUT: usize = 4 << 20;

struct Run {
    output: Vec<u8>,
    stop: DeflateStop,
}

fn decoded(stream: &[u8], piece: usize, room: usize) -> Run {
    let mut decoder = DeflateDecoder::zlib(WorkMeter::unlimited());
    let mut output = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0usize;
    loop {
        let end = fed.saturating_add(piece).min(stream.len());
        held.extend_from_slice(stream.get(fed..end).unwrap_or_default());
        fed = end;
        let left = LARGEST_OUTPUT.saturating_sub(output.len()).min(room);
        let before = output.len();
        let step = decoder.decode(&held, &mut output, left);
        assert!(
            output.len().saturating_sub(before) <= left,
            "the decoder wrote past the room it was given"
        );
        assert!(step.used <= held.len(), "used more than it was given");
        held.drain(..step.used);
        let more_input = fed < stream.len();
        let more_room = output.len() < LARGEST_OUTPUT;
        match step.stop {
            DeflateStop::InputShort if more_input => {}
            DeflateStop::OutputFull if more_room => {}
            ended => {
                return Run {
                    output,
                    stop: ended,
                };
            }
        }
    }
}

fn fuzzed(input: &[u8]) {
    let Some((&feeding, stream)) = input.split_first() else {
        return;
    };
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .unwrap_or_default();
    let whole = decoded(stream, stream.len().max(1), usize::MAX);
    let piece = usize::from(feeding % 32).saturating_add(1);
    let room = usize::from(feeding).saturating_mul(97).saturating_add(1);
    let pieces = decoded(stream, piece, room);
    assert!(
        whole.output == pieces.output && whole.stop == pieces.stop,
        "decoding in pieces of {piece} with room {room} gave a different result"
    );
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
