#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{DecoderMemory, Decoding, Lzfse, Object};
use debar_matching::WorkMeter;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const LARGEST_OUTPUT: usize = 1 << 20;
const HISTORY_ALLOWED: u64 = 1 << 20;

struct Run {
    output: Vec<u8>,
    ending: Decoding,
    taken: u64,
}

#[expect(clippy::unwrap_used)]
fn decoded(stream: &[u8], bare_lzvn: bool, room: usize) -> Run {
    let compressed = Object::held(stream.to_vec(), WorkMeter::unlimited());
    let memory = DecoderMemory::of_its_own(HISTORY_ALLOWED);
    let mut decoder = if bare_lzvn {
        Lzfse::bare_lzvn(compressed, &memory)
    } else {
        Lzfse::new(compressed, &memory)
    }
    .unwrap();
    let mut output = vec![0u8; LARGEST_OUTPUT];
    let mut written = 0usize;
    loop {
        let end = written.saturating_add(room).min(LARGEST_OUTPUT);
        let piece = output.get_mut(written..end).unwrap_or_default();
        let given = piece.len();
        let filled = decoder.fill(piece).unwrap();
        assert!(filled.written <= given, "wrote past the room it was given");
        written = written.saturating_add(filled.written);
        if filled.decoding == Decoding::Going {
            assert_eq!(filled.written, given, "stopped with room left");
        }
        if filled.decoding != Decoding::Going || written == LARGEST_OUTPUT {
            output.truncate(written);
            return Run {
                output,
                ending: filled.decoding,
                taken: decoder.bytes_taken(),
            };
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
    let bare_lzvn = feeding >= 0x80;
    let whole = decoded(stream, bare_lzvn, LARGEST_OUTPUT);
    let room = usize::from(feeding & 0x7f)
        .saturating_mul(97)
        .saturating_add(1);
    let pieces = decoded(stream, bare_lzvn, room);
    assert!(
        whole.output == pieces.output,
        "decoding with room {room} gave different bytes"
    );
    if whole.output.len() < LARGEST_OUTPUT {
        assert!(
            whole.ending == pieces.ending && whole.taken == pieces.taken,
            "decoding with room {room} ended differently"
        );
    }
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
