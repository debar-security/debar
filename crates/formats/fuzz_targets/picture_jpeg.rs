#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::panic::PanicHookInfo;
use std::sync::Once;

use cap::Cap;
use debar_formats::{Object, PictureFormat, PicturePlanePagesInMemory, fingerprint_picture};
use debar_matching::WorkMeter;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static DECODER_PANICS_ARE_CAUGHT: Once = Once::new();

const PICTURE_MEMORY: u64 = 4 << 20;
const OUTSIDE_THE_PICTURE_BYTES: usize = 4 << 20;
const WORK_ALLOWED: u64 = 50_000_000;
const MARK: &[u8] = &[0xff, 0xd8, 0xff];
const DECODER_SOURCES: [&str; 2] = ["/zune-jpeg-", "/zune-core-"];

fn fuzzed(input: &[u8]) {
    DECODER_PANICS_ARE_CAUGHT.call_once(silence_only_decoder_panics);
    let mut bytes = MARK.to_vec();
    bytes.extend_from_slice(input);
    let held = bytes.len();
    let room = usize::try_from(PICTURE_MEMORY)
        .unwrap_or(usize::MAX)
        .saturating_add(OUTSIDE_THE_PICTURE_BYTES)
        .saturating_add(held);
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(room))
        .unwrap_or_default();
    let work = WorkMeter::allowing(WORK_ALLOWED);
    let object = Object::held(bytes, work.clone());
    let _ = fingerprint_picture(
        &object,
        PictureFormat::Jpeg,
        Some(PICTURE_MEMORY),
        &PicturePlanePagesInMemory::default(),
    );
    assert!(
        work.spent() <= WORK_ALLOWED.saturating_add(1),
        "the meter's total spent passed the work allowed: this checks the meter's total, not that a refused payment kept the decoder from running"
    );
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

fn silence_only_decoder_panics() {
    let reports_a_finding = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if !raised_in_the_decoder(panic) {
            reports_a_finding(panic);
        }
    }));
}

fn raised_in_the_decoder(panic: &PanicHookInfo<'_>) -> bool {
    panic.location().is_some_and(|location| {
        DECODER_SOURCES
            .iter()
            .any(|source| location.file().contains(source))
    })
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
