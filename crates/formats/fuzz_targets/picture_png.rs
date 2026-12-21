#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{Object, PictureFormat, PicturePlanePagesInMemory, fingerprint_picture};
use debar_matching::WorkMeter;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const PICTURE_MEMORY: u64 = 4 << 20;
const OUTSIDE_THE_PICTURE_BYTES: usize = 4 << 20;
const WORK_ALLOWED: u64 = 50_000_000;
const MARK: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

fn fuzzed(input: &[u8]) {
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
        PictureFormat::Png,
        Some(PICTURE_MEMORY),
        &PicturePlanePagesInMemory::default(),
    );
    assert!(
        work.spent() <= WORK_ALLOWED.saturating_add(1),
        "the picture was decoded past the work it was allowed"
    );
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
