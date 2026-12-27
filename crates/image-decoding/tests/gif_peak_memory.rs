#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::alloc::System;
use std::io::Cursor;

use cap::Cap;
use debar_image_decoding::{NoFingerprint, PictureFormat, Refusal, picture_fingerprint};
use gif::{AnyExtension, Encoder, Frame};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const PICTURE_MEMORY: [u64; 5] = [
    100 * 1024,
    256 * 1024,
    1024 * 1024,
    2 * 1024 * 1024,
    8 * 1024 * 1024,
];
const LONGEST_PART: usize = 255;

fn gif_of(width: u16, height: u16, interlaced: bool, extension_bytes: usize) -> Vec<u8> {
    let indices: Vec<u8> = (0..usize::from(width).saturating_mul(usize::from(height)))
        .map(|at| (at / 97 % 3) as u8)
        .collect();
    let palette: Vec<u8> = (0..=u8::MAX).flat_map(|level| [level; 3]).collect();
    let mut out = Vec::new();
    let mut encoder = Encoder::new(&mut out, width, height, &palette).unwrap();
    if extension_bytes > 0 {
        let part = vec![7; LONGEST_PART];
        let mut parts: Vec<&[u8]> = vec![b"XMP DataXMP"];
        parts.resize(extension_bytes.div_ceil(LONGEST_PART), &part);
        encoder
            .write_raw_extension(AnyExtension(0xff), &parts)
            .unwrap();
    }
    let mut frame = Frame::from_indexed_pixels(width, height, indices, None);
    frame.interlaced = interlaced;
    encoder.write_frame(&frame).unwrap();
    drop(encoder);
    out
}

fn fingerprint_within(bytes: &[u8], memory: u64) -> Result<u64, NoFingerprint<()>> {
    let before = ALLOCATOR.allocated();
    ALLOCATOR
        .set_limit(before.saturating_add(memory as usize))
        .unwrap();
    let outcome = picture_fingerprint(
        PictureFormat::Gif,
        Cursor::new(bytes),
        bytes.len() as u64,
        Some(memory),
        |_| Ok(()),
    );
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    outcome
}

#[test]
fn a_gif_decode_allocates_no_more_than_the_memory_it_is_allowed() {
    for (width, height) in [(1, 1), (40, 30), (400, 300), (1_500, 1_200), (9_000, 40)] {
        for interlaced in [false, true] {
            for extension_bytes in [0, 3 << 20] {
                let bytes = gif_of(width, height, interlaced, extension_bytes);
                for memory in PICTURE_MEMORY {
                    let outcome = fingerprint_within(&bytes, memory);
                    assert!(
                        outcome.is_ok()
                            || outcome == Err(NoFingerprint::Refused(Refusal::MemoryLimit)),
                        "{width} x {height}: {outcome:?}"
                    );
                }
                assert!(fingerprint_within(&bytes, 8 << 20).is_ok());
            }
        }
    }
}
