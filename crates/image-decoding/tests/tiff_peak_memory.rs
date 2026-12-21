#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;
#[path = "../../../acceptance/tests/builders/tiffs.rs"]
mod tiffs;

use std::alloc::System;
use std::io::Cursor;

use cap::Cap;
use debar_image_decoding::{
    NoFingerprint, PictureFormat, PlanesInMemory, Refusal, picture_fingerprint,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const PICTURE_MEMORY: [u64; 3] = [256 * 1024, 1024 * 1024, 8 * 1024 * 1024];

fn pictures() -> Vec<(String, Vec<u8>)> {
    let mut pictures: Vec<(String, Vec<u8>)> = tiffs::tiff_fixtures()
        .into_iter()
        .map(|(name, bytes)| (name.to_string(), bytes))
        .collect();
    pictures.extend([
        (
            "tall tiff of many strips".to_string(),
            tiffs::tall_tiff(false),
        ),
        ("tall tiff in one strip".to_string(), tiffs::tall_tiff(true)),
        (
            "tiff declaring a large picture".to_string(),
            tiffs::tiff_declaring_a_large_picture(),
        ),
        (
            "tiff of one jpeg strip".to_string(),
            tiffs::tiff_of_one_jpeg_strip(1_024),
        ),
        (
            "tiff of a long value list".to_string(),
            tiffs::tiff_of_a_long_value_list(1_000_000),
        ),
    ]);
    pictures
}

fn fingerprint_within(bytes: &[u8], memory: u64) -> Result<u64, NoFingerprint<()>> {
    let before = ALLOCATOR.allocated();
    ALLOCATOR
        .set_limit(before.saturating_add(memory as usize))
        .unwrap();
    let outcome = picture_fingerprint(
        PictureFormat::Tiff,
        Cursor::new(bytes),
        bytes.len() as u64,
        Some(memory),
        |_| Ok(()),
        &mut PlanesInMemory::default(),
    );
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    outcome
}

#[test]
fn a_tiff_decode_allocates_no_more_than_the_memory_it_is_allowed() {
    for (_, bytes) in pictures() {
        for memory in PICTURE_MEMORY {
            let _outcome = fingerprint_within(&bytes, memory);
        }
    }
    assert!(fingerprint_within(&tiffs::tall_tiff(false), PICTURE_MEMORY[1]).is_ok());
    assert_eq!(
        fingerprint_within(&tiffs::tall_tiff(true), PICTURE_MEMORY[1]),
        Err(NoFingerprint::Refused(Refusal::MemoryLimit))
    );
}

fn one_strip_jpeg_tiff(strip: Vec<u8>) -> Vec<u8> {
    tiffs::grey8(16, 16)
        .compressed(tiffs::JPEG)
        .with_chunk_data(vec![strip])
        .encoded()
}

#[test]
fn a_jpeg_chunk_of_many_frame_marks_is_bounded_within_memory_picture() {
    let frame_mark = [0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01];
    let tiff = one_strip_jpeg_tiff(frame_mark.repeat(262_145));
    let _outcome = fingerprint_within(&tiff, 10 << 20);
}

#[test]
fn a_jpeg_chunk_and_the_decoders_copy_of_it_are_held_within_memory_picture() {
    let tiff = one_strip_jpeg_tiff(vec![0; (4 << 20) + 1]);
    assert_eq!(
        fingerprint_within(&tiff, 6 << 20),
        Err(NoFingerprint::Refused(Refusal::MemoryLimit))
    );
}
