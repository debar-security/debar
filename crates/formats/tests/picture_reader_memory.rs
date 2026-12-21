#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../../acceptance/tests/builders/bmps.rs"]
mod bmps;
#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use debar_formats::{
    Object, PictureFingerprint, PictureFormat, PicturePlanePagesInMemory, WhyNoFingerprint,
    fingerprint_picture,
};
use debar_matching::WorkMeter;

const OBJECT_READER_BYTES: u64 = 64 * 1024;
const WORK_ALLOWED: u64 = 100_000_000;

fn fingerprinted_within(picture: &[u8], format: PictureFormat, memory: u64) -> PictureFingerprint {
    let object = Object::held(picture.to_vec(), WorkMeter::allowing(WORK_ALLOWED));
    fingerprint_picture(
        &object,
        format,
        Some(memory),
        &PicturePlanePagesInMemory::default(),
    )
    .unwrap()
}

#[test]
fn the_object_readers_buffer_counts_against_the_picture_memory() {
    let picture = bmps::true_colour(bmps::INFO_HEADER, 7, 5, 24).encoded();
    assert_eq!(
        fingerprinted_within(&picture, PictureFormat::Bmp, OBJECT_READER_BYTES),
        PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit)
    );
    assert!(matches!(
        fingerprinted_within(&picture, PictureFormat::Bmp, 2 * OBJECT_READER_BYTES),
        PictureFingerprint::Made(_)
    ));
}
