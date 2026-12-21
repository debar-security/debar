#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use debar_formats::{
    ModuleError, Object, PictureFingerprint, PictureFormat, PicturePlanePagesInMemory,
    WhyNoFingerprint, fingerprint_picture,
};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use debar_scan::DEFAULT_LARGEST_PICTURE;

const WORK_FOR_READING_A_BYTE: u64 = 4;
const WORK_FOR_READING_THE_HEADERS: u64 = 1_000_000;
const SMALLER_PICTURE_MEMORY: u64 = 1 << 30;
const SQUARE_SIDE_AT_THE_BOUND: u16 = 13_377;
const ENCODED_LENGTH_WITHIN_THE_DEFAULT: usize = 40 << 20;
const ENCODED_LENGTH_PAST_THE_DEFAULT: usize = 70 << 20;

enum Admission {
    Admitted,
    RefusedForMemory,
}

fn progressive_four_component_jpeg_of_a_sampling_held_whole(
    width: u16,
    height: u16,
    encoded_length: usize,
) -> Vec<u8> {
    let mut jpeg = jpegs::four_components(width, height, Some(0)).progressive(0);
    jpeg.components[3] = jpegs::Component {
        horizontal: 2,
        vertical: 2,
    };
    let mut picture = jpeg.headers_only();
    picture.resize(encoded_length.max(picture.len()), 0);
    picture
}

fn fingerprinted(picture: &[u8], memory: u64) -> Result<PictureFingerprint, ModuleError> {
    let length = u64::try_from(picture.len()).unwrap();
    let allowance = WORK_FOR_READING_THE_HEADERS + length * WORK_FOR_READING_A_BYTE;
    let object = Object::held(picture.to_vec(), WorkMeter::allowing(allowance));
    fingerprint_picture(
        &object,
        PictureFormat::Jpeg,
        Some(memory),
        &PicturePlanePagesInMemory::default(),
    )
}

fn admission_within_the_default(picture: &[u8]) -> Admission {
    assert!(
        matches!(
            fingerprinted(picture, SMALLER_PICTURE_MEMORY),
            Ok(PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit))
        ),
        "the headers are read and the memory check runs before any payment"
    );
    match fingerprinted(picture, DEFAULT_LARGEST_PICTURE) {
        Err(ModuleError::Input(InputError::WorkSpent)) => Admission::Admitted,
        Ok(PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit)) => {
            Admission::RefusedForMemory
        }
        other => panic!("neither admitted nor refused for memory: {other:?}"),
    }
}

#[test]
fn the_largest_jpeg_need_at_the_largest_picture_fingerprinted_fits_the_default_picture_memory() {
    for (width, height) in [
        (SQUARE_SIDE_AT_THE_BOUND, SQUARE_SIDE_AT_THE_BOUND),
        (65_535, 2_730),
        (2_730, 65_535),
    ] {
        assert!(
            matches!(
                admission_within_the_default(
                    &progressive_four_component_jpeg_of_a_sampling_held_whole(width, height, 0)
                ),
                Admission::Admitted
            ),
            "{width} x {height}"
        );
    }
}

#[test]
fn the_held_encoded_picture_counts_against_the_default_picture_memory() {
    let side = SQUARE_SIDE_AT_THE_BOUND;
    assert!(matches!(
        admission_within_the_default(&progressive_four_component_jpeg_of_a_sampling_held_whole(
            side,
            side,
            ENCODED_LENGTH_WITHIN_THE_DEFAULT
        )),
        Admission::Admitted
    ));
    assert!(matches!(
        admission_within_the_default(&progressive_four_component_jpeg_of_a_sampling_held_whole(
            side,
            side,
            ENCODED_LENGTH_PAST_THE_DEFAULT
        )),
        Admission::RefusedForMemory
    ));
}

#[test]
fn a_jpeg_past_the_largest_picture_fingerprinted_is_refused_before_its_memory() {
    let side = SQUARE_SIDE_AT_THE_BOUND + 1;
    assert!(matches!(
        fingerprinted(
            &progressive_four_component_jpeg_of_a_sampling_held_whole(side, side, 0),
            DEFAULT_LARGEST_PICTURE
        ),
        Ok(PictureFingerprint::NotMade(
            WhyNoFingerprint::BeyondTheReferenceBound
        ))
    ));
}
