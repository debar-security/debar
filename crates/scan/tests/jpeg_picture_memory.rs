#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use debar_formats::{
    Object, PictureFingerprint, PictureFormat, WhyNoFingerprint, fingerprint_picture,
};
use debar_matching::WorkMeter;
use debar_scan::DEFAULT_LARGEST_PICTURE;

const WORK_FOR_READING_THE_HEADERS: u64 = 1_000_000;

fn fingerprinted_within_the_default(width: u16, height: u16) -> Result<PictureFingerprint, String> {
    let picture = jpegs::four_components(width, height, Some(0)).headers_only();
    let object = Object::held(picture, WorkMeter::allowing(WORK_FOR_READING_THE_HEADERS));
    fingerprint_picture(&object, PictureFormat::Jpeg, Some(DEFAULT_LARGEST_PICTURE))
        .map_err(|stopped| format!("{stopped:?}"))
}

#[test]
fn a_four_component_jpeg_at_the_largest_picture_fingerprinted_fits_the_default_picture_memory() {
    for (width, height) in [(13_377, 13_377), (65_535, 2_730), (2_730, 65_535)] {
        let outcome = fingerprinted_within_the_default(width, height);
        assert!(
            outcome.is_err(),
            "{width} x {height} was not admitted to be charged: {outcome:?}"
        );
    }
}

#[test]
fn a_four_component_jpeg_past_the_largest_picture_fingerprinted_is_refused_before_its_memory() {
    assert_eq!(
        fingerprinted_within_the_default(13_378, 13_378),
        Ok(PictureFingerprint::NotMade(
            WhyNoFingerprint::BeyondTheReferenceBound
        ))
    );
}

#[test]
fn a_four_component_jpeg_at_the_largest_picture_fingerprinted_is_refused_by_a_smaller_picture_memory()
 {
    let picture = jpegs::four_components(13_377, 13_377, Some(0)).headers_only();
    let object = Object::held(picture, WorkMeter::allowing(WORK_FOR_READING_THE_HEADERS));
    assert_eq!(
        fingerprint_picture(&object, PictureFormat::Jpeg, Some(1 << 30)).unwrap(),
        PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit)
    );
}
