#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::as_conversions)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use std::io::Cursor;

use debar_image_decoding::{NoFingerprint, PictureFormat, picture_fingerprint};

fn fingerprint(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
    )
}

#[test]
fn a_luma_component_sampled_below_two_by_two_chroma_panics_the_decoder_and_is_caught() {
    for picture in [
        jpegs::luma_upsampled(96, 64, (2, 2)).encoded(),
        jpegs::luma_upsampled(37, 23, (2, 2)).encoded(),
    ] {
        assert_eq!(fingerprint(&picture), Err(NoFingerprint::DecoderPanicked));
    }
}

#[test]
fn a_luma_component_sampled_below_chroma_on_one_axis_is_fingerprinted() {
    for picture in [
        jpegs::luma_upsampled(96, 64, (2, 1)).encoded(),
        jpegs::luma_upsampled(96, 64, (1, 2)).encoded(),
    ] {
        assert!(fingerprint(&picture).is_ok());
    }
}
