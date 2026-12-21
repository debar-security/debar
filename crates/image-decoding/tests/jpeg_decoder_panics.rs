#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::as_conversions)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use std::io::Cursor;
use std::panic;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use debar_image_decoding::{NoFingerprint, PictureFormat, PlanesInMemory, picture_fingerprint};

fn fingerprint(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
        &mut PlanesInMemory::default(),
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

#[test]
fn a_caught_decoder_panic_reaches_no_panic_hook_and_an_uncaught_panic_still_does() {
    let reported = Arc::new(AtomicUsize::new(0));
    let reported_by_the_hook = Arc::clone(&reported);
    panic::set_hook(Box::new(move |_| {
        reported_by_the_hook.fetch_add(1, Ordering::SeqCst);
    }));

    let caught = fingerprint(&jpegs::luma_upsampled(96, 64, (2, 2)).encoded());
    let reported_after_the_caught_panic = reported.load(Ordering::SeqCst);
    let uncaught = panic::catch_unwind(|| panic!("a panic outside any decoder"));
    let reported_after_the_uncaught_panic = reported.load(Ordering::SeqCst);
    drop(panic::take_hook());

    assert_eq!(caught, Err(NoFingerprint::DecoderPanicked));
    assert!(uncaught.is_err());
    assert_eq!(
        (
            reported_after_the_caught_panic,
            reported_after_the_uncaught_panic
        ),
        (0, 1)
    );
}
