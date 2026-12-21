#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::io::{Cursor, Write};

use cap::Cap;
use debar_formats::{
    ModuleError, Object, PictureFingerprint, PictureFormat, PicturePlanePagesInMemory,
    WhyNoFingerprint, fingerprint_picture,
};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use image::{ImageError, ImageFormat, ImageReader, Limits, RgbImage};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const PICTURE_MEMORY: u64 = 4 << 20;
const REFERENCE_DECODER_MEMORY: u64 = 16 << 20;
const OUTSIDE_THE_PICTURE_BYTES: usize = 48 << 20;
const WORK_ALLOWED: u64 = 50_000_000;
const MARK: &[u8] = b"BM";
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const RGB_COLOUR_TYPE: u8 = 2;
const EIGHT_BITS: u8 = 8;
const SIDE_PAST_THE_BOUND: &str = "Image too large";
const EMPTY_PICTURE: &str = "Image dimensions";

enum ReferenceOutcome {
    Picture(RgbImage),
    NoPicture(WhyNoFingerprint),
    OverItsMemory,
}

fn fuzzed(input: &[u8]) {
    let mut bytes = MARK.to_vec();
    bytes.extend_from_slice(input);
    let room = usize::try_from(PICTURE_MEMORY.saturating_add(REFERENCE_DECODER_MEMORY))
        .unwrap_or(usize::MAX)
        .saturating_add(OUTSIDE_THE_PICTURE_BYTES)
        .saturating_add(bytes.len().saturating_mul(2));
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(room))
        .unwrap_or_default();
    let reference = reference_outcome(&bytes);
    let work = WorkMeter::allowing(WORK_ALLOWED);
    let object = Object::held(bytes, work.clone());
    let debar = fingerprint_picture(
        &object,
        PictureFormat::Bmp,
        Some(PICTURE_MEMORY),
        &PicturePlanePagesInMemory::default(),
    );
    assert!(
        work.spent() <= WORK_ALLOWED.saturating_add(1),
        "the meter's total spent passed the work allowed"
    );
    match (debar, reference) {
        (
            Err(ModuleError::Input(InputError::WorkSpent))
            | Ok(PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit)),
            _,
        )
        | (_, ReferenceOutcome::OverItsMemory) => {}
        (Err(error), _) => {
            report_a_difference(&format!("Debar failed with {error:?}, not the scan time"));
        }
        (Ok(PictureFingerprint::Made(fingerprint)), ReferenceOutcome::Picture(picture)) => {
            assert_eq!(
                fingerprint,
                fingerprint_of_the_reference_picture(&picture),
                "Debar's picture differs from the reference decoder's"
            );
        }
        (Ok(PictureFingerprint::NotMade(why)), ReferenceOutcome::NoPicture(cause)) => {
            assert_eq!(why, cause, "Debar refused the BMP for another cause");
        }
        (Ok(outcome), ReferenceOutcome::Picture(_) | ReferenceOutcome::NoPicture(_)) => {
            report_a_difference(&format!(
                "Debar's outcome {outcome:?} differs from the reference decoder's"
            ));
        }
    }
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

#[expect(clippy::panic)]
fn report_a_difference(difference: &str) {
    panic!("{difference}");
}

fn reference_outcome(bytes: &[u8]) -> ReferenceOutcome {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Bmp);
    let mut limits = Limits::default();
    limits.max_alloc = Some(REFERENCE_DECODER_MEMORY);
    reader.limits(limits);
    match reader.decode() {
        Ok(picture) => ReferenceOutcome::Picture(picture.to_rgb8()),
        Err(ImageError::Limits(_)) => ReferenceOutcome::OverItsMemory,
        Err(error) => ReferenceOutcome::NoPicture(cause_of(&error)),
    }
}

fn cause_of(error: &ImageError) -> WhyNoFingerprint {
    let message = error.to_string();
    if message.contains(SIDE_PAST_THE_BOUND) {
        WhyNoFingerprint::BeyondTheReferenceBound
    } else if matches!(error, ImageError::Unsupported(_)) && !message.contains(EMPTY_PICTURE) {
        WhyNoFingerprint::VariantNotRead
    } else {
        WhyNoFingerprint::Damaged
    }
}

fn fingerprint_of_the_reference_picture(picture: &RgbImage) -> u64 {
    let png = png_of(picture);
    let object = Object::held(png, WorkMeter::allowing(u64::MAX));
    match fingerprint_picture(
        &object,
        PictureFormat::Png,
        None,
        &PicturePlanePagesInMemory::default(),
    ) {
        Ok(PictureFingerprint::Made(fingerprint)) => fingerprint,
        other => unreachable_outcome(&other),
    }
}

#[expect(clippy::panic)]
fn unreachable_outcome<T: std::fmt::Debug>(outcome: &T) -> u64 {
    panic!("the reference picture written as a PNG was not fingerprinted: {outcome:?}")
}

fn png_of(picture: &RgbImage) -> Vec<u8> {
    let width = picture.width();
    let mut rows = Vec::new();
    for row in picture.as_raw().chunks(
        usize::try_from(width)
            .unwrap_or(usize::MAX)
            .saturating_mul(3)
            .max(1),
    ) {
        rows.push(0);
        rows.extend_from_slice(row);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    let compressed = encoder
        .write_all(&rows)
        .and_then(|()| encoder.finish())
        .unwrap_or_default();
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&picture.height().to_be_bytes());
    header.extend_from_slice(&[EIGHT_BITS, RGB_COLOUR_TYPE, 0, 0, 0]);
    let mut png = PNG_SIGNATURE.to_vec();
    for (kind, data) in [
        (*b"IHDR", header),
        (*b"IDAT", compressed),
        (*b"IEND", Vec::new()),
    ] {
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        png.extend_from_slice(&length.to_be_bytes());
        let mut crc = flate2::Crc::new();
        crc.update(&kind);
        crc.update(&data);
        png.extend_from_slice(&kind);
        png.extend_from_slice(&data);
        png.extend_from_slice(&crc.sum().to_be_bytes());
    }
    png
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
