#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::io::{Cursor, Write};
use std::panic::{AssertUnwindSafe, PanicHookInfo, catch_unwind};
use std::sync::Once;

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
static DECODER_PANICS_ARE_CAUGHT: Once = Once::new();

const PICTURE_MEMORY: u64 = 4 << 20;
const REFERENCE_DECODER_MEMORY: u64 = 16 << 20;
const OUTSIDE_THE_PICTURE_BYTES: usize = 48 << 20;
const WORK_ALLOWED: u64 = 50_000_000;
const LITTLE_ENDIAN_MARK: &[u8] = b"II*\0";
const BIG_ENDIAN_MARK: &[u8] = b"MM\0*";
const DECODER_SOURCES: [&str; 4] = ["/tiff-0.10.3/", "/zune-jpeg-", "/zune-core-", "/fax-"];
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const RGB_COLOUR_TYPE: u8 = 2;
const EIGHT_BITS: u8 = 8;
const SIZE_LIMITS_EXCEEDED: &str = "platform or format size limits exceeded";
const JPEG_SIDE_PAST_ITS_LIMIT: [&str; 2] =
    ["greater than width limit", "greater than height limit"];

enum ReferenceOutcome {
    Picture(RgbImage),
    NoPicture(Vec<WhyNoFingerprint>),
    OverItsMemory,
}

fn fuzzed(input: &[u8]) {
    DECODER_PANICS_ARE_CAUGHT.call_once(silence_only_decoder_panics);
    let Some((order, rest)) = input.split_first() else {
        return;
    };
    let mut bytes = if order & 1 == 0 {
        LITTLE_ENDIAN_MARK.to_vec()
    } else {
        BIG_ENDIAN_MARK.to_vec()
    };
    bytes.extend_from_slice(rest);
    let room = usize::try_from(PICTURE_MEMORY.saturating_add(REFERENCE_DECODER_MEMORY))
        .unwrap_or(usize::MAX)
        .saturating_add(OUTSIDE_THE_PICTURE_BYTES)
        .saturating_add(bytes.len().saturating_mul(4));
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(room))
        .unwrap_or_default();
    let work = WorkMeter::allowing(WORK_ALLOWED);
    let object = Object::held(bytes.clone(), work.clone());
    let debar = fingerprint_picture(
        &object,
        PictureFormat::Tiff,
        Some(PICTURE_MEMORY),
        &PicturePlanePagesInMemory::default(),
    );
    assert!(
        work.spent() <= WORK_ALLOWED.saturating_add(1),
        "the meter's total spent passed the work allowed"
    );
    match debar {
        Err(ModuleError::Input(InputError::WorkSpent))
        | Ok(PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit)) => {}
        Err(error) => {
            report_a_difference(&format!("Debar failed with {error:?}, not the scan time"));
        }
        Ok(outcome) => compare_with_the_reference(outcome, reference_outcome(&bytes)),
    }
    ALLOCATOR.set_limit(usize::MAX).unwrap_or_default();
}

fn compare_with_the_reference(debar: PictureFingerprint, reference: ReferenceOutcome) {
    match (debar, reference) {
        (_, ReferenceOutcome::OverItsMemory) => {}
        (PictureFingerprint::Made(fingerprint), ReferenceOutcome::Picture(picture)) => {
            assert_eq!(
                fingerprint,
                fingerprint_of_the_reference_picture(&picture),
                "Debar's picture differs from the reference decoder's"
            );
        }
        (PictureFingerprint::NotMade(why), ReferenceOutcome::NoPicture(causes)) => {
            assert!(
                causes.contains(&why),
                "Debar refused the TIFF as {why:?}, the reference decoder as one of {causes:?}"
            );
        }
        (outcome, _) => report_a_difference(&format!(
            "Debar's outcome {outcome:?} differs from the reference decoder's"
        )),
    }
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

#[expect(clippy::panic)]
fn report_a_difference(difference: &str) {
    panic!("{difference}");
}

fn reference_outcome(bytes: &[u8]) -> ReferenceOutcome {
    let decoded = catch_unwind(AssertUnwindSafe(|| {
        let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Tiff);
        let mut limits = Limits::default();
        limits.max_alloc = Some(REFERENCE_DECODER_MEMORY);
        reader.limits(limits);
        reader.decode().map(|picture| picture.to_rgb8())
    }));
    match decoded {
        Err(_) => ReferenceOutcome::NoPicture(vec![WhyNoFingerprint::DecoderPanicked]),
        Ok(Ok(picture)) => ReferenceOutcome::Picture(picture),
        Ok(Err(ImageError::Limits(_))) => ReferenceOutcome::OverItsMemory,
        Ok(Err(error)) => ReferenceOutcome::NoPicture(causes_of(&error)),
    }
}

fn causes_of(error: &ImageError) -> Vec<WhyNoFingerprint> {
    let message = error.to_string();
    if JPEG_SIDE_PAST_ITS_LIMIT
        .iter()
        .any(|limit| message.contains(limit))
    {
        vec![WhyNoFingerprint::BeyondTheReferenceBound]
    } else if message.contains(SIZE_LIMITS_EXCEEDED) {
        vec![
            WhyNoFingerprint::Damaged,
            WhyNoFingerprint::BeyondTheReferenceBound,
        ]
    } else if matches!(error, ImageError::Unsupported(_)) {
        vec![WhyNoFingerprint::VariantNotRead]
    } else {
        vec![WhyNoFingerprint::Damaged]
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
