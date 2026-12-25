#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, clippy::panic)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use debar_formats::{
    Object, PictureFingerprint, PictureFormat, WhyNoFingerprint, fingerprint_picture,
};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use debar_scan::DEFAULT_LARGEST_PICTURE;

const WORK_FOR_READING_A_BYTE: u64 = 4;
const WORK_FOR_READING_THE_HEADERS: u64 = 1_000_000;
const LEAST_PICTURE_MEMORY_COMPARED: u64 = 64 << 20;
const MEMORY_FOR_AN_A4_PAGE_AT_1200_DPI: u64 = 1 << 30;
const MEMORY_FOR_EVERY_PICTURE_FINGERPRINTED: u64 = 2 << 30;
const SQUARE_SIDE_AT_THE_BOUND: u16 = 13_377;
const A4_AT_1200_DPI: (u16, u16) = (9_921, 14_031);
const CHROMA_OF_EVERY_PIXEL: (u8, u8) = (1, 1);
const CHROMA_OF_EVERY_FOURTH_PIXEL: (u8, u8) = (2, 2);
const ENCODED_LENGTH_OF_AN_A4_PAGE_WITHIN_THE_DEFAULT: usize = 45 << 20;
const ENCODED_LENGTH_OF_AN_A4_PAGE_PAST_THE_DEFAULT: usize = 55 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    Admitted,
    RefusedForMemory,
}

fn four_component_jpeg_of_several_scans(width: u16, height: u16) -> Vec<u8> {
    jpegs::four_components(width, height, Some(0))
        .scan_per_component()
        .headers_only()
}

fn progressive(width: u16, height: u16, luma_sampling: (u8, u8)) -> Vec<u8> {
    jpegs::colour(width, height, luma_sampling)
        .progressive(0)
        .headers_only()
}

fn fingerprinted(picture: &[u8], memory: u64) -> Result<PictureFingerprint, InputError> {
    let length = u64::try_from(picture.len()).unwrap();
    let allowance = WORK_FOR_READING_THE_HEADERS + length * WORK_FOR_READING_A_BYTE;
    let object = Object::held(picture.to_vec(), WorkMeter::allowing(allowance));
    fingerprint_picture(&object, PictureFormat::Jpeg, Some(memory))
}

fn admission_within(picture: &[u8], memory: u64) -> Admission {
    match fingerprinted(picture, memory) {
        Err(InputError::WorkSpent) => Admission::Admitted,
        Ok(PictureFingerprint::NotMade(WhyNoFingerprint::MemoryLimit)) => {
            Admission::RefusedForMemory
        }
        other => panic!("neither admitted nor refused for memory: {other:?}"),
    }
}

#[test]
fn the_default_admits_each_kind_of_jpeg_up_to_its_own_size_and_refuses_the_larger_for_memory() {
    let bound = SQUARE_SIDE_AT_THE_BOUND;
    for (name, picture, at_the_default) in [
        (
            "baseline of one scan, as large as any picture fingerprinted",
            jpegs::colour(bound, bound, CHROMA_OF_EVERY_PIXEL).headers_only(),
            Admission::Admitted,
        ),
        (
            "progressive at 4:2:0, as large as any picture fingerprinted",
            progressive(bound, bound, CHROMA_OF_EVERY_FOURTH_PIXEL),
            Admission::Admitted,
        ),
        (
            "progressive at 4:4:4 of 94 megapixels",
            progressive(9_695, 9_695, CHROMA_OF_EVERY_PIXEL),
            Admission::Admitted,
        ),
        (
            "progressive at 4:4:4 of 95 megapixels",
            progressive(9_747, 9_747, CHROMA_OF_EVERY_PIXEL),
            Admission::RefusedForMemory,
        ),
        (
            "a scan for each component, of 66 megapixels",
            jpegs::colour(8_124, 8_124, CHROMA_OF_EVERY_FOURTH_PIXEL)
                .scan_per_component()
                .headers_only(),
            Admission::Admitted,
        ),
        (
            "a scan for each component, of 68 megapixels",
            jpegs::colour(8_247, 8_247, CHROMA_OF_EVERY_FOURTH_PIXEL)
                .scan_per_component()
                .headers_only(),
            Admission::RefusedForMemory,
        ),
        (
            "four components in separate scans, as large as any picture fingerprinted",
            four_component_jpeg_of_several_scans(bound, bound),
            Admission::RefusedForMemory,
        ),
    ] {
        assert_eq!(
            admission_within(&picture, DEFAULT_LARGEST_PICTURE),
            at_the_default,
            "{name}"
        );
        assert_eq!(
            admission_within(&picture, MEMORY_FOR_EVERY_PICTURE_FINGERPRINTED),
            Admission::Admitted,
            "{name}, with memory for every picture"
        );
    }
}

#[test]
fn an_a4_page_at_1200_dpi_fits_the_default_at_4_2_0_and_1_gib_at_4_4_4() {
    let (width, height) = A4_AT_1200_DPI;
    let at_4_2_0 = progressive(width, height, CHROMA_OF_EVERY_FOURTH_PIXEL);
    let at_4_4_4 = progressive(width, height, CHROMA_OF_EVERY_PIXEL);
    assert_eq!(
        admission_within(&at_4_2_0, DEFAULT_LARGEST_PICTURE),
        Admission::Admitted
    );
    assert_eq!(
        admission_within(&at_4_4_4, DEFAULT_LARGEST_PICTURE),
        Admission::RefusedForMemory
    );
    assert_eq!(
        admission_within(&at_4_4_4, MEMORY_FOR_AN_A4_PAGE_AT_1200_DPI),
        Admission::Admitted
    );
}

#[test]
fn two_gibibytes_hold_the_largest_jpeg_need_at_the_largest_picture_fingerprinted() {
    for (width, height) in [
        (SQUARE_SIDE_AT_THE_BOUND, SQUARE_SIDE_AT_THE_BOUND),
        (65_535, 2_730),
        (2_730, 65_535),
    ] {
        let picture = four_component_jpeg_of_several_scans(width, height);
        assert_eq!(
            admission_within(&picture, LEAST_PICTURE_MEMORY_COMPARED),
            Admission::RefusedForMemory,
            "{width} x {height}: the memory check runs before any payment"
        );
        assert_eq!(
            admission_within(&picture, MEMORY_FOR_EVERY_PICTURE_FINGERPRINTED),
            Admission::Admitted,
            "{width} x {height}"
        );
    }
}

#[test]
fn the_held_encoded_picture_counts_against_the_default_picture_memory() {
    let (width, height) = A4_AT_1200_DPI;
    let of_length = |length: usize| {
        let mut picture = progressive(width, height, CHROMA_OF_EVERY_FOURTH_PIXEL);
        picture.resize(length, 0);
        admission_within(&picture, DEFAULT_LARGEST_PICTURE)
    };
    assert_eq!(
        of_length(ENCODED_LENGTH_OF_AN_A4_PAGE_WITHIN_THE_DEFAULT),
        Admission::Admitted
    );
    assert_eq!(
        of_length(ENCODED_LENGTH_OF_AN_A4_PAGE_PAST_THE_DEFAULT),
        Admission::RefusedForMemory
    );
}

#[test]
fn a_jpeg_past_the_largest_picture_fingerprinted_is_refused_before_its_memory() {
    let side = SQUARE_SIDE_AT_THE_BOUND + 1;
    assert!(matches!(
        fingerprinted(
            &four_component_jpeg_of_several_scans(side, side),
            DEFAULT_LARGEST_PICTURE
        ),
        Ok(PictureFingerprint::NotMade(
            WhyNoFingerprint::BeyondTheReferenceBound
        ))
    ));
}
