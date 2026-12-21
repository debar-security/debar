#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use std::alloc::System;
use std::io::Cursor;

use cap::Cap;
use debar_image_decoding::{
    NoFingerprint, PictureFormat, PlanesInMemory, Refusal, picture_fingerprint,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MOST_MEMORY_SEARCHED: u64 = 1 << 30;

fn fingerprint_within(bytes: &[u8], memory: u64) -> Result<u64, NoFingerprint<()>> {
    let before = ALLOCATOR.allocated();
    ALLOCATOR
        .set_limit(before.saturating_add(memory as usize))
        .unwrap();
    let outcome = picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(bytes),
        bytes.len() as u64,
        Some(memory),
        |_| Ok(()),
        &mut PlanesInMemory::default(),
    );
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    outcome
}

fn admitted(bytes: &[u8], memory: u64) -> bool {
    picture_fingerprint(
        PictureFormat::Jpeg,
        Cursor::new(bytes),
        bytes.len() as u64,
        Some(memory),
        |_| Err(()),
        &mut PlanesInMemory::default(),
    ) != Err(NoFingerprint::Refused(Refusal::MemoryLimit))
}

fn least_memory_admitting(bytes: &[u8]) -> u64 {
    let (mut refused, mut admitting) = (0, MOST_MEMORY_SEARCHED);
    assert!(admitted(bytes, admitting));
    while admitting - refused > 1 {
        let middle = refused + (admitting - refused) / 2;
        if admitted(bytes, middle) {
            admitting = middle;
        } else {
            refused = middle;
        }
    }
    admitting
}

fn pictures() -> Vec<(String, Vec<u8>)> {
    let mut pictures: Vec<(String, Vec<u8>)> = jpegs::jpeg_fixtures()
        .into_iter()
        .map(|(name, bytes)| (name.to_string(), bytes))
        .collect();
    for sampling in [(1, 1), (2, 1), (1, 2), (2, 2), (4, 1), (1, 4), (4, 4)] {
        let colour = jpegs::colour(1500, 1100, sampling).with_pattern(3);
        pictures.push((format!("colour {sampling:?}"), colour.encoded()));
        pictures.push((
            format!("colour {sampling:?} restarting"),
            colour.clone().restarting_every(7).encoded(),
        ));
        pictures.push((
            format!("colour {sampling:?} progressive"),
            colour.clone().progressive(0).encoded(),
        ));
        pictures.push((
            format!("colour {sampling:?} a scan for each component"),
            colour.scan_per_component().encoded(),
        ));
    }
    for (name, jpeg) in [
        ("grey", jpegs::grey(2047, 1201)),
        ("cmyk", jpegs::four_components(1301, 999, None)),
        ("ycck", jpegs::four_components(1301, 999, Some(2))),
        ("rgb", jpegs::four_components(1301, 999, Some(0))),
    ] {
        pictures.push((name.to_string(), jpeg.encoded()));
        let half = jpeg.encoded();
        pictures.push((
            format!("{name} cut short"),
            half.get(..half.len() / 2).unwrap().to_vec(),
        ));
    }
    pictures
}

#[test]
fn a_jpeg_decode_allocates_no_more_than_the_least_memory_it_is_admitted_with() {
    for (name, bytes) in pictures() {
        let memory = least_memory_admitting(&bytes);
        let outcome = fingerprint_within(&bytes, memory);
        assert_ne!(
            outcome,
            Err(NoFingerprint::Refused(Refusal::MemoryLimit)),
            "{name}"
        );
    }
}

#[test]
fn planes_kept_in_memory_count_in_the_need_and_a_one_scan_jpeg_keeps_none() {
    let jpeg = jpegs::grey(2048, 2048).with_pattern(5);
    let coefficient_bytes = 2 * 2048 * 2048;
    let one_scan = least_memory_admitting(&jpeg.encoded());
    let progressive = least_memory_admitting(&jpeg.clone().progressive(0).encoded());
    let one_colour_scan = least_memory_admitting(&jpegs::colour(2048, 2048, (1, 1)).encoded());
    let colour_separate_scans = least_memory_admitting(
        &jpegs::colour(2048, 2048, (1, 1))
            .scan_per_component()
            .encoded(),
    );
    assert!(
        one_scan < coefficient_bytes,
        "one scan admitted at {one_scan}"
    );
    assert!(
        progressive > one_scan + coefficient_bytes,
        "progressive admitted at {progressive}, one scan at {one_scan}"
    );
    assert!(
        colour_separate_scans > one_colour_scan + 3 * coefficient_bytes / 2,
        "a scan for each component admitted at {colour_separate_scans}, one scan at {one_colour_scan}"
    );
    assert!(fingerprint_within(&jpeg.encoded(), one_scan).is_ok());
}
