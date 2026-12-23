#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use std::alloc::System;
use std::io::Cursor;

use cap::Cap;
use debar_image_decoding::{NoFingerprint, PictureFormat, Refusal, picture_fingerprint};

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
        |work| {
            if work.decoded_pixels > 0 {
                Err(())
            } else {
                Ok(())
            }
        },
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

fn damaged_headers(jpeg: &[u8], number: usize) -> Vec<u8> {
    const MARKERS: [u8; 12] = [
        0xc0, 0xc1, 0xc2, 0xc4, 0xda, 0xdb, 0xdd, 0xe0, 0xee, 0xd8, 0xff, 0x00,
    ];
    let headers = jpeg
        .windows(2)
        .position(|pair| pair == [0xff, 0xda])
        .unwrap()
        + 14;
    let mut state = number as u64 + 1;
    let mut below = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % bound
    };
    let mut damaged = jpeg.to_vec();
    for _ in 0..=below(2) {
        let at = 2 + below(headers - 2);
        match below(5) {
            0 => damaged[at] = below(256) as u8,
            1 => damaged[at] ^= 1 << below(8),
            2 => drop(damaged.splice(at..at, [0xff, MARKERS[below(12)]])),
            3 => drop(damaged.splice(at..at, [0xff, MARKERS[below(12)], 0, 2 + below(6) as u8])),
            _ => drop(damaged.drain(at..at + 1 + below(4))),
        }
    }
    damaged
}

#[test]
fn a_jpeg_of_damaged_headers_allocates_no_more_than_the_least_memory_it_is_admitted_with() {
    let mut decoded = 0;
    for sampling in [(4, 1), (1, 4), (2, 2)] {
        let jpeg = jpegs::colour(900, 700, sampling);
        for whole in [
            jpeg.headers_only(),
            jpeg.clone().scan_per_component().headers_only(),
        ] {
            for number in 0..200 {
                let bytes = damaged_headers(&whole, number);
                if admitted(&bytes, MOST_MEMORY_SEARCHED) {
                    let memory = least_memory_admitting(&bytes);
                    let outcome = fingerprint_within(&bytes, memory);
                    assert_ne!(
                        outcome,
                        Err(NoFingerprint::Refused(Refusal::MemoryLimit)),
                        "{}",
                        bytes.escape_ascii()
                    );
                    decoded += u32::from(outcome.is_ok());
                }
            }
        }
    }
    assert!(decoded > 300, "{decoded}");
}

#[test]
fn a_baseline_jpeg_of_one_scan_is_admitted_without_memory_for_every_blocks_coefficients() {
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
        colour_separate_scans > one_colour_scan + 3 * coefficient_bytes,
        "a scan for each component admitted at {colour_separate_scans}, one scan at {one_colour_scan}"
    );
    assert!(fingerprint_within(&jpeg.encoded(), one_scan).is_ok());
}
