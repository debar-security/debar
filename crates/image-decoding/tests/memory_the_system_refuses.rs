#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

#[path = "../../../acceptance/tests/builders/bmps.rs"]
mod bmps;
#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;
#[path = "../../../acceptance/tests/builders/pictures.rs"]
mod pictures;
#[path = "../../../acceptance/tests/builders/tiffs.rs"]
mod tiffs;

use std::alloc::System;
use std::io::Cursor;
use std::sync::Mutex;

use cap::Cap;
use debar_image_decoding::{NoFingerprint, PictureFormat, Refusal, picture_fingerprint};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

static ONE_LIMIT_AT_A_TIME: Mutex<()> = Mutex::new(());

const LEAST_THE_SYSTEM_GRANTS: usize = 1 << 20;
const MOST_THE_SYSTEM_GRANTS: usize = 256 << 20;
const PROFILE_BYTES: usize = 48 << 20;
const REFUSED: Result<u64, NoFingerprint<()>> = Err(NoFingerprint::Refused(Refusal::MemoryLimit));

fn fingerprint_unbounded(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::recognised(bytes.len() as u64, bytes).unwrap(),
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
    )
}

fn fingerprint_where_the_system_grants(
    bytes: &[u8],
    granted: usize,
) -> Result<u64, NoFingerprint<()>> {
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(granted))
        .unwrap();
    let outcome = fingerprint_unbounded(bytes);
    ALLOCATOR.set_limit(usize::MAX).unwrap();
    outcome
}

fn tile_of_a_padded_row(columns: u32, samples: u16) -> Vec<u8> {
    tiffs::rgb_float(1, 1, samples)
        .predicted(3)
        .tiled(columns, 1)
        .with_chunk_data(vec![vec![0; 16]])
        .encoded()
}

fn png_with_an_inflated_profile() -> Vec<u8> {
    let rows = pictures::grid(96, 64, |x, y| (x * 3 + y * 7) % 256)
        .into_iter()
        .map(|row| row.into_iter().map(|value| vec![value]).collect())
        .collect();
    let plain = pictures::png(96, 64, 0, 8, &rows, false, &[]);
    let mut profile = b"profile\0\0".to_vec();
    profile.extend(tiffs::deflated(&vec![0; PROFILE_BYTES]));
    let (before, after) = plain.split_at(33);
    [before, &pictures::chunk(b"iCCP", &profile), after].concat()
}

fn pictures_of_every_format() -> Vec<(String, Vec<u8>)> {
    let named = |(name, bytes): (&'static str, Vec<u8>)| (name.to_owned(), bytes);
    let mut every: Vec<(String, Vec<u8>)> = pictures::study_fixtures()
        .into_iter()
        .chain(bmps::bmp_fixtures())
        .chain(jpegs::jpeg_fixtures())
        .chain(tiffs::tiff_fixtures())
        .filter(|(_, bytes)| PictureFormat::recognised(bytes.len() as u64, bytes).is_some())
        .map(named)
        .collect();
    every.extend(
        [
            (
                "a wide png",
                pictures::damaged_png_just_under_the_reference_bound(),
            ),
            (
                "a png with an inflated profile",
                png_with_an_inflated_profile(),
            ),
            (
                "a bmp declaring much",
                bmps::bmp_declaring_a_large_picture(),
            ),
            ("a tall bmp of runs", bmps::tall_bmp(true)),
            (
                "a jpeg declaring much",
                jpegs::jpeg_declaring_a_large_picture(),
            ),
            (
                "a tiff declaring much",
                tiffs::tiff_declaring_a_large_picture(),
            ),
            ("a tall tiff in one strip", tiffs::tall_tiff(true)),
            (
                "a tiff of one jpeg strip",
                tiffs::tiff_of_one_jpeg_strip(2_048),
            ),
            (
                "a tiff of a long value list",
                tiffs::tiff_of_a_long_value_list(1_000_000),
            ),
            ("a tile of a padded row", tile_of_a_padded_row(8_000_000, 3)),
        ]
        .map(named),
    );
    every
}

#[test]
fn a_picture_whose_memory_the_system_refuses_is_refused_and_the_process_goes_on() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    for (name, bytes) in pictures_of_every_format() {
        let whole = fingerprint_unbounded(&bytes);
        let mut granted = LEAST_THE_SYSTEM_GRANTS;
        while granted <= MOST_THE_SYSTEM_GRANTS {
            let outcome = fingerprint_where_the_system_grants(&bytes, granted);
            assert!(
                outcome == whole || outcome == REFUSED,
                "{name}: {outcome:?} where the system grants {granted} bytes, not {whole:?}"
            );
            granted = granted.saturating_add(granted / 8);
        }
    }
}

#[test]
fn a_tiff_whose_row_needs_more_than_any_system_grants_is_refused() {
    let _held = ONE_LIMIT_AT_A_TIME.lock().unwrap();
    for samples in [3, 4] {
        for columns in [400_000_000, 1_000_000_000, u32::MAX] {
            assert_eq!(
                fingerprint_where_the_system_grants(
                    &tile_of_a_padded_row(columns, samples),
                    4 << 30
                ),
                REFUSED,
                "{columns} columns of {samples} samples"
            );
        }
    }
}
