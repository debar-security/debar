#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::as_conversions)]

#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;
#[path = "../../../acceptance/tests/builders/tiffs.rs"]
mod tiffs;

use std::io::Cursor;

use debar_image_decoding::{
    NoFingerprint, PictureFormat, PlanesInMemory, Refusal, picture_fingerprint,
};
use sha2::{Digest, Sha256};

fn fingerprint(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Tiff,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
        &mut PlanesInMemory::default(),
    )
}

fn agrees(expected: jpegs::Expected, outcome: &Result<u64, NoFingerprint<()>>) -> bool {
    match (expected, outcome) {
        (jpegs::Expected::Fingerprint(hash), Ok(made)) => hash == *made,
        (
            jpegs::Expected::NoFingerprint("damage"),
            Err(NoFingerprint::Damaged | NoFingerprint::DecoderPanicked),
        )
        | (
            jpegs::Expected::NoFingerprint("unsupported"),
            Err(NoFingerprint::Refused(Refusal::VariantNotRead | Refusal::BeyondTheReferenceBound)),
        ) => true,
        _ => false,
    }
}

#[test]
fn every_tiff_fixture_gives_the_reference_outcome() {
    let fixtures = tiffs::tiff_fixtures();
    let mut differences = Vec::new();
    for (name, sha256, expected) in tiffs::TIFF_REFERENCE {
        let bytes = &fixtures[name];
        let digest = Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
        assert_eq!(digest, sha256, "{name} is not the file the reference ran");
        let outcome = fingerprint(bytes);
        let expected = if name == tiffs::DEFLATE_TABLE_THE_INFLATER_REFUSES {
            jpegs::Expected::NoFingerprint("damage")
        } else {
            expected
        };
        if !agrees(expected, &outcome) {
            differences.push(format!("{name}: {outcome:x?}"));
        }
    }
    assert_eq!(differences, Vec::<String>::new());
}

#[test]
fn a_deflate_table_of_one_code_longer_than_a_bit_is_damage_not_the_references_picture() {
    let fixtures = tiffs::tiff_fixtures();
    assert_eq!(
        fingerprint(&fixtures[tiffs::DEFLATE_TABLE_THE_INFLATER_REFUSES]),
        Err(NoFingerprint::Damaged)
    );
}

#[test]
fn a_jpeg_chunk_wider_than_the_decoders_limit_is_refused_by_its_frame_before_its_tables() {
    let mut jpeg = tiffs::headers_only_jpeg(16_385, 16);
    let tables = jpeg
        .windows(2)
        .position(|mark| mark == [0xff, 0xc4])
        .unwrap();
    jpeg[tables + 5..tables + 21].fill(0xff);
    let tiff = tiffs::strips_sharing_one_chunk(16, 1, tiffs::JPEG, &jpeg).encoded();
    assert_eq!(
        fingerprint(&tiff),
        Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))
    );
}

fn decoded_pixels_charged(bytes: &[u8]) -> u64 {
    let mut charged = 0;
    let _outcome = picture_fingerprint(
        PictureFormat::Tiff,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |work| {
            charged = u64::saturating_add(charged, work.decoded_pixels);
            Ok::<(), ()>(())
        },
        &mut PlanesInMemory::default(),
    );
    charged
}

#[test]
fn a_jpeg_chunk_is_bounded_by_the_largest_frame_any_of_its_frame_marks_declares() {
    for first_width in [16_385, 16] {
        let tiff = tiffs::tiff_of_a_jpeg_strip_declaring_a_second_frame(first_width, 4_096);
        assert!(
            decoded_pixels_charged(&tiff) >= 4_096 * 4_096,
            "{first_width}"
        );
        assert_eq!(
            picture_fingerprint(
                PictureFormat::Tiff,
                Cursor::new(tiff.as_slice()),
                tiff.len() as u64,
                Some(8 << 20),
                |_| Ok::<(), ()>(()),
                &mut PlanesInMemory::default(),
            ),
            Err(NoFingerprint::Refused(Refusal::MemoryLimit)),
            "{first_width}"
        );
    }
}
