#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::as_conversions)]

#[path = "../../../acceptance/tests/builders/bmps.rs"]
mod bmps;
#[path = "../../../acceptance/tests/builders/jpegs.rs"]
mod jpegs;

use std::io::Cursor;

use debar_image_decoding::{
    NoFingerprint, PictureFormat, PlanesInMemory, Refusal, picture_fingerprint,
};
use sha2::{Digest, Sha256};

fn fingerprint(bytes: &[u8]) -> Result<u64, NoFingerprint<()>> {
    picture_fingerprint(
        PictureFormat::Bmp,
        Cursor::new(bytes),
        bytes.len() as u64,
        None,
        |_| Ok(()),
        &mut PlanesInMemory::default(),
    )
}

#[test]
fn every_bmp_fixture_gives_the_reference_outcome() {
    let fixtures = bmps::bmp_fixtures();
    let mut differences = Vec::new();
    for (name, sha256, expected) in bmps::BMP_REFERENCE {
        let bytes = &fixtures[name];
        let digest = Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
        assert_eq!(digest, sha256, "{name} is not the file the reference ran");
        let outcome = fingerprint(bytes);
        let agrees = match (expected, &outcome) {
            (jpegs::Expected::Fingerprint(hash), Ok(made)) => hash == *made,
            (jpegs::Expected::NoFingerprint("damage"), Err(NoFingerprint::Damaged))
            | (
                jpegs::Expected::NoFingerprint("unsupported"),
                Err(NoFingerprint::Refused(
                    Refusal::VariantNotRead | Refusal::BeyondTheReferenceBound,
                )),
            ) => true,
            _ => false,
        };
        if !agrees {
            differences.push(format!("{name}: {outcome:x?}"));
        }
    }
    assert_eq!(differences, Vec::<String>::new());
}
