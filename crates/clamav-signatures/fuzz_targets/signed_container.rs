#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{
    CertificateDatesRule, DatabaseFile, DatabaseValidityMoment, ExpiredCertificates, compile_within,
};
use debar_image::{ImageBuilder, ProgramProofBounds};
use md5::{Digest, Md5};

const DATES: CertificateDatesRule = CertificateDatesRule {
    moment: DatabaseValidityMoment {
        seconds_since_the_epoch: 1_800_000_000,
    },
    expired: ExpiredCertificates::Allow,
};
const HEADER_LENGTH: usize = 512;
const SEPARATOR: u8 = 0xff;

fn header(kind_signature: &[u8], payload: &[u8]) -> Vec<u8> {
    let digest: String = Md5::digest(payload)
        .iter()
        .flat_map(|byte| {
            [byte >> 4, byte & 0x0f].map(|nibble| char::from_digit(u32::from(nibble), 16))
        })
        .flatten()
        .collect();
    let mut container = format!("ClamAV-VDB:01 Jan 2026 00-00 +0000:1:1:90:{digest}:").into_bytes();
    container.extend(
        kind_signature
            .iter()
            .filter(|byte| **byte != b':')
            .take(200),
    );
    container.extend_from_slice(b":fuzz:1");
    container.resize(HEADER_LENGTH, b' ');
    container.truncate(HEADER_LENGTH);
    container.extend_from_slice(payload);
    container
}

fn fuzzed(data: &[u8]) {
    let mut parts = data.splitn(3, |byte| *byte == SEPARATOR);
    let signature = parts.next().unwrap_or_default();
    let detached = parts.next().unwrap_or_default();
    let payload = parts.next().unwrap_or_default();
    let container = header(signature, payload);
    for name in ["daily.cvd", "daily.cld", "daily.cud"] {
        let files = [
            DatabaseFile {
                name,
                contents: &container,
            },
            DatabaseFile {
                name: "daily-1.cvd.sign",
                contents: detached,
            },
        ];
        let mut builder = ImageBuilder::new();
        if compile_within(&files, &mut builder, ProgramProofBounds::DEFAULT, DATES).is_ok() {
            let _ = builder.finish();
        }
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
