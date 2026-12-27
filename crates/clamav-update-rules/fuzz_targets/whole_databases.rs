#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_update_rules::{
    CertificateDatesRule, DatabaseValidityMoment, DetachedSignatureFile, ExpiredCertificates,
    HEADER_LENGTH, detached_signature_name, signed_index_line, verify_whole_database,
};

const DATES: CertificateDatesRule = CertificateDatesRule {
    moment: DatabaseValidityMoment {
        seconds_since_the_epoch: 1_800_000_000,
    },
    expired: ExpiredCertificates::Allow,
};
const SEPARATOR: &[u8] = b"\xff\xfe";

fn fuzzed(data: &[u8]) {
    let (database, detached) = data
        .windows(SEPARATOR.len())
        .position(|window| window == SEPARATOR)
        .map_or((data, None), |at| {
            let (database, rest) = data.split_at(at);
            (database, rest.get(SEPARATOR.len()..))
        });
    let detached =
        detached.and_then(|detached| DetachedSignatureFile::new("daily-1.cvd.sign", detached).ok());
    let _ = detached_signature_name("daily.cvd", database);
    let _ = verify_whole_database("daily.cvd", database, detached, DATES);
    let _ = signed_index_line(database.get(HEADER_LENGTH..).unwrap_or(database));
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
