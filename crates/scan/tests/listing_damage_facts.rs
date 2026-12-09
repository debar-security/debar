#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{Fact, FormatModule};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust as RuleTrust, Image,
    Indicator,
};
use debar_scan::{
    CertificateTrust, Facts, FormatModules, ScanReport, ScanSettings, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, signed_test_container_image_builder,
};

const ONLY_THE_SIGNED_CONTAINER: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE];
const AN_UNKNOWN_RECORD: &[u8] = b"?";

fn scanned(blocking_rule: bool, certificate_trust: CertificateTrust) -> ScanReport {
    let damaged = ContainerWriter::new()
        .raw(AN_UNKNOWN_RECORD)
        .end()
        .raw(&[0u8; 64])
        .finish();
    scanned_file(&damaged, blocking_rule, certificate_trust)
}

fn scanned_file(
    file: &[u8],
    blocking_rule: bool,
    certificate_trust: CertificateTrust,
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    if blocking_rule {
        builder.add_certificate_rule(CertificateRule {
            reported_name: "Test.Block".to_owned(),
            indicator: Indicator::Strong,
            trust: RuleTrust::Blocked,
            subject: [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
            serial: [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
            compares_serial: false,
            modulus: vec![0xc7; 128],
            exponent: 65537,
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
            not_before: 0,
        });
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &file,
        &ScanSettings {
            certificate_trust,
            facts: Facts::Gathered,
            ..ScanSettings::default()
        },
        FormatModules::new(ONLY_THE_SIGNED_CONTAINER),
        &mut Unobserved,
    )
}

fn broken_structure_recorded(report: &ScanReport) -> bool {
    report
        .facts
        .iter()
        .any(|recorded| matches!(recorded.fact, Fact::BrokenStructure { .. }))
}

#[test]
fn damage_met_listing_certificates_is_recorded_whenever_the_listing_runs() {
    for (blocking_rule, certificate_trust, recorded, case) in [
        (
            false,
            CertificateTrust::ByTrustingRules,
            true,
            "trusting rules alone, listed for trust",
        ),
        (
            false,
            CertificateTrust::Never,
            false,
            "trusting rules alone with trust off, under which nothing is listed",
        ),
        (
            true,
            CertificateTrust::ByTrustingRules,
            true,
            "a blocking rule beside the trusting one, trust on",
        ),
        (
            true,
            CertificateTrust::Never,
            true,
            "a blocking rule beside the trusting one, trust off",
        ),
    ] {
        assert_eq!(
            broken_structure_recorded(&scanned(blocking_rule, certificate_trust)),
            recorded,
            "damage met listing certificates with {case}"
        );
    }
}

#[test]
fn damage_met_listing_a_certificate_table_examined_for_trust_is_never_recorded() {
    let damaged_table = ContainerWriter::new()
        .raw(AN_UNKNOWN_RECORD)
        .end()
        .raw(&[0u8; 64])
        .finish();
    let signed = ContainerWriter::new()
        .stored(b"\x00\x00\x00\x00an ordinary part")
        .trusted_by_its_signature(&damaged_table)
        .end()
        .finish();
    for certificate_trust in [CertificateTrust::ByTrustingRules, CertificateTrust::Never] {
        assert!(
            !broken_structure_recorded(&scanned_file(&signed, true, certificate_trust)),
            "trust {certificate_trust:?}: damage in a table examined for trust was recorded"
        );
    }
}
