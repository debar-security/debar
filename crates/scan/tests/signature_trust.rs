#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, Matching, ObjectBytes, ScanReport, ScanSettings, Unobserved, Verdict,
    scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER_MODULE, add_body,
    signed_test_container_image_builder,
};

const LISTING_CERTIFICATES: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE];
const LISTING_NO_CERTIFICATES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const DETECTED_BODY: &[u8] = b"DETECTEDBEFORETHESIGNATURE";
const DETECTION: &str = "Test.BeforeTheSignature";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn detected_part() -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(DETECTED_BODY);
    part
}

fn signed_container_with_a_detected_part() -> Vec<u8> {
    ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish()
}

fn scanned_for_every_match(file: &[u8]) -> ScanReport {
    scanned_with(LISTING_CERTIFICATES, file)
}

fn scanned_with(modules: &'static [&'static dyn FormatModule], file: &[u8]) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

fn reported_names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

#[test]
fn an_object_trusted_by_its_signature_reports_none_of_its_own_earlier_detections() {
    let report = scanned_for_every_match(&signed_container_with_a_detected_part());

    assert_eq!(report.verdict, Verdict::Trusted);
    assert_eq!(reported_names(&report), Vec::<&str>::new());
}

#[test]
fn an_object_trusted_by_its_signature_leaves_the_detections_of_objects_outside_it() {
    let file = ContainerWriter::new()
        .inverted(&detected_part())
        .inverted(&signed_container_with_a_detected_part())
        .end()
        .finish();

    let report = scanned_for_every_match(&file);

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(reported_names(&report), vec![DETECTION]);
}

#[test]
fn an_object_is_never_trusted_by_a_module_that_lists_no_certificates() {
    let report = scanned_with(
        LISTING_NO_CERTIFICATES,
        &signed_container_with_a_detected_part(),
    );

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(
        reported_names(&report),
        vec![DETECTION, DETECTION],
        "the container's own bytes and its part are both scanned"
    );
}
