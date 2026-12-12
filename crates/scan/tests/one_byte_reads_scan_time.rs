#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::sync::atomic::{AtomicU64, Ordering};

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    Completion, FormatModules, Limit, Limits, NotScannedRecords, ScanSettings, ScanTime,
    Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, TestContainer, signed_test_container_image_builder,
    test_container_image_builder,
};

static ONE_BYTE_READS_WITHIN_THE_SCAN_TIME: AtomicU64 = AtomicU64::new(0);
static ONE_BYTE_READS_WHILE_LISTING_CERTIFICATES: AtomicU64 = AtomicU64::new(0);
static READING_WITHIN_THE_SCAN_TIME: TestContainer =
    TestContainer::counting_one_byte_reads_in(&ONE_BYTE_READS_WITHIN_THE_SCAN_TIME, false);
static READING_WHILE_LISTING_CERTIFICATES: TestContainer =
    TestContainer::counting_one_byte_reads_in(&ONE_BYTE_READS_WHILE_LISTING_CERTIFICATES, true);
const MODULES: &[&dyn FormatModule] = &[&READING_WITHIN_THE_SCAN_TIME];
const LISTING_CERTIFICATES: &[&dyn FormatModule] = &[&READING_WHILE_LISTING_CERTIFICATES];
const COMPARED_SCAN_TIME: ScanTime = ScanTime::from_milliseconds(100);
const CLEAN_TABLE: &[u8] = b"a certificate table with nothing to detect";
const SCAN_TIME: ScanTime = ScanTime::from_milliseconds(1);
const LEAST_UNITS_A_ONE_BYTE_READ_COSTS: u64 = 4;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

#[test]
fn a_loop_of_one_byte_reads_ends_at_the_scan_time_limit_paying_at_least_four_units_a_read() {
    let container = ContainerWriter::new()
        .one_byte_reads(u32::MAX)
        .end()
        .finish();
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &ScanSettings {
            limits: Limits {
                longest_scan: Some(SCAN_TIME),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    let reads_done = ONE_BYTE_READS_WITHIN_THE_SCAN_TIME.load(Ordering::Relaxed);
    assert!(
        matches!(report.completion, Completion::LimitReached),
        "{:?}",
        report.completion
    );
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime),
        "{:?}",
        report.limits
    );
    assert!(
        reads_done * LEAST_UNITS_A_ONE_BYTE_READ_COSTS <= SCAN_TIME.work_allowed(),
        "{reads_done} one-byte reads within an allowance of {} units",
        SCAN_TIME.work_allowed()
    );
}

fn scanned_listing_certificates(
    container: &[u8],
    not_scanned: NotScannedRecords,
) -> (Verdict, u64) {
    let image = signed_test_container_image_builder()
        .unwrap()
        .finish()
        .unwrap();
    let image = Image::open(&image).unwrap();
    let reads_before = ONE_BYTE_READS_WHILE_LISTING_CERTIFICATES.load(Ordering::Relaxed);
    let report = scan_with_modules(
        &image,
        &Held(container),
        &ScanSettings {
            not_scanned,
            limits: Limits {
                longest_scan: Some(COMPARED_SCAN_TIME),
                longest_certificate_trust: Some(COMPARED_SCAN_TIME),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    );
    let reads_done = ONE_BYTE_READS_WHILE_LISTING_CERTIFICATES
        .load(Ordering::Relaxed)
        .saturating_sub(reads_before);
    (report.verdict, reads_done)
}

#[test]
fn a_signed_container_compared_with_records_kept_and_dropped_reads_within_one_scan_time() {
    let reading = ContainerWriter::new()
        .one_byte_reads(u32::MAX)
        .end()
        .finish();
    let clean = ContainerWriter::new()
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();

    for not_scanned in [NotScannedRecords::Kept, NotScannedRecords::Dropped] {
        let (_, reads_done) = scanned_listing_certificates(&reading, not_scanned);
        let (clean_verdict, _) = scanned_listing_certificates(&clean, not_scanned);

        assert!(reads_done > 0, "{not_scanned:?}: the listing read nothing");
        assert!(
            reads_done.saturating_mul(LEAST_UNITS_A_ONE_BYTE_READ_COSTS)
                <= COMPARED_SCAN_TIME.work_allowed(),
            "{not_scanned:?}: {reads_done} one-byte reads within an allowance of {} units",
            COMPARED_SCAN_TIME.work_allowed()
        );
        assert_eq!(clean_verdict, Verdict::Trusted, "{not_scanned:?}");
    }
}
