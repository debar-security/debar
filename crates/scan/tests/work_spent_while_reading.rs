#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing
)]

#[path = "modules/test_container.rs"]
mod test_container;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, FormatModules, Limit, Limits, Matching, ObjectBytes,
    ObjectObserver, ScanReport, ScanSettings, ScanTime, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, TEST_CONTAINER_MODULE, add_body, test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const PART_BODY: &[u8] = b"CHARGEDPARTBODY";
const PART_LENGTH: usize = 2 << 20;
const SCAN_TIME_MILLISECONDS: u64 = 20;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

struct ReadAgainToTheEnd {
    failures: Vec<String>,
}

impl ObjectObserver for ReadAgainToTheEnd {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut chunk = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        while offset < object.bytes.length() {
            let wanted = (object.bytes.length() - offset).min(chunk.len() as u64);
            let filled = &mut chunk[..usize::try_from(wanted).unwrap()];
            if let Err(failure) = object.bytes.read_again_at(offset, filled) {
                self.failures.push(failure.to_string());
                return;
            }
            offset += wanted;
        }
    }
}

fn container_with_a_part_charged_on_every_read(body: &[u8]) -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(body);
    part.resize(PART_LENGTH, 0);
    ContainerWriter::new()
        .charged_on_every_read(&part)
        .end()
        .finish()
}

fn scanned(observer: &mut dyn ObjectObserver) -> ScanReport {
    scanned_holding(PART_BODY, observer)
}

fn scanned_holding(body: &[u8], observer: &mut dyn ObjectObserver) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Part", PART_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let container = container_with_a_part_charged_on_every_read(body);
    scan_with_modules(
        &image,
        &Held(&container),
        &ScanSettings {
            matching: Matching::EveryMatch,
            limits: Limits {
                longest_scan: Some(ScanTime::from_milliseconds(SCAN_TIME_MILLISECONDS)),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        observer,
    )
}

#[test]
fn a_part_whose_bytes_run_out_the_work_keeps_the_detections_found_before() {
    let report = scanned(&mut Unobserved);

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
        report
            .reported
            .iter()
            .any(|found| found.name == "Test.Part"),
        "{:?}",
        report.reported
    );
}

#[test]
fn reading_finished_objects_again_neither_fails_nor_moves_the_scan_time_limit() {
    let plain = scanned(&mut Unobserved);
    let mut reading_again = ReadAgainToTheEnd {
        failures: Vec::new(),
    };

    let observed = scanned(&mut reading_again);

    assert_eq!(reading_again.failures, Vec::<String>::new());
    assert_eq!(observed.work_spent, plain.work_spent);
    assert_eq!(observed.limits, plain.limits);
    assert_eq!(observed.reported, plain.reported);
}

#[test]
fn a_part_whose_bytes_run_out_the_work_before_any_detection_reports_the_limit() {
    let report = scanned_holding(b"nothing to find", &mut Unobserved);

    assert!(
        matches!(report.completion, Completion::LimitReached),
        "{:?}",
        report.completion
    );
    assert_eq!(report.reported, Vec::new());
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime),
        "{:?}",
        report.limits
    );
}
