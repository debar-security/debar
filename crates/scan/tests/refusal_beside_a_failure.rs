#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{Fact, FormatModule};
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    Completion, Facts, FormatModules, Limit, ObjectBytes, ScanFailure, ScanReport, ScanSettings,
    Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, DAMAGED_AFTER_THE_SCAN_TIME, TEST_CONTAINER_MODULE,
    UNREADABLE_AFTER_THE_SCAN_TIME, test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn scanned_with_a_refusal_beside(failure: u8) -> ScanReport {
    let container = ContainerWriter::new()
        .failure_beside_a_scan_time_refusal(failure)
        .end()
        .finish();
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        facts: Facts::Gathered,
        ..ScanSettings::default()
    };
    scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
}

#[test]
fn an_input_failure_pulled_beside_a_refusal_that_ends_the_scan_still_reaches_the_caller() {
    let report = scanned_with_a_refusal_beside(UNREADABLE_AFTER_THE_SCAN_TIME);

    assert!(
        matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::Input(InputError::Unreadable { .. }))
        ),
        "{report:?}"
    );
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime),
        "{report:?}"
    );
}

#[test]
fn damage_pulled_beside_a_refusal_that_ends_the_scan_is_kept_and_the_scan_still_stops() {
    let report = scanned_with_a_refusal_beside(DAMAGED_AFTER_THE_SCAN_TIME);

    assert!(
        matches!(report.completion, Completion::LimitReached),
        "{report:?}"
    );
    assert!(
        report
            .facts
            .iter()
            .any(|found| matches!(found.fact, Fact::BrokenStructure { .. })),
        "{report:?}"
    );
}
