#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::sync::atomic::Ordering;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    Completion, FormatModules, Limit, Limits, ScanSettings, ScanTime, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, ONE_BYTE_READS_DONE, TEST_CONTAINER_MODULE, test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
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

    let reads_done = ONE_BYTE_READS_DONE.load(Ordering::Relaxed);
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
