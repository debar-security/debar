#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, Limit, Limits, ObjectBytes, ScanSettings, ScanTime, Unobserved,
    scan_with_modules,
};
use test_container::{
    ContainerWriter, TEST_CONTAINER_MODULE, add_body, test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const LATER_BODY: &[u8] = b"LATERREQUIREDBODY";
const INNER_LENGTH: usize = 5_000;
const READS_BEYOND_THE_REFERENCE: u32 = 10;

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
fn reading_a_regenerated_object_beyond_the_reference_charges_only_the_extra_meter() {
    let mut inner = ContainerWriter::new()
        .read_beyond_the_reference(READS_BEYOND_THE_REFERENCE)
        .end()
        .finish();
    inner.resize(INNER_LENGTH, 0);
    let container = ContainerWriter::new()
        .charged_on_every_read(&inner)
        .stored(LATER_BODY)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        limits: Limits {
            longest_scan: Some(ScanTime::from_milliseconds(1)),
            most_produced_bytes_held: Some(0),
            ..Limits::default()
        },
        ..ScanSettings::default()
    };

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    let names: Vec<_> = report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect();
    assert_eq!(names, ["Test.Later"], "{report:?}");
    assert!(
        report
            .limits
            .iter()
            .all(|event| event.limit != Limit::ScanTime),
        "{:?}",
        report.limits
    );
}

#[test]
fn a_read_beyond_the_reference_asked_for_billions_of_times_ends() {
    let found_by_fuzzing = [0x58, 0x01, 0x01, 0x00, 0xea, 0x01, 0x7a, 0xea, 0x43];
    let container = ContainerWriter::new().raw(&found_by_fuzzing).finish();
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &ScanSettings::default(),
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    assert!(report.reported.is_empty(), "{report:?}");
}
