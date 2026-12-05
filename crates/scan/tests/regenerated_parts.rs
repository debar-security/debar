#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::sync::atomic::Ordering;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FormatModules, Matching, ObjectBytes, ScanSettings, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, READS_GOING_BACK, TEST_CONTAINER_MODULE, add_body,
    test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const PART_BODY: &[u8] = b"REGENERATEDPARTBODY";
const PART_LENGTH: usize = 1000;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn container_of_stored_parts(parts: usize) -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(PART_BODY);
    part.resize(PART_LENGTH, 0);
    (0..parts)
        .fold(ContainerWriter::new(), |writer, _| writer.stored(&part))
        .end()
        .finish()
}

fn reads_going_back_in_a_regenerated_container_of(parts: usize) -> u64 {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Part", PART_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let outer = ContainerWriter::new()
        .regenerated(&container_of_stored_parts(parts))
        .end()
        .finish();
    READS_GOING_BACK.store(0, Ordering::Relaxed);
    let report = scan_with_modules(
        &image,
        &Held(&outer),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    );
    assert!(
        match report.completion {
            Completion::Complete => report.limits.is_empty(),
            Completion::LimitReached => !report.limits.is_empty(),
            Completion::Incomplete(_) => false,
        },
        "{:?} with limits {:?}",
        report.completion,
        report.limits
    );
    assert!(
        report.reported.len() > parts,
        "every part is scanned: {:?}",
        report.reported
    );
    READS_GOING_BACK.load(Ordering::Relaxed)
}

#[test]
fn a_regenerated_object_is_not_read_again_from_further_back_for_each_of_its_parts() {
    let few = reads_going_back_in_a_regenerated_container_of(10);
    let many = reads_going_back_in_a_regenerated_container_of(100);

    assert_eq!(
        few, many,
        "reads going back: {few} for 10 parts, {many} for 100"
    );
}
