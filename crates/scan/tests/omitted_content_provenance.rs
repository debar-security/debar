#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::{Image, ObjectKind};
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, Limit, ObjectBytes, OmittedContent, ScanReport, ScanSettings, Unobserved,
    scan_with_modules,
};
use test_container::{
    ContainerWriter, TEST_CONTAINER_MODULE, describe_a_test_container_found_by_debar_alone,
    test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const LARGEST_FILE: u64 = 1_000;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn scanned(file: &[u8]) -> ScanReport {
    let mut settings = ScanSettings::default();
    settings.limits.largest_file = Some(LARGEST_FILE);
    scanned_with(file, &settings)
}

fn scanned_with(file: &[u8], settings: &ScanSettings) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    describe_a_test_container_found_by_debar_alone(&mut builder, ObjectKind::Rar5SelfExtracting)
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
}

fn omitted_for_the_largest_file(report: &ScanReport) -> Vec<OmittedContent> {
    report
        .limits
        .iter()
        .filter(|event| event.limit == Limit::LargestFile)
        .map(|event| event.omitted)
        .collect()
}

fn holding_a_part_past_the_largest_file() -> Vec<u8> {
    ContainerWriter::new()
        .repeated(b"repeated past the largest file ", 100)
        .end()
        .finish()
}

#[test]
fn a_shared_limit_reached_in_extra_content_records_extra_content_omitted() {
    let required = holding_a_part_past_the_largest_file();
    let as_extra_content = ContainerWriter::new()
        .end()
        .raw(&holding_a_part_past_the_largest_file())
        .finish();

    let in_required = scanned(&required);
    let in_extra = scanned(&as_extra_content);

    assert_eq!(
        omitted_for_the_largest_file(&in_required),
        [OmittedContent::Required],
        "{in_required:?}"
    );
    assert_eq!(
        omitted_for_the_largest_file(&in_extra),
        [OmittedContent::Extra],
        "{in_extra:?}"
    );
}

fn omitted_for(report: &ScanReport, limit: Limit) -> Vec<OmittedContent> {
    report
        .limits
        .iter()
        .filter(|event| event.limit == limit)
        .map(|event| event.omitted)
        .collect()
}

#[test]
fn extra_content_refused_a_place_in_the_queue_records_extra_content_omitted() {
    let found_beyond_the_reference = ContainerWriter::new()
        .beyond_the_reference(b"content only Debar finds")
        .end()
        .finish();
    let mut settings = ScanSettings::default();
    settings.limits.extra_content.most_files = 0;

    let report = scanned_with(&found_beyond_the_reference, &settings);

    assert_eq!(
        omitted_for(&report, Limit::ExtraFiles),
        [OmittedContent::Extra],
        "{report:?}"
    );
}

#[test]
fn a_required_file_count_refusal_records_required_content_omitted() {
    let two_parts = ContainerWriter::new()
        .repeated(b"the first part ", 2)
        .repeated(b"the second part ", 2)
        .end()
        .finish();
    let mut settings = ScanSettings::default();
    settings.limits.most_files = Some(1);

    let report = scanned_with(&two_parts, &settings);

    assert_eq!(
        omitted_for(&report, Limit::MostFiles),
        [OmittedContent::Required],
        "{report:?}"
    );
}
