#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::RAR_ARCHIVES;
use debar_image::{Image, MagicTable, ObjectKind};
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, ScanReport, ScanSettings, Unobserved, WhatWasNotScanned, scan_with_modules,
};
use test_container::{describe, test_container_image_builder};

struct Held<'b>(&'b [u8]);

impl debar_scan::ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        debar_scan::ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

const RAR_MARKER: &[u8] = b"Rar!\x1a\x07\x01\x00";

fn scanned_with(modules: FormatModules<'_>) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    builder.add_type_magic(MagicTable::Files, 0, RAR_MARKER, ObjectKind::Rar);
    describe(&mut builder, ObjectKind::Rar, None);
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut file = RAR_MARKER.to_vec();
    file.extend_from_slice(b" bytes after the marker");
    scan_with_modules(
        &image,
        &Held(&file),
        &ScanSettings::default(),
        modules,
        &mut Unobserved,
    )
}

fn named_not_scanned(report: &ScanReport) -> Vec<&WhatWasNotScanned> {
    report
        .not_scanned
        .iter()
        .map(|record| &record.what)
        .collect()
}

#[test]
fn a_rar_is_named_not_scanned_when_no_module_opens_it() {
    let report = scanned_with(FormatModules::new(&[]));

    assert_eq!(
        named_not_scanned(&report),
        [&WhatWasNotScanned::Content("rar-archive")]
    );
}

#[test]
fn a_rar_is_not_named_not_scanned_when_the_rar_module_opens_it() {
    let report = scanned_with(FormatModules::new(&[&RAR_ARCHIVES]));

    assert!(
        named_not_scanned(&report).is_empty(),
        "{:?}",
        report.not_scanned
    );
}
