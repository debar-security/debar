#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../../architecture-overview/format_module_example.rs"]
mod format_module_example;
#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{FormatModule, Limit};
use debar_image::Image;
use debar_scan::{
    FormatModules, NotScannedRecords, ScanSettings, Unobserved, Verdict, scan_with_modules,
};
use format_module_example::RecordArchives;
use test_container::{MAGIC, test_container_image_builder};

fn record(packing: u8, data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap().to_le_bytes();
    [&[packing][..], &length, data].concat()
}

fn seen(records: &[&[u8]]) -> (Verdict, Vec<String>, Vec<Limit>) {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let archive = [MAGIC, &records.concat()].concat();
    let modules: &[&dyn FormatModule] = &[&RecordArchives];
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    let report = scan_with_modules(
        &image,
        &archive.as_slice(),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    (
        report.verdict,
        report
            .not_scanned
            .iter()
            .map(|left| format!("{:?}", left.what))
            .collect(),
        report.limits.iter().map(|event| event.limit).collect(),
    )
}

#[test]
fn the_example_scans_what_it_reads_and_names_what_it_does_not() {
    let stored = record(b'S', b"a member stored as it is");
    let inverted: Vec<u8> = b"a member to decode".iter().map(|byte| !byte).collect();
    let inverted = record(b'I', &inverted);
    let unknown = record(b'?', b"a member packed in some other way");
    let (cut, _) = inverted.split_at(inverted.len() / 2);
    let clean = (Verdict::NothingFound, Vec::new(), Vec::new());
    let named = |limit| (Verdict::NotWhollyScanned, Vec::new(), vec![limit]);

    assert_eq!(seen(&[&stored, &inverted]), clean);
    assert_eq!(
        seen(&[&stored, &unknown, &inverted]),
        named(Limit::UndecodedCompression)
    );
    assert_eq!(seen(&[&stored, cut]), named(Limit::DamagedStructure));
    assert_eq!(seen(&[&stored, b"S"]), named(Limit::DamagedStructure));
}
