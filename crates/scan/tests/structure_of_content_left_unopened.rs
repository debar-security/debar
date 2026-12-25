#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_image::{
    Category, FoundAtAnOffset, Image, MagicTable, ObjectKind, PatternOutcome, PatternSignature,
    Placement, TypeFinding,
};
use debar_platform::input::InputError;
use debar_scan::{
    ExtraContentLimits, FormatModules, Limit, ObjectBytes, ScanReport, ScanSettings, ScanTime,
    Unobserved, WhatWasNotScanned, scan_with_modules,
};
use test_container::{RECOGNITION, describe, exact, test_container_image_builder};

const UUENCODED_START: &[u8] = b"begin ";
const ARJ_MARK: &[u8] = b"\x60\xea";
const WORDS_THAT_SPEND_A_MILLISECOND: usize = 1 << 18;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn scanned(file: &[u8], longest_added_scan: ScanTime) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    builder.add_type_magic(MagicTable::Files, 0, UUENCODED_START, ObjectKind::Uuencoded);
    describe(&mut builder, ObjectKind::Uuencoded, None);
    describe(
        &mut builder,
        ObjectKind::ArjSelfExtracting,
        Some(FoundAtAnOffset::Recorded),
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(ARJ_MARK),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::ArjSelfExtracting,
                required: None,
            }),
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings::default();
    settings.limits.extra_content = ExtraContentLimits {
        longest_added_scan,
        ..ExtraContentLimits::default()
    };
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(&[]),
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

fn uuencoded_after(words: usize) -> Vec<u8> {
    let mut file = b"begin work\n".to_vec();
    file.extend_from_slice(&b"some words\n".repeat(words));
    file.extend_from_slice(b"%=V]R9',`\n`\nend\n");
    file
}

#[test]
fn a_uuencoded_file_is_named_not_scanned_however_far_into_it_its_lines_are() {
    let added_scan = ExtraContentLimits::default().longest_added_scan;
    let report = scanned(&uuencoded_after(WORDS_THAT_SPEND_A_MILLISECOND), added_scan);

    assert_eq!(
        named_not_scanned(&report),
        [&WhatWasNotScanned::Content("uuencoded-file")]
    );
    assert!(report.limits.is_empty(), "{:?}", report.limits);
}

#[test]
fn a_search_for_uuencoded_lines_that_spends_the_added_scan_time_names_that_limit() {
    let report = scanned(
        &uuencoded_after(WORDS_THAT_SPEND_A_MILLISECOND),
        ScanTime::from_milliseconds(1),
    );

    let limits: Vec<_> = report.limits.iter().map(|event| event.limit).collect();
    assert_eq!(limits, [Limit::AddedScanTime]);
    assert!(
        named_not_scanned(&report).is_empty(),
        "{:?}",
        report.not_scanned
    );
}

#[test]
fn an_arj_mark_that_no_main_header_follows_is_not_named_not_scanned() {
    let added_scan = ExtraContentLimits::default().longest_added_scan;
    let report = scanned(b"text \x60\xea and more text", added_scan);

    assert!(
        named_not_scanned(&report).is_empty(),
        "{:?}",
        report.not_scanned
    );
}
