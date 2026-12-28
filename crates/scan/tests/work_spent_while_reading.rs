#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing
)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::{
    Category, ContainerSignature, Digest, HashPurpose, HashSignature, HashedSize, Image, Indicator,
    KindCondition, SizeCondition,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, FormatModules, Limit, Limits, Matching, ObjectBytes,
    ObjectObserver, ScanReport, ScanSettings, ScanTime, Unobserved, scan_with_modules,
};
use regex_syntax::hir::{Dot, Hir, Repetition};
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
    let part = the_part(body);
    ContainerWriter::new()
        .charged_on_every_read(&part)
        .end()
        .finish()
}

fn scanned(observer: &mut dyn ObjectObserver) -> ScanReport {
    scanned_holding(PART_BODY, observer)
}

fn scanned_holding(body: &[u8], observer: &mut dyn ObjectObserver) -> ScanReport {
    scanned_trusting(
        &container_with_a_part_charged_on_every_read(body),
        &[],
        observer,
    )
}

const FILTERS: u8 = 8;

fn container_with_a_part_decoded_again_through_filters(body: &[u8]) -> Vec<u8> {
    ContainerWriter::new()
        .decoded_through_filters(&the_part(body), FILTERS)
        .end()
        .finish()
}

fn container_with_a_stored_part(body: &[u8]) -> Vec<u8> {
    ContainerWriter::new()
        .stored(&the_part(body))
        .end()
        .finish()
}

fn the_part(body: &[u8]) -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(body);
    part.resize(PART_LENGTH, 0);
    part
}

fn sha256_of(bytes: &[u8]) -> Digest {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Digest::Sha256(ObjectDigests::of(bytes, need).sha256.unwrap())
}

fn every_digest_of(bytes: &[u8]) -> Vec<Digest> {
    let need = DigestNeed {
        md5: true,
        sha1: true,
        sha256: true,
    };
    let digests = ObjectDigests::of(bytes, need);
    vec![
        Digest::Md5(digests.md5.unwrap()),
        Digest::Sha1(digests.sha1.unwrap()),
        Digest::Sha256(digests.sha256.unwrap()),
    ]
}

fn scanned_trusting(
    container: &[u8],
    trusted: &[Digest],
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scanned_matching(container, trusted, Matching::EveryMatch, observer)
}

fn scanned_matching(
    container: &[u8],
    trusted: &[Digest],
    matching: Matching,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Part", PART_BODY).unwrap();
    for digest in trusted {
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(PART_LENGTH).unwrap()),
                digest: *digest,
                name: "Test.Trusted",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(container),
        &ScanSettings {
            matching,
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
fn reading_finished_objects_again_neither_fails_nor_moves_the_scan_work_limit() {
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

fn reported_names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect()
}

#[test]
fn a_detection_found_before_the_work_ran_out_is_kept_when_a_trust_entry_at_its_size_does_not_match()
{
    let report = scanned_trusting(
        &container_with_a_stored_part(PART_BODY),
        &[sha256_of(b"another part")],
        &mut Unobserved,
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
        reported_names(&report).contains(&"Test.Part"),
        "{:?}",
        report.reported
    );
}

#[test]
fn a_detection_found_before_the_work_ran_out_is_trusted_away_when_its_trust_entry_matches() {
    let part = the_part(PART_BODY);

    let report = scanned_trusting(
        &container_with_a_stored_part(PART_BODY),
        &[sha256_of(&part)],
        &mut Unobserved,
    );

    assert!(
        !reported_names(&report).contains(&"Test.Part"),
        "{:?}",
        report.reported
    );
}

#[test]
fn a_detection_in_a_part_decoded_again_through_filters_found_before_the_work_ran_out_is_kept_when_a_trust_entry_at_its_size_does_not_match()
 {
    let report = scanned_trusting(
        &container_with_a_part_decoded_again_through_filters(PART_BODY),
        &every_digest_of(b"another part"),
        &mut Unobserved,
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
        reported_names(&report).contains(&"Test.Part"),
        "{:?}",
        report.reported
    );
}

#[test]
fn a_detection_in_a_part_decoded_again_through_filters_found_before_the_work_ran_out_is_trusted_away_when_its_trust_entry_matches()
 {
    let part = the_part(PART_BODY);

    let report = scanned_trusting(
        &container_with_a_part_decoded_again_through_filters(PART_BODY),
        &every_digest_of(&part),
        &mut Unobserved,
    );

    assert!(
        !reported_names(&report).contains(&"Test.Part"),
        "{:?}",
        report.reported
    );
}

#[test]
fn a_first_match_scan_stopped_by_a_detection_found_before_the_work_ran_out_names_the_scan_work_limit()
 {
    let report = scanned_matching(
        &container_with_a_stored_part(PART_BODY),
        &[],
        Matching::FirstMatch,
        &mut Unobserved,
    );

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
    assert_eq!(reported_names(&report), ["Test.Part"]);
}

#[test]
fn an_entry_whose_container_signatures_run_out_the_work_keeps_those_found_and_names_the_limit() {
    const MORE_STATES_THAN_THE_WORK_COMPILES: u32 = 60_000;
    let rule = |name, entry_name| ContainerSignature {
        name,
        indicator: Indicator::Strong,
        container: KindCondition::AnyKind,
        container_size: SizeCondition::Any,
        entry_name,
        compressed_size: SizeCondition::Any,
        real_size: SizeCondition::Any,
        encrypted: None,
        position: SizeCondition::Any,
        stated_check: None,
    };
    let any_byte = Hir::dot(Dot::AnyByte);
    let costly = Hir::concat(vec![
        Hir::literal(*b"a"),
        Hir::repetition(Repetition {
            min: 0,
            max: Some(MORE_STATES_THAN_THE_WORK_COMPILES),
            greedy: true,
            sub: Box::new(any_byte),
        }),
        Hir::literal(*b"b"),
    ]);
    let mut builder = test_container_image_builder().unwrap();
    builder
        .add_container_signature(&rule("Test.Costly", Some(costly)))
        .unwrap();
    builder
        .add_container_signature(&rule("Test.Entry", None))
        .unwrap();
    let image = builder.finish().unwrap();

    let report = scan_with_modules(
        &Image::open(&image).unwrap(),
        &Held(&ContainerWriter::new().entry(b"ab", 1).end().finish()),
        &ScanSettings {
            matching: Matching::EveryMatch,
            limits: Limits {
                longest_scan: Some(ScanTime::from_milliseconds(SCAN_TIME_MILLISECONDS)),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    assert_eq!(reported_names(&report), ["Test.Entry"]);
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
}

const WINDOWED_REGION: u64 = 256 * 1024;
const SECOND_WINDOW: u64 = 128 * 1024;
const FIRST_BYTES_AN_OBSERVER_READS: u64 = 64 * 1024;
const KEPT_CONTAINER_LENGTH: usize = 1 << 20;
const LONG_ENOUGH: u64 = 120_000;

struct ReadsTheFirstBytesOfEachObject {
    failures: Vec<String>,
}

impl ObjectObserver for ReadsTheFirstBytesOfEachObject {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let wanted = object.bytes.length().min(FIRST_BYTES_AN_OBSERVER_READS);
        let mut first = vec![0u8; usize::try_from(wanted).unwrap()];
        if let Err(failure) = object.bytes.read_again_at(0, &mut first) {
            self.failures.push(failure.to_string());
        }
    }
}

struct ReadsNothing;

impl ObjectObserver for ReadsNothing {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}
}

fn a_kept_container_of_two_windows_over_one_region() -> Vec<u8> {
    let records = ContainerWriter::new()
        .window(0, 0)
        .window(0, 0)
        .end()
        .length();
    let mut kept = ContainerWriter::new()
        .window(records, WINDOWED_REGION)
        .window(records, SECOND_WINDOW)
        .end()
        .finish();
    kept.resize(KEPT_CONTAINER_LENGTH, b'x');
    ContainerWriter::new().kept(&kept).end().finish()
}

fn scanned_holding_nothing(container: &[u8], observer: &mut dyn ObjectObserver) -> ScanReport {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(container),
        &ScanSettings {
            limits: Limits {
                longest_scan: Some(ScanTime::from_milliseconds(LONG_ENOUGH)),
                most_produced_bytes_held: Some(0),
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        observer,
    )
}

#[test]
fn an_observer_reading_spilled_pages_changes_no_work_a_charged_read_of_them_spends() {
    let container = a_kept_container_of_two_windows_over_one_region();
    let mut observer = ReadsTheFirstBytesOfEachObject {
        failures: Vec::new(),
    };

    let with_one_that_reads_nothing = scanned_holding_nothing(&container, &mut ReadsNothing);
    let with_the_observer = scanned_holding_nothing(&container, &mut observer);

    assert!(observer.failures.is_empty(), "{:?}", observer.failures);
    assert!(
        with_one_that_reads_nothing.pages_opened_from_the_spill > 0,
        "the kept container spills"
    );
    assert_eq!(
        with_the_observer.work_spent,
        with_one_that_reads_nothing.work_spent
    );
    assert_eq!(
        with_the_observer.pages_opened_from_the_spill,
        with_one_that_reads_nothing.pages_opened_from_the_spill
    );
}

#[test]
fn each_part_of_a_container_is_charged_for_being_taken_up_however_small() {
    const PARTS: u64 = 100;
    const LEAST_UNITS_FOR_A_PART: u64 = 8_000;
    let spent_on = |parts: u64| {
        let mut container = ContainerWriter::new();
        for _ in 0..parts {
            container = container.stored(b"a small part");
        }
        let image = test_container_image_builder().unwrap().finish().unwrap();
        let report = scan_with_modules(
            &Image::open(&image).unwrap(),
            &Held(&container.end().finish()),
            &ScanSettings::default(),
            FormatModules::new(MODULES),
            &mut Unobserved,
        );
        assert!(matches!(report.completion, Completion::Complete));
        report.work_spent
    };

    let for_the_parts = spent_on(PARTS + 1) - spent_on(1);

    assert!(
        for_the_parts >= PARTS * LEAST_UNITS_FOR_A_PART,
        "{for_the_parts} units for {PARTS} parts"
    );
}
