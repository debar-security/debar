#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_image::{Category, Digest, HashPurpose, HashSignature, HashedSize, Image, Indicator};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, FormatModules, Limit, Limits, ObjectObserver, ScanReport,
    ScanSettings, ScanTime, Unobserved, Verdict, scan_with_modules,
};
use test_container::{MAGIC, test_container_image_builder};

struct Held<'b>(&'b [u8]);

impl debar_scan::ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        debar_scan::ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

#[derive(Default)]
struct TopLevelFinished {
    cacheable: Vec<bool>,
}

impl ObjectObserver for TopLevelFinished {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth == 0 {
            self.cacheable.push(object.cacheable);
        }
    }
}

const FILE_LENGTH: usize = 16 << 20;
const WORK_PER_MILLISECOND: u64 = 31_590;

fn unopened_file() -> Vec<u8> {
    let mut file = MAGIC.to_vec();
    file.extend_from_slice(b"\x00\x00\x00\x00 content no module here opens ");
    file.resize(FILE_LENGTH, b'x');
    file
}

fn sha256_of(bytes: &[u8]) -> Digest {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Digest::Sha256(ObjectDigests::of(bytes, need).sha256.unwrap())
}

fn scanned(file: &[u8], trusted: bool, longest_scan: Option<ScanTime>) -> ScanReport {
    scanned_observed(file, trusted, longest_scan, &mut Unobserved)
}

fn scanned_observed(
    file: &[u8],
    trusted: bool,
    longest_scan: Option<ScanTime>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    if trusted {
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(file.len()).unwrap()),
                digest: sha256_of(file),
                name: "Test.Trusted",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        &ScanSettings {
            limits: Limits {
                longest_scan,
                ..Limits::default()
            },
            ..ScanSettings::default()
        },
        FormatModules::new(&[]),
        observer,
    )
}

#[test]
fn a_file_whose_content_is_left_unopened_is_trusted_when_listed_and_never_cacheable() {
    let file = unopened_file();

    let mut listed_finished = TopLevelFinished::default();
    let listed = scanned_observed(&file, true, None, &mut listed_finished);
    let mut unlisted_finished = TopLevelFinished::default();
    let unlisted = scanned_observed(&file, false, None, &mut unlisted_finished);

    assert_eq!(listed.verdict, Verdict::Trusted);
    assert_eq!(listed_finished.cacheable, [false]);
    assert_eq!(unlisted_finished.cacheable, [false]);
    assert!(matches!(listed.completion, Completion::Complete));
    assert_eq!(unlisted.verdict, Verdict::NotWhollyScanned);
}

#[test]
fn the_trust_check_before_the_verdict_is_charged_to_the_scan_time_limit() {
    let file = unopened_file();
    let work_before_the_trust_check = scanned(&file, false, None).work_spent;
    let work_with_the_trust_check = scanned(&file, true, None).work_spent;
    let milliseconds = work_before_the_trust_check.div_ceil(WORK_PER_MILLISECOND);
    assert!(
        milliseconds * WORK_PER_MILLISECOND < work_with_the_trust_check,
        "the trust check must cost more than the rest of the millisecond: {work_before_the_trust_check} then {work_with_the_trust_check}"
    );

    let mut finished = TopLevelFinished::default();
    let report = scanned_observed(
        &file,
        true,
        Some(ScanTime::from_milliseconds(milliseconds)),
        &mut finished,
    );

    assert_eq!(finished.cacheable, [false]);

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
    assert_eq!(report.verdict, Verdict::NotWhollyScanned);
}
