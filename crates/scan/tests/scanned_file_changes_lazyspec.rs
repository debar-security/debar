#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::cell::Cell;

use debar_formats::FormatModule;
use debar_image::{Category, Digest, HashPurpose, HashSignature, HashedSize, Image, Indicator};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::input::{FileChange, InputError, PartOfTheFileState};
use debar_scan::{
    Completion, FormatModules, Matching, ObjectBytes, ScanFailure, ScanReport, ScanSettings,
    Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER_MODULE, add_body,
    signed_test_container_image_builder,
};

const REQUIREMENT: &str =
    "A File That Changes During Its Scan Fails The Scan, Never Trusted Or Clean";
const DETECTED_BODY: &[u8] = b"DETECTEDINTHECHANGINGFILE";
const DETECTION: &str = "Test.InTheChangingFile";
const MODULES: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE, &TEST_CONTAINER_MODULE];
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";

struct ChangingFile<'b> {
    bytes: &'b [u8],
    reads_before_the_change: Option<u64>,
    reads: Cell<u64>,
}

impl ChangingFile<'_> {
    fn changed(&self) -> bool {
        self.reads_before_the_change
            .is_some_and(|before| self.reads.get() >= before)
    }
}

impl ObjectBytes for ChangingFile<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.reads.set(self.reads.get() + 1);
        self.bytes.read_at(offset, into)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        if self.changed() {
            return Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                PartOfTheFileState::ModificationTime,
            )));
        }
        Ok(())
    }
}

fn detected_part() -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00a part ".to_vec();
    part.extend_from_slice(DETECTED_BODY);
    part
}

fn container_with_a_detected_part() -> Vec<u8> {
    ContainerWriter::new()
        .stored(&detected_part())
        .end()
        .finish()
}

fn clean_container() -> Vec<u8> {
    ContainerWriter::new()
        .stored(b"\x00\x00\x00\x00a part with nothing to detect")
        .end()
        .finish()
}

fn signed_container() -> Vec<u8> {
    ContainerWriter::new()
        .trusted_by_its_signature(CLEAN_TABLE)
        .stored(&detected_part())
        .end()
        .finish()
}

fn sha256_of(bytes: &[u8]) -> Digest {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Digest::Sha256(ObjectDigests::of(bytes, need).sha256.unwrap())
}

fn scanned_trusting_its_hash(file: &ChangingFile<'_>) -> ScanReport {
    scanned_trusting_its_hash_from(file.bytes, file)
}

fn scanned_trusting_its_hash_from(bytes: &[u8], file: &dyn ObjectBytes) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(bytes.len()).unwrap()),
            digest: sha256_of(bytes),
            name: "Test.Trusted",
            indicator: Indicator::Strong,
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        file,
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
}

fn reads_of_an_unchanged_scan(bytes: &[u8]) -> (ScanReport, u64) {
    let file = ChangingFile {
        bytes,
        reads_before_the_change: None,
        reads: Cell::new(0),
    };
    let report = scanned_trusting_its_hash(&file);
    (report, file.reads.get())
}

fn scanned_changing_after(bytes: &[u8], reads: u64) -> ScanReport {
    scanned_trusting_its_hash(&ChangingFile {
        bytes,
        reads_before_the_change: Some(reads),
        reads: Cell::new(0),
    })
}

fn failed_as_changed(report: &ScanReport) -> bool {
    matches!(
        report.completion,
        Completion::Incomplete(ScanFailure::Input(InputError::ChangedWhileScanned(_)))
    )
}

fn reported_names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

#[test]
fn a_file_that_changes_during_its_scan_fails_the_scan_never_trusted_or_clean() {
    for (case, bytes, verdict_unchanged) in [
        (
            "a file listed as trusted holding a detection",
            container_with_a_detected_part(),
            Verdict::Trusted,
        ),
        (
            "a file listed as trusted with nothing to detect",
            clean_container(),
            Verdict::NothingFound,
        ),
        (
            "a file trusted by its signature",
            signed_container(),
            Verdict::Trusted,
        ),
    ] {
        let (unchanged, reads) = reads_of_an_unchanged_scan(&bytes);
        assert_eq!(
            unchanged.verdict, verdict_unchanged,
            "{REQUIREMENT}: {case}"
        );
        assert!(reads > 0, "{REQUIREMENT}: {case}");
        for reads_before_the_change in 0..=reads {
            let report = scanned_changing_after(&bytes, reads_before_the_change);
            assert!(
                failed_as_changed(&report)
                    && !matches!(report.verdict, Verdict::Trusted | Verdict::NothingFound),
                "{REQUIREMENT}: {case}, changed after {reads_before_the_change} of {reads} reads: {:?}, {:?}",
                report.verdict,
                report.completion
            );
        }
    }
}

#[test]
fn a_detection_made_before_the_change_and_not_trusted_is_still_reported() {
    let report = scanned_changing_after(&container_with_a_detected_part(), 0);

    assert!(
        failed_as_changed(&report),
        "{REQUIREMENT}: {:?}",
        report.completion
    );
    assert_eq!(report.verdict, Verdict::StrongIndicator, "{REQUIREMENT}");
    assert_eq!(reported_names(&report), vec![DETECTION], "{REQUIREMENT}");
}

#[test]
fn a_file_left_unchanged_is_scanned_as_before() {
    let (report, _) = reads_of_an_unchanged_scan(&container_with_a_detected_part());

    assert!(
        matches!(report.completion, Completion::Complete),
        "{REQUIREMENT}: {:?}",
        report.completion
    );
}

struct ReadAgainDifferently<'b> {
    bytes: &'b [u8],
    read_again: &'b [u8],
}

impl ObjectBytes for ReadAgainDifferently<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_again.read_at(offset, into)
    }
}

#[test]
fn a_file_whose_trusted_bytes_differ_when_read_again_with_its_state_unchanged_fails_the_scan() {
    let bytes = container_with_a_detected_part();
    let mut different = bytes.clone();
    *different.last_mut().unwrap() ^= 0xff;

    let same = scanned_trusting_its_hash_from(
        &bytes,
        &ReadAgainDifferently {
            bytes: &bytes,
            read_again: &bytes,
        },
    );
    let differing = scanned_trusting_its_hash_from(
        &bytes,
        &ReadAgainDifferently {
            bytes: &bytes,
            read_again: &different,
        },
    );

    assert_eq!(same.verdict, Verdict::Trusted, "{REQUIREMENT}");
    assert!(
        matches!(same.completion, Completion::Complete),
        "{REQUIREMENT}"
    );
    assert!(
        matches!(
            differing.completion,
            Completion::Incomplete(ScanFailure::Input(InputError::ChangedWhileScanned(
                FileChange::ContentDiffers { .. }
            )))
        ),
        "{REQUIREMENT}: {:?}",
        differing.completion
    );
    assert_ne!(differing.verdict, Verdict::Trusted, "{REQUIREMENT}");
}

struct FailingAndChangedAfter<'b> {
    bytes: &'b [u8],
    reads_before_both: u64,
    reads: Cell<u64>,
}

impl ObjectBytes for FailingAndChangedAfter<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let reads = self.reads.get() + 1;
        self.reads.set(reads);
        if reads > self.reads_before_both {
            return Err(InputError::Unreadable {
                offset,
                reason: std::io::Error::other("the device went away"),
            });
        }
        self.bytes.read_at(offset, into)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        if self.reads.get() >= self.reads_before_both {
            return Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                PartOfTheFileState::Size,
            )));
        }
        Ok(())
    }
}

#[test]
fn a_change_seen_after_another_failure_is_reported_when_nothing_was_detected() {
    let bytes = clean_container();
    let (_, reads) = reads_of_an_unchanged_scan(&bytes);

    for reads_before_both in 0..reads {
        let report = scanned_trusting_its_hash_from(
            &bytes,
            &FailingAndChangedAfter {
                bytes: &bytes,
                reads_before_both,
                reads: Cell::new(0),
            },
        );
        assert!(
            failed_as_changed(&report),
            "{REQUIREMENT}: failing and changed after {reads_before_both} of {reads} reads: {:?}",
            report.completion
        );
    }
}

const LENGTH_OF_A_READ: usize = 128 * 1024;

struct CutShortAfterItsFirstRead<'b> {
    bytes: &'b [u8],
    cut_short: Cell<bool>,
}

impl ObjectBytes for CutShortAfterItsFirstRead<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let end = offset + u64::try_from(into.len()).unwrap();
        if end > u64::try_from(LENGTH_OF_A_READ).unwrap() {
            self.cut_short.set(true);
            return Err(InputError::ChangedWhileScanned(
                FileChange::EndedBeforeItsLength {
                    length_when_opened: self.length(),
                    ended_at: u64::try_from(LENGTH_OF_A_READ).unwrap(),
                },
            ));
        }
        self.bytes.read_at(offset, into)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        if self.cut_short.get() {
            return Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                PartOfTheFileState::Size,
            )));
        }
        Ok(())
    }
}

#[test]
fn a_first_match_found_before_the_file_was_cut_short_is_still_reported() {
    let mut bytes = DETECTED_BODY.to_vec();
    bytes.resize(3 * LENGTH_OF_A_READ, b'x');
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(bytes.len()).unwrap()),
            digest: sha256_of(b"a different object of the same size"),
            name: "Test.Trusted",
            indicator: Indicator::Strong,
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();

    let report = scan_with_modules(
        &image,
        &CutShortAfterItsFirstRead {
            bytes: &bytes,
            cut_short: Cell::new(false),
        },
        &ScanSettings {
            matching: Matching::FirstMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    assert!(
        failed_as_changed(&report),
        "{REQUIREMENT}: {:?}",
        report.completion
    );
    assert_eq!(report.verdict, Verdict::StrongIndicator, "{REQUIREMENT}");
    assert_eq!(reported_names(&report), vec![DETECTION], "{REQUIREMENT}");
}

fn scanned_detecting_and_trusting_by_hash(trusted: &[u8], file: &dyn ObjectBytes) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    for (purpose, name) in [
        (HashPurpose::WholeObjectDetection, DETECTION),
        (HashPurpose::WholeObjectTrust, "Test.Trusted"),
    ] {
        builder
            .add_hash_signature(&HashSignature {
                purpose,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(trusted.len()).unwrap()),
                digest: sha256_of(trusted),
                name,
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        file,
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
}

#[test]
fn a_trusted_stream_regenerated_from_the_file_that_differs_when_read_again_fails_the_scan() {
    let stream = b"\x00\x00\x00\x00a stream its hash detects and trusts".to_vec();
    let bytes = ContainerWriter::new().streamed(&stream).end().finish();
    let stream_at = bytes
        .windows(stream.len())
        .position(|window| window == stream.as_slice())
        .unwrap();
    let mut different = bytes.clone();
    different[stream_at] ^= 0xff;

    let same = scanned_detecting_and_trusting_by_hash(
        &stream,
        &ReadAgainDifferently {
            bytes: &bytes,
            read_again: &bytes,
        },
    );
    let differing = scanned_detecting_and_trusting_by_hash(
        &stream,
        &ReadAgainDifferently {
            bytes: &bytes,
            read_again: &different,
        },
    );

    assert_eq!(same.verdict, Verdict::NothingFound, "{REQUIREMENT}");
    assert!(
        matches!(same.completion, Completion::Complete),
        "{REQUIREMENT}: {:?}",
        same.completion
    );
    assert!(
        matches!(
            differing.completion,
            Completion::Incomplete(ScanFailure::Input(InputError::ChangedWhileScanned(
                FileChange::ContentDiffers { .. }
            )))
        ),
        "{REQUIREMENT}: {:?}",
        differing.completion
    );
    assert!(
        !matches!(differing.verdict, Verdict::Trusted | Verdict::NothingFound),
        "{REQUIREMENT}: {:?}",
        differing.verdict
    );
}

const LONGER_THAN_STATED: &str =
    "A File That Gives A Byte Past The Size It Stated Fails The Scan, Never Trusted Or Clean";

type FoundAtTheEnd = fn(u64) -> InputError;

struct NotAsLongAsStated<'b> {
    bytes: &'b [u8],
    found_at_its_end: FoundAtTheEnd,
}

impl ObjectBytes for NotAsLongAsStated<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        Err((self.found_at_its_end)(self.length()))
    }
}

fn gives_a_byte(stated: u64) -> InputError {
    InputError::LongerThanStated { stated }
}

fn cannot_be_read(_: u64) -> InputError {
    InputError::StateUnreadable {
        reason: std::io::Error::other("the end cannot be read"),
    }
}

#[test]
fn a_file_that_gives_a_byte_past_the_size_it_stated_fails_the_scan_never_trusted_or_clean() {
    let clean = clean_container();
    let trusted = container_with_a_detected_part();
    let signed = signed_container();
    for bytes in [&clean, &trusted, &signed] {
        let ends: [(FoundAtTheEnd, bool); 2] = [(gives_a_byte, true), (cannot_be_read, false)];
        for (found_at_its_end, longer) in ends {
            let report = scanned_trusting_its_hash_from(
                bytes,
                &NotAsLongAsStated {
                    bytes,
                    found_at_its_end,
                },
            );
            assert!(
                match &report.completion {
                    Completion::Incomplete(ScanFailure::Input(InputError::LongerThanStated {
                        stated,
                    })) => longer && *stated == ObjectBytes::length(bytes.as_slice()),
                    Completion::Incomplete(ScanFailure::Input(InputError::StateUnreadable {
                        ..
                    })) => !longer,
                    _ => false,
                },
                "{LONGER_THAN_STATED}: {:?}",
                report.completion
            );
            assert!(
                !matches!(report.verdict, Verdict::Trusted | Verdict::NothingFound),
                "{LONGER_THAN_STATED}: {:?}",
                report.verdict
            );
        }
    }

    let detected = scanned_trusting_its_hash_from(
        &trusted,
        &NotAsLongAsStated {
            bytes: &trusted,
            found_at_its_end: gives_a_byte,
        },
    );
    assert_eq!(
        detected.verdict,
        Verdict::StrongIndicator,
        "{LONGER_THAN_STATED}"
    );
    assert_eq!(
        reported_names(&detected),
        vec![DETECTION],
        "{LONGER_THAN_STATED}"
    );
}
