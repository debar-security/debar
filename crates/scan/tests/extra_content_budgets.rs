#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, AfterTheEntry, ContainerEntry, ExtentFound, FormatModule, HeaderCheck,
    ModuleContext, ModuleError, Object, PartSource, Stage, ZIP_ARCHIVES,
};
use debar_image::{
    Category, Digest, FoundBy, HashPurpose, HashSignature, HashedSize, Image, Indicator,
    KindDescription, MagicTable, ObjectKind, OwnBytes, RecognitionRank,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, DeepestLevel, ExtraContentLimits, FinishedObject, FormatModules, Limit, Limits,
    Matching, ObjectBytes, ObjectObserver, ScanFailure, ScanSettings, ScanStop, ScanTime,
    StopReason, Unobserved, scan_with_modules, scan_with_modules_unless_stopped,
};
use std::sync::atomic::{AtomicU64, Ordering};
use test_container::{
    ContainerWriter, GENERIC, OWN_BYTES_FIRST_TEST_CONTAINER_MODULE, TEST_CONTAINER_MODULE,
    add_body, describe_a_test_container_found_by_debar_alone, test_container_image_builder,
};

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const FIRST_MEMBER: &[u8] = b"a first member with nothing in it";
const SECOND_MEMBER_BODY: &[u8] = b"SECONDMEMBERBODY";
const LATER_BODY: &[u8] = b"LATERREQUIREDBODY";
const BEYOND_BODY: &[u8] = b"FOUNDONLYBYDEBARBODY";
const INNER_LENGTH: usize = 20_000;
const FOUND_BEYOND_THE_REFERENCE_LENGTH: usize = 18_000;
const CRC_POLYNOMIAL: u32 = 0xedb8_8320;
const WORK_ALLOWED_FOR_THE_RECORD: u64 = 1_000;
const LONG_ENOUGH_TO_CHECK_FOR_A_STOP: usize = 1 << 20;
const SMALL_ENOUGH_TO_MATCH_WITHIN_THE_SCAN_TIME: usize = 4_096;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ CRC_POLYNOMIAL
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn stored_zip_of(members: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for (name, contents) in members {
        let size = u32::try_from(contents.len()).unwrap();
        let name_length = u16::try_from(name.len()).unwrap();
        let crc = crc32(contents);
        let local_offset = u32::try_from(archive.len()).unwrap();
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        for value in [20u16, 0, 0, 0, 0x21] {
            archive.extend_from_slice(&value.to_le_bytes());
        }
        for value in [crc, size, size] {
            archive.extend_from_slice(&value.to_le_bytes());
        }
        for value in [name_length, 0] {
            archive.extend_from_slice(&value.to_le_bytes());
        }
        archive.extend_from_slice(name);
        archive.extend_from_slice(contents);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        for value in [20u16, 20, 0, 0, 0, 0x21] {
            central.extend_from_slice(&value.to_le_bytes());
        }
        for value in [crc, size, size] {
            central.extend_from_slice(&value.to_le_bytes());
        }
        for value in [name_length, 0, 0, 0, 0] {
            central.extend_from_slice(&value.to_le_bytes());
        }
        for value in [0u32, local_offset] {
            central.extend_from_slice(&value.to_le_bytes());
        }
        central.extend_from_slice(name);
    }
    let central_offset = u32::try_from(archive.len()).unwrap();
    let central_length = u32::try_from(central.len()).unwrap();
    let entries = u16::try_from(members.len()).unwrap();
    archive.extend_from_slice(&central);
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    for value in [0u16, 0, entries, entries] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [central_length, central_offset] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn names_reported(report: &debar_scan::ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

#[test]
fn a_zip_found_beyond_the_reference_walks_its_members_on_the_extra_file_cap() {
    let mut builder = test_container_image_builder().unwrap();
    builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
    builder.describe_object_kind(
        ObjectKind::Zip,
        KindDescription {
            format_name: "Zip".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::NotMatched,
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    add_body(&mut builder, "Test.SecondMember", SECOND_MEMBER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let zip = stored_zip_of(&[(b"first", FIRST_MEMBER), (b"second", SECOND_MEMBER_BODY)]);
    let container = ContainerWriter::new()
        .beyond_the_reference(&zip)
        .end()
        .finish();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            most_files: Some(1),
            extra_content: ExtraContentLimits {
                most_files: 10,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE, &ZIP_ARCHIVES];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );

    let objects_detected: std::collections::BTreeSet<_> = report
        .reported
        .iter()
        .filter(|reported| reported.name == "Test.SecondMember")
        .map(|reported| reported.object)
        .collect();
    assert_eq!(
        objects_detected.len(),
        2,
        "the top-level object and the second member: {report:?}"
    );
    assert!(
        report
            .limits
            .iter()
            .all(|event| !matches!(event.limit, Limit::ExtraFiles | Limit::MostFiles)),
        "{:?}",
        report.limits
    );
}

fn work_spent_scanning(inner_records: ContainerWriter) -> debar_scan::ScanReport {
    let mut inner = inner_records.end().finish();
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
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: 0,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

#[test]
fn a_part_only_debar_finds_spends_no_required_work_before_it_waits() {
    let mut found_beyond_the_reference = b"bytes only Debar finds ".to_vec();
    found_beyond_the_reference.resize(FOUND_BEYOND_THE_REFERENCE_LENGTH, b'.');
    let with_the_part = work_spent_scanning(
        ContainerWriter::new().beyond_the_reference(&found_beyond_the_reference),
    );
    let without_it = work_spent_scanning(ContainerWriter::new());

    assert_eq!(
        names_reported(&with_the_part),
        ["Test.Later"],
        "{with_the_part:?}"
    );
    assert!(
        with_the_part.work_spent < without_it.work_spent + WORK_ALLOWED_FOR_THE_RECORD,
        "{} against {}",
        with_the_part.work_spent,
        without_it.work_spent
    );
}

#[test]
fn content_only_debar_finds_is_never_scanned_once_the_required_scan_stops() {
    let mut spends_the_scan_time = b"read on every pass ".to_vec();
    spends_the_scan_time.resize(INNER_LENGTH * 4, b'.');
    let container = ContainerWriter::new()
        .beyond_the_reference(BEYOND_BODY)
        .charged_on_every_read(&spends_the_scan_time)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        limits: Limits {
            longest_scan: Some(ScanTime::from_milliseconds(1)),
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert_eq!(names_reported(&report), Vec::<&str>::new(), "{report:?}");
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime),
        "{:?}",
        report.limits
    );
}

#[test]
fn content_only_debar_finds_waits_unscanned_when_the_required_scan_time_is_spent_without_an_end() {
    let found_only_by_debar = b"a part only Debar finds, detected by its hash";
    let mut container = ContainerWriter::new()
        .beyond_the_reference(found_only_by_debar)
        .scan_time_spent_while_the_walk_goes_on()
        .end()
        .finish();
    container.resize(SMALL_ENOUGH_TO_MATCH_WITHIN_THE_SCAN_TIME, b'.');
    let digests = ObjectDigests::of(
        found_only_by_debar,
        DigestNeed {
            sha256: true,
            ..DigestNeed::default()
        },
    );
    let mut builder = test_container_image_builder().unwrap();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectDetection,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(found_only_by_debar.len()).unwrap()),
            digest: Digest::Sha256(digests.sha256.unwrap()),
            name: "Test.Beyond",
            indicator: Indicator::Strong,
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        limits: Limits {
            longest_scan: Some(ScanTime::from_milliseconds(1)),
            ..Limits::default()
        },
        matching: Matching::FirstMatch,
        ..ScanSettings::default()
    };
    let modules: &[&dyn FormatModule] = &[&OWN_BYTES_FIRST_TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert_eq!(names_reported(&report), Vec::<&str>::new(), "{report:?}");
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime),
        "{:?}",
        report.limits
    );
}

struct StoppedAfter<'b> {
    finished: &'b [u8],
    stop: &'b ScanStop,
}

impl ObjectObserver for StoppedAfter<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
        if object.bytes.read_at(0, &mut bytes).is_ok() && bytes == self.finished {
            self.stop.request(StopReason::ShuttingDown);
        }
    }
}

fn scanned_beyond_the_reference(container: &[u8], stopped_after: &[u8]) -> debar_scan::ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    let stop = ScanStop::new();
    scan_with_modules_unless_stopped(
        &image,
        &Held(container),
        &settings,
        FormatModules::new(modules),
        &stop,
        &mut StoppedAfter {
            finished: stopped_after,
            stop: &stop,
        },
    )
}

#[test]
fn a_shutdown_first_seen_while_scanning_extra_content_stops_the_scan_for_its_reason() {
    let first = b"the first part only Debar finds";
    let mut long_enough_to_check_for_a_stop = vec![b'.'; LONG_ENOUGH_TO_CHECK_FOR_A_STOP];
    long_enough_to_check_for_a_stop.extend_from_slice(BEYOND_BODY);
    let container = ContainerWriter::new()
        .stored(LATER_BODY)
        .beyond_the_reference(first)
        .beyond_the_reference(&long_enough_to_check_for_a_stop)
        .end()
        .finish();

    let whole = scanned_beyond_the_reference(&container, b"never finished");
    let stopped = scanned_beyond_the_reference(&container, first);

    assert_eq!(
        names_reported(&whole),
        ["Test.Beyond", "Test.Beyond"],
        "the top-level object and the extra one: {whole:?}"
    );
    assert!(
        matches!(whole.completion, Completion::Complete),
        "{whole:?}"
    );
    assert!(
        matches!(
            stopped.completion,
            Completion::Incomplete(ScanFailure::Stopped(StopReason::ShuttingDown))
        ),
        "{stopped:?}"
    );
    assert_eq!(
        names_reported(&stopped),
        ["Test.Beyond"],
        "the top-level object alone: {stopped:?}"
    );
}

#[test]
fn a_part_refused_for_its_depth_leaves_the_extra_file_place_to_a_shallower_part() {
    const DEEPER_BODY: &[u8] = b"FOUNDONLYBYDEBARONELEVELDOWN";
    let inner = ContainerWriter::new()
        .beyond_the_reference(DEEPER_BODY)
        .end()
        .finish();
    let container = ContainerWriter::new()
        .stored(&inner)
        .beyond_the_reference(BEYOND_BODY)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            deepest_level: DeepestLevel::new(1).unwrap(),
            extra_content: ExtraContentLimits {
                most_files: 1,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert_eq!(
        names_reported(&report),
        ["Test.Beyond", "Test.Beyond"],
        "the top-level object and the shallower extra part: {report:?}"
    );
    let limits: Vec<Limit> = report.limits.iter().map(|event| event.limit).collect();
    assert!(limits.contains(&Limit::ExtraDepth), "{limits:?}");
    assert!(!limits.contains(&Limit::ExtraFiles), "{limits:?}");
}

struct UnreadableOnceTold<'b> {
    bytes: &'b [u8],
    unreadable: &'b std::cell::Cell<bool>,
}

impl ObjectBytes for UnreadableOnceTold<'_> {
    fn length(&self) -> u64 {
        Held(self.bytes).length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if self.unreadable.get() {
            return Err(InputError::Unreadable {
                offset,
                reason: std::io::Error::other("the file became unreadable"),
            });
        }
        Held(self.bytes).read_at(offset, into)
    }
}

struct UnreadableAfter<'b> {
    finished: &'b [u8],
    unreadable: &'b std::cell::Cell<bool>,
}

impl ObjectObserver for UnreadableAfter<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
        if object.bytes.read_at(0, &mut bytes).is_ok() && bytes == self.finished {
            self.unreadable.set(true);
        }
    }
}

#[test]
fn a_file_that_cannot_be_read_while_its_extra_content_is_scanned_fails_the_scan() {
    let first = b"the first part only Debar finds";
    let container = ContainerWriter::new()
        .stored(LATER_BODY)
        .beyond_the_reference(first)
        .beyond_the_reference(BEYOND_BODY)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    let unreadable = std::cell::Cell::new(false);

    let report = scan_with_modules(
        &image,
        &UnreadableOnceTold {
            bytes: &container,
            unreadable: &unreadable,
        },
        &settings,
        FormatModules::new(modules),
        &mut UnreadableAfter {
            finished: first,
            unreadable: &unreadable,
        },
    );

    assert!(
        matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::Input(InputError::Unreadable { .. }))
        ),
        "{report:?}"
    );
}

#[test]
fn added_scan_time_a_module_reports_while_required_content_is_scanned_ends_nothing() {
    let container = ContainerWriter::new()
        .added_scan_time_spent()
        .stored(LATER_BODY)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert_eq!(
        names_reported(&report),
        ["Test.Later", "Test.Later"],
        "the top-level object and the stored member: {report:?}"
    );
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::AddedScanTime),
        "{:?}",
        report.limits
    );
}

const TRUSTED_LENGTH: u32 = 1 << 20;
const BYTES_DIGESTED_FOR_A_UNIT: u32 = 256;

fn image_trusting_another_file_of_the_trusted_length() -> Vec<u8> {
    let another_file = ObjectDigests::of(
        b"a file the databases trust",
        DigestNeed {
            sha256: true,
            ..DigestNeed::default()
        },
    );
    let mut builder = test_container_image_builder().unwrap();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(TRUSTED_LENGTH),
            digest: Digest::Sha256(another_file.sha256.unwrap()),
            name: "Test.Trusted",
            indicator: Indicator::Strong,
        })
        .unwrap();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectDetection,
            category: Category::Malware,
            size: HashedSize::Exactly(TRUSTED_LENGTH),
            digest: Digest::Sha256(another_file.sha256.unwrap()),
            name: "Test.Detected",
            indicator: Indicator::Strong,
        })
        .unwrap();
    builder.finish().unwrap()
}

fn container_of_a_member_of_the_trusted_length(objects_beyond_the_reference: usize) -> Vec<u8> {
    let mut member = ContainerWriter::new();
    for _ in 0..objects_beyond_the_reference {
        member = member.beyond_the_reference(BEYOND_BODY);
    }
    let mut member = member.end().finish();
    member.resize(usize::try_from(TRUSTED_LENGTH).unwrap(), b'.');
    ContainerWriter::new().stored(&member).end().finish()
}

fn work_with_a_trust_digest_needed(most_extra_files: u64) -> u64 {
    let container = container_of_a_member_of_the_trusted_length(1);
    let image = image_trusting_another_file_of_the_trusted_length();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: most_extra_files,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
    .work_spent
}

#[test]
fn a_trust_digest_extra_content_pays_for_is_paid_again_by_required_content() {
    let queued =
        work_with_a_trust_digest_needed(ScanSettings::default().limits.extra_content.most_files);
    let never_queued = work_with_a_trust_digest_needed(0);

    assert!(
        queued.saturating_sub(never_queued)
            >= u64::from(TRUSTED_LENGTH / BYTES_DIGESTED_FOR_A_UNIT),
        "the digest is paid by both meters: {queued} against {never_queued}"
    );
}

struct CountedReads<'b> {
    bytes: &'b [u8],
    read: AtomicU64,
}

impl ObjectBytes for CountedReads<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read.fetch_add(
            u64::try_from(into.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.bytes.read_at(offset, into)
    }
}

struct FoundBeyondTheReferenceCounted(usize);

impl ObjectObserver for FoundBeyondTheReferenceCounted {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.found_by == FoundBy::DebarAlone {
            self.0 = self.0.saturating_add(1);
        }
    }
}

struct ReadAndScanned {
    bytes_read: u64,
    objects_beyond_the_reference_scanned: usize,
}

fn read_and_scanned_with_objects_beyond_the_reference(
    objects_beyond_the_reference: usize,
    most_extra_files: u64,
) -> ReadAndScanned {
    let container = container_of_a_member_of_the_trusted_length(objects_beyond_the_reference);
    let image = image_trusting_another_file_of_the_trusted_length();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: most_extra_files,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    let mut found_beyond_the_reference = FoundBeyondTheReferenceCounted(0);
    let file = CountedReads {
        bytes: &container,
        read: AtomicU64::new(0),
    };
    scan_with_modules(
        &image,
        &file,
        &settings,
        FormatModules::new(modules),
        &mut found_beyond_the_reference,
    );
    ReadAndScanned {
        bytes_read: file.read.load(Ordering::Relaxed),
        objects_beyond_the_reference_scanned: found_beyond_the_reference.0,
    }
}

fn ancestor_read_once_for_objects_beyond_the_reference(most_extra_files: u64) {
    const OBJECTS_BEYOND_THE_REFERENCE: usize = 8;
    let with_one = read_and_scanned_with_objects_beyond_the_reference(1, most_extra_files);
    let with_many = read_and_scanned_with_objects_beyond_the_reference(
        OBJECTS_BEYOND_THE_REFERENCE,
        most_extra_files,
    );

    assert_eq!(with_one.objects_beyond_the_reference_scanned, 1);
    assert_eq!(
        with_many.objects_beyond_the_reference_scanned,
        OBJECTS_BEYOND_THE_REFERENCE
    );
    assert!(
        with_many.bytes_read.saturating_sub(with_one.bytes_read) < u64::from(TRUSTED_LENGTH),
        "the member is read for its trust digests once: {} bytes read against {}",
        with_many.bytes_read,
        with_one.bytes_read
    );
}

#[test]
fn an_ancestor_s_trust_digests_are_read_once_however_many_objects_beyond_the_reference_it_holds() {
    ancestor_read_once_for_objects_beyond_the_reference(
        ScanSettings::default().limits.extra_content.most_files,
    );
}

struct ExtentsUnestablishedAndCounted {
    walks: AtomicU64,
}

impl FormatModule for ExtentsUnestablishedAndCounted {
    fn kinds(&self) -> &[ObjectKind] {
        TEST_CONTAINER_MODULE.kinds()
    }

    fn stage(&self) -> Stage {
        TEST_CONTAINER_MODULE.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        TEST_CONTAINER_MODULE.open(object, context)
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        TEST_CONTAINER_MODULE.header_check(from, entries)
    }

    fn extent_found_beyond_the_reference(
        &self,
        _from: &Object<'_>,
    ) -> Result<ExtentFound, ModuleError> {
        self.walks.fetch_add(1, Ordering::Relaxed);
        Ok(ExtentFound::Unestablished {
            marker_ends_at: None,
        })
    }
}

struct MarksActedOn {
    extents_walked: u64,
    extra_files_named: bool,
}

fn marks_acted_on_in_one_carrier(marks: usize, most_extra_files: u64) -> MarksActedOn {
    let marked = ContainerWriter::new().end().finish();
    let mut carrier = ContainerWriter::new().end();
    for _ in 0..marks {
        carrier = carrier.raw(b" .... ").raw(&marked);
    }
    let carrier = carrier.finish();
    let mut builder = test_container_image_builder().unwrap();
    describe_a_test_container_found_by_debar_alone(&mut builder, ObjectKind::Rar5SelfExtracting)
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: most_extra_files,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let counted = ExtentsUnestablishedAndCounted {
        walks: AtomicU64::new(0),
    };
    let modules: &[&dyn FormatModule] = &[&counted];
    let report = scan_with_modules(
        &image,
        &Held(&carrier),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    MarksActedOn {
        extents_walked: counted.walks.load(Ordering::Relaxed),
        extra_files_named: report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ExtraFiles),
    }
}

#[test]
fn the_marks_one_object_acts_on_beyond_the_reference_are_bounded_by_the_extra_file_count_even_when_none_takes_a_place()
 {
    const MARKS: usize = 6;
    const MOST_EXTRA_FILES: u64 = 2;
    let within = marks_acted_on_in_one_carrier(MARKS, u64::try_from(MARKS).unwrap());
    let past = marks_acted_on_in_one_carrier(MARKS, MOST_EXTRA_FILES);

    assert_eq!(within.extents_walked, u64::try_from(MARKS).unwrap());
    assert!(!within.extra_files_named);
    assert_eq!(past.extents_walked, MOST_EXTRA_FILES);
    assert!(past.extra_files_named);
}

#[test]
fn a_part_failing_inside_extra_content_leaves_its_later_siblings_scanned() {
    let failing = ContainerWriter::new().read_past_its_end().end().finish();
    let found_only_by_debar = ContainerWriter::new()
        .stored(&failing)
        .stored(LATER_BODY)
        .end()
        .finish();
    let container = ContainerWriter::new()
        .beyond_the_reference(&found_only_by_debar)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert_eq!(
        names_reported(&report),
        ["Test.Later", "Test.Later", "Test.Later"],
        "the top-level object, the extra container and its later member: {report:?}"
    );
    let limits: Vec<Limit> = report.limits.iter().map(|event| event.limit).collect();
    assert!(limits.contains(&Limit::ExtraContentFailed), "{limits:?}");
}

#[test]
fn added_scan_time_a_module_reports_while_extra_content_is_scanned_ends_the_extra_pass_either_way()
{
    for (reported, found_only_by_debar) in [
        ("alerting", ContainerWriter::new().added_scan_time_spent()),
        (
            "silently",
            ContainerWriter::new().added_scan_time_spent_quietly(),
        ),
    ] {
        let found_only_by_debar = found_only_by_debar.stored(LATER_BODY).end().finish();
        let container = ContainerWriter::new()
            .beyond_the_reference(&found_only_by_debar)
            .end()
            .finish();
        let mut builder = test_container_image_builder().unwrap();
        add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
        let image = builder.finish().unwrap();
        let image = Image::open(&image).unwrap();
        let settings = ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        };
        let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

        let report = scan_with_modules(
            &image,
            &Held(&container),
            &settings,
            FormatModules::new(modules),
            &mut Unobserved,
        );

        assert_eq!(
            names_reported(&report),
            ["Test.Later"],
            "{reported}: the top-level object alone, its own bytes holding the body: {report:?}"
        );
        assert!(
            report
                .limits
                .iter()
                .any(|event| event.limit == Limit::AddedScanTime),
            "{reported}: {:?}",
            report.limits
        );
    }
}

#[test]
fn a_shutdown_seen_while_scanning_extra_content_names_no_time_limit() {
    let first = b"the first part only Debar finds";
    let mut long_enough_to_check_for_a_stop = vec![b'.'; LONG_ENOUGH_TO_CHECK_FOR_A_STOP];
    long_enough_to_check_for_a_stop.extend_from_slice(BEYOND_BODY);
    let container = ContainerWriter::new()
        .stored(LATER_BODY)
        .beyond_the_reference(first)
        .beyond_the_reference(&long_enough_to_check_for_a_stop)
        .beyond_the_reference(BEYOND_BODY)
        .end()
        .finish();

    let stopped = scanned_beyond_the_reference(&container, first);

    assert!(
        matches!(
            stopped.completion,
            Completion::Incomplete(ScanFailure::Stopped(StopReason::ShuttingDown))
        ),
        "{stopped:?}"
    );
    assert!(
        !stopped
            .limits
            .iter()
            .any(|event| matches!(event.limit, Limit::AddedScanTime | Limit::ScanTime)),
        "{:?}",
        stopped.limits
    );
}

struct CacheableWhenFinished<'b> {
    watched: &'b [u8],
    cacheable: Option<bool>,
}

impl ObjectObserver for CacheableWhenFinished<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
        if object.bytes.read_at(0, &mut bytes).is_ok() && bytes == self.watched {
            self.cacheable = Some(object.cacheable);
        }
    }
}

#[test]
fn a_part_failing_before_it_is_pushed_leaves_its_extra_container_uncacheable() {
    let found_only_by_debar = ContainerWriter::new()
        .window_past_its_object()
        .stored(LATER_BODY)
        .end()
        .finish();
    let container = ContainerWriter::new()
        .beyond_the_reference(&found_only_by_debar)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    let mut observer = CacheableWhenFinished {
        watched: &found_only_by_debar,
        cacheable: None,
    };

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        &mut observer,
    );

    assert_eq!(
        names_reported(&report),
        ["Test.Later", "Test.Later", "Test.Later"],
        "the top-level object, the extra container and its later member: {report:?}"
    );
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ExtraContentFailed),
        "{:?}",
        report.limits
    );
    assert_eq!(observer.cacheable, Some(false));
}

fn extra_content_refused_for_its_outputs(most_uncounted_module_outputs: u64) -> bool {
    const ENTRIES_BEYOND_ITS_OWN_BYTES: u64 = 1_000;
    let found_only_by_debar = ContainerWriter::new()
        .many_entries(ENTRIES_BEYOND_ITS_OWN_BYTES)
        .end()
        .finish();
    let container = ContainerWriter::new()
        .beyond_the_reference(&found_only_by_debar)
        .end()
        .finish();
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        limits: Limits {
            most_uncounted_module_outputs,
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    assert!(
        matches!(
            report.completion,
            Completion::Complete | Completion::LimitReached
        ),
        "{report:?}"
    );
    report
        .limits
        .iter()
        .any(|event| event.limit == Limit::ExtraContentFailed)
}

#[test]
fn extra_content_s_outputs_are_bounded_by_its_own_bytes_whatever_module_outputs_allows() {
    assert!(extra_content_refused_for_its_outputs(0));
    assert!(extra_content_refused_for_its_outputs(1_000_000));
}

const TRUSTED_EXTRA_LENGTH: u32 = 8 << 20;

fn reported_with_an_added_scan_of(milliseconds: u64) -> debar_scan::ScanReport {
    let mut found_only_by_debar = ContainerWriter::new().stored(BEYOND_BODY).end().finish();
    found_only_by_debar.resize(usize::try_from(TRUSTED_EXTRA_LENGTH).unwrap(), b'.');
    let container = ContainerWriter::new()
        .beyond_the_reference(&found_only_by_debar)
        .end()
        .finish();
    let another_file = ObjectDigests::of(
        b"a file the databases trust",
        DigestNeed {
            sha256: true,
            ..DigestNeed::default()
        },
    );
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(TRUSTED_EXTRA_LENGTH),
            digest: Digest::Sha256(another_file.sha256.unwrap()),
            name: "Test.Trusted",
            indicator: Indicator::Strong,
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            extra_content: ExtraContentLimits {
                longest_added_scan: ScanTime::from_milliseconds(milliseconds),
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

#[test]
fn a_detection_in_extra_content_is_trusted_or_not_within_its_added_scan_time() {
    let roomy = reported_with_an_added_scan_of(10_000);
    let only_the_match = reported_with_an_added_scan_of(1);

    assert!(names_reported(&roomy).len() > 1, "{roomy:?}");
    assert!(
        !roomy
            .limits
            .iter()
            .any(|event| event.limit == Limit::AddedScanTime),
        "{roomy:?}"
    );
    assert_eq!(
        names_reported(&only_the_match),
        ["Test.Beyond"],
        "the top-level object alone: {only_the_match:?}"
    );
    assert!(
        only_the_match
            .limits
            .iter()
            .any(|event| event.limit == Limit::AddedScanTime),
        "{only_the_match:?}"
    );
}

#[test]
fn records_asking_for_no_entries_again_and_again_still_reach_the_member_after_them() {
    const RECORDS_ASKING_FOR_NO_ENTRIES: usize = 200_000;
    let mut records = ContainerWriter::new();
    for _ in 0..RECORDS_ASKING_FOR_NO_ENTRIES {
        records = records.many_entries(0);
    }
    let container = records.stored(LATER_BODY).end().finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &ScanSettings::default(),
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert_eq!(names_reported(&report), ["Test.Later"], "{report:?}");
}

#[test]
fn a_member_kept_beyond_the_reference_reaches_matching_within_the_extra_size_and_no_copy_of_it_exceeds_it()
 {
    const STORE_CHUNK: u64 = 128 * 1024;
    const EXTRA_SIZE: u64 = 4 * STORE_CHUNK;
    const MEMBER_LENGTH: usize = 300 * 1024;
    let mut member = vec![b'.'; MEMBER_LENGTH];
    member[MEMBER_LENGTH - BEYOND_BODY.len()..].copy_from_slice(BEYOND_BODY);
    let container = ContainerWriter::new()
        .kept_beyond_the_reference(&member)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_bytes_held: EXTRA_SIZE,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );

    assert!(
        report
            .reported
            .iter()
            .any(|reported| reported.name == "Test.Beyond" && reported.layer.0 != 0),
        "{report:?}"
    );
    assert!(
        report
            .limits
            .iter()
            .all(|event| event.limit != Limit::ExtraSize),
        "{report:?}"
    );
    assert!(report.most_extra_bytes_held > 0);
    assert!(
        report.most_extra_bytes_held <= EXTRA_SIZE,
        "{} held beyond the reference at most, against {EXTRA_SIZE}",
        report.most_extra_bytes_held
    );
}

fn scanned_with_a_part_produced_beyond_the_reference(
    part_length: usize,
    most_extra_bytes_held: u64,
) -> debar_scan::ScanReport {
    let mut part = vec![b'.'; part_length.saturating_sub(BEYOND_BODY.len())];
    part.extend_from_slice(BEYOND_BODY);
    let container = ContainerWriter::new()
        .produced_beyond_the_reference(&part)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Beyond", BEYOND_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_bytes_held: most_extra_bytes_held,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

#[test]
fn a_part_produced_beyond_the_reference_is_held_once_within_the_extra_size_while_it_waits() {
    const PART_LENGTH: usize = 64 * 1024;
    let part_bytes = u64::try_from(PART_LENGTH).unwrap();

    let report = scanned_with_a_part_produced_beyond_the_reference(PART_LENGTH, part_bytes);

    assert!(
        report
            .reported
            .iter()
            .any(|reported| reported.name == "Test.Beyond" && reported.layer.0 != 0),
        "{report:?}"
    );
    assert_eq!(report.most_extra_bytes_held, part_bytes, "{report:?}");
}

#[test]
fn a_part_produced_beyond_the_reference_past_the_extra_size_is_left_out_naming_the_extra_size() {
    const PART_LENGTH: usize = 64 * 1024;
    let one_byte_short = u64::try_from(PART_LENGTH - 1).unwrap();

    let report = scanned_with_a_part_produced_beyond_the_reference(PART_LENGTH, one_byte_short);

    assert!(
        report.reported.iter().all(|reported| reported.layer.0 == 0),
        "{report:?}"
    );
    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ExtraSize),
        "{report:?}"
    );
    assert_eq!(report.most_extra_bytes_held, 0, "{report:?}");
}
