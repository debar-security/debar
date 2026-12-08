#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::{
    Category, Digest, HashPurpose, HashSignature, HashedSize, Image, Indicator, KindDescription,
    ObjectKind, OwnBytes, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    TypeFinding,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FormatModules, Limit, Matching, ObjectBytes, ProcessSpill, ScanReport,
    ScanSettings, ScanTime, SpillOfTheProcess, Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, RECOGNITION, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER,
    TEST_CONTAINER_MODULE, add_body, exact, signed_test_container_image_builder,
};

const LISTING_CERTIFICATES: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE];
const LISTING_NO_CERTIFICATES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const DETECTED_BODY: &[u8] = b"DETECTEDBEFORETHESIGNATURE";
const DETECTION: &str = "Test.BeforeTheSignature";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn detected_part() -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(DETECTED_BODY);
    part
}

fn signed_container_with_a_detected_part() -> Vec<u8> {
    ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish()
}

fn scanned_for_every_match(file: &[u8]) -> ScanReport {
    scanned_with(LISTING_CERTIFICATES, file)
}

fn scanned_with(modules: &'static [&'static dyn FormatModule], file: &[u8]) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        &mut Unobserved,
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
fn an_object_trusted_by_its_signature_reports_none_of_its_own_earlier_detections() {
    let report = scanned_for_every_match(&signed_container_with_a_detected_part());

    assert_eq!(report.verdict, Verdict::Trusted);
    assert_eq!(reported_names(&report), Vec::<&str>::new());
}

#[test]
fn an_object_trusted_by_its_signature_leaves_the_detections_of_objects_outside_it() {
    let file = ContainerWriter::new()
        .inverted(&detected_part())
        .inverted(&signed_container_with_a_detected_part())
        .end()
        .finish();

    let report = scanned_for_every_match(&file);

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(reported_names(&report), vec![DETECTION]);
}

#[test]
fn an_object_is_never_trusted_by_a_module_that_lists_no_certificates() {
    let report = scanned_with(
        LISTING_NO_CERTIFICATES,
        &signed_container_with_a_detected_part(),
    );

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(
        reported_names(&report),
        vec![DETECTION, DETECTION],
        "the container's own bytes and its part are both scanned"
    );
}

const RETYPES_AS_THE_CONTAINER: &[u8] = b"RETYPEDASTHESIGNEDCONTAINER";

fn matched_again_or_retyped(
    kind: ObjectKind,
    matched_again_as: Option<ObjectKind>,
) -> KindDescription {
    KindDescription {
        format_name: format!("{kind:?}"),
        groups: vec![test_container::GENERIC],
        recognition: RecognitionRank {
            priority: u32::from(kind.code()),
            ..RecognitionRank::default()
        },
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types: true,
        },
        matched_again_as,
        found_in_full_scan_retypes: if kind == TEST_CONTAINER {
            vec![ObjectKind::BinaryData]
        } else {
            Vec::new()
        },
        found_at_an_offset: None,
        executable: false,
    }
}

#[test]
fn trust_gained_while_an_object_is_retyped_ends_its_scan() {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        matched_again_or_retyped(ObjectKind::BinaryData, Some(ObjectKind::Text)),
    );
    builder.describe_object_kind(
        TEST_CONTAINER,
        matched_again_or_retyped(TEST_CONTAINER, None),
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(RETYPES_AS_THE_CONTAINER),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: TEST_CONTAINER,
                required: None,
            }),
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut file = ContainerWriter::new()
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();
    file[..4].copy_from_slice(b"\x00\x01\x02\x03");
    file.extend_from_slice(RETYPES_AS_THE_CONTAINER);
    file.extend_from_slice(DETECTED_BODY);

    let report = scan_with_modules(
        &image,
        &Held(&file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    );

    assert_eq!(report.verdict, Verdict::Trusted, "{:?}", report.reported);
    assert_eq!(reported_names(&report), Vec::<&str>::new());
}

#[test]
fn a_certificate_table_too_short_to_be_examined_never_trusts() {
    let file = ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(b"\x00\x00\x00")
        .end()
        .finish();

    let report = scanned_for_every_match(&file);

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(reported_names(&report), vec![DETECTION, DETECTION]);
}

#[test]
fn a_certificate_table_of_a_kind_whose_own_bytes_are_not_matched_never_trusts() {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            own_bytes: OwnBytes::NotMatched,
            ..matched_again_or_retyped(ObjectKind::BinaryData, None)
        },
    );
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut file = ContainerWriter::new()
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();
    file.extend_from_slice(DETECTED_BODY);

    let report = scan_with_modules(
        &image,
        &Held(&file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    );

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(reported_names(&report), vec![DETECTION]);
}

const STORE_CHUNK_BYTES: u64 = 128 * 1024;
const MEMORY_THE_STORE_WORKS_IN: u64 =
    2 * STORE_CHUNK_BYTES + 32 * 4096 + STORE_CHUNK_BYTES + 32 * 16;

#[test]
fn a_certificate_table_the_store_cannot_make_room_for_never_trusts() {
    let no_spill_directory = std::path::Path::new("/nonexistent/debar-signature-trust");
    let spill = ProcessSpill::in_directory(no_spill_directory);
    let room = 2 * STORE_CHUNK_BYTES + MEMORY_THE_STORE_WORKS_IN;
    let table_past_the_free_room =
        vec![0u8; usize::try_from(room - STORE_CHUNK_BYTES / 2).unwrap()];
    let file = ContainerWriter::new()
        .stored(&detected_part())
        .kept_until_the_end(b'k', 3 * STORE_CHUNK_BYTES + 4096)
        .trusted_by_its_signature(&table_past_the_free_room)
        .end()
        .finish();
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        spill: SpillOfTheProcess(&spill),
        ..ScanSettings::default()
    };
    settings.limits.most_produced_bytes_held = Some(room);

    let report = scan_with_modules(
        &image,
        &Held(&file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES),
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
            .any(|reached| reached.limit == Limit::MostProducedBytesHeld),
        "{:?}",
        report.limits
    );
    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(reported_names(&report), vec![DETECTION, DETECTION]);
}

const COSTLY_TABLE_BYTES: usize = 400_000;
const WHOLE_FILE_DETECTION: &str = "Test.WholeFile";
const SCAN_TIME_FOR_THE_OWN_PASS: ScanTime = ScanTime::from_milliseconds(20);
const SCAN_TIME_SHORTER_THAN_THE_TABLE: ScanTime = ScanTime::from_milliseconds(10);
const TRUST_TIME_SHORTER_THAN_THE_TABLE: ScanTime = ScanTime::from_milliseconds(1);

fn signed_container_with_a_costly_table() -> Vec<u8> {
    let mut table = b"\x00\x00\x00\x00".to_vec();
    table.resize(COSTLY_TABLE_BYTES, b't');
    ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish()
}

fn scanned_with_a_whole_file_hash(
    file: &[u8],
    longest_scan: Option<ScanTime>,
    longest_certificate_trust: Option<ScanTime>,
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectDetection,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(file.len()).unwrap()),
            digest: Digest::Sha256(ObjectDigests::of(file, need).sha256.unwrap()),
            name: WHOLE_FILE_DETECTION,
            indicator: Indicator::Strong,
        })
        .unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    settings.limits.longest_scan = longest_scan;
    settings.limits.longest_certificate_trust = longest_certificate_trust;
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    )
}

#[test]
fn a_certificate_table_that_outlasts_the_trust_time_leaves_its_object_scanned_whole() {
    let file = signed_container_with_a_costly_table();

    let report = scanned_with_a_whole_file_hash(
        &file,
        Some(SCAN_TIME_FOR_THE_OWN_PASS),
        Some(TRUST_TIME_SHORTER_THAN_THE_TABLE),
    );

    assert_eq!(
        report.verdict,
        Verdict::StrongIndicator,
        "{:?} {:?} {:?}",
        report.completion,
        report.limits,
        reported_names(&report)
    );
    assert_eq!(reported_names(&report), vec![WHOLE_FILE_DETECTION]);
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?} {:?}",
        report.completion,
        report.limits
    );
    assert!(
        report
            .limits
            .iter()
            .all(|reached| reached.limit != Limit::ScanTime),
        "{:?}",
        report.limits
    );
}

#[test]
fn a_certificate_table_is_examined_on_the_trust_time_alone() {
    let file = signed_container_with_a_costly_table();

    let report =
        scanned_with_a_whole_file_hash(&file, Some(SCAN_TIME_SHORTER_THAN_THE_TABLE), None);

    assert_eq!(report.verdict, Verdict::Trusted, "{:?}", report.limits);
    assert_eq!(reported_names(&report), Vec::<&str>::new());
    assert!(report.limits.is_empty(), "{:?}", report.limits);
}
