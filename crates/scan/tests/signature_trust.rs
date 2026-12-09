#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    Fact, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, Part, PartBytes, PartRole,
    PartSource, Stage,
};
use debar_image::{
    Category, Digest, EngineAlert, EngineFeature, HashPurpose, HashSignature, HashedSize, Image,
    Indicator, KindDescription, MagicTable, ObjectKind, OwnBytes, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, TypeFinding,
};
use debar_matching::{DigestNeed, EmbeddedCertificate, ObjectDigests};
use debar_platform::input::InputError;
use debar_platform::threads::ThreadCount;
use debar_scan::{
    CertificateTrust, Completion, Facts, FinishedObject, FormatModules, LayerId, Limit, Matching,
    NotScannedRecords, ObjectBytes, ObjectObserver, ProcessSpill, ScanFailure, ScanReport,
    ScanSettings, ScanTime, SpillOfTheProcess, Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, RECOGNITION, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER,
    TEST_CONTAINER_MODULE, add_body, describe, exact, signed_test_container_image_builder,
};

const LISTING_CERTIFICATES: &[&dyn FormatModule] =
    &[&TEST_CONTAINER_MODULE, &SIGNED_TEST_CONTAINER_MODULE];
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
    let spill = ProcessSpill::in_directory(no_spill_directory, ThreadCount::ONE);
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
        matches!(report.completion, Completion::Complete),
        "trust's refused room leaves no trace on the scan: {:?}",
        report.completion
    );
    assert!(report.limits.is_empty(), "{:?}", report.limits);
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

#[derive(Default)]
struct Cacheability {
    finished: Vec<(LayerId, bool, u64)>,
}

impl ObjectObserver for Cacheability {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.finished
            .push((object.layer, object.cacheable, object.bytes.length()));
    }
}

#[test]
fn a_certificate_table_cut_short_by_a_limit_is_never_cacheable() {
    let table = ContainerWriter::new()
        .quiet_limit()
        .end()
        .raw(&[0u8; 64])
        .finish();
    let file = ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish();
    let image = signed_test_container_image_builder()
        .unwrap()
        .finish()
        .unwrap();
    let image = Image::open(&image).unwrap();
    let mut cacheability = Cacheability::default();

    let report = scan_with_modules(
        &image,
        &Held(&file),
        &ScanSettings::default(),
        FormatModules::new(LISTING_CERTIFICATES),
        &mut cacheability,
    );

    assert_ne!(report.verdict, Verdict::Trusted);
    assert!(report.limits.is_empty(), "{:?}", report.limits);
    assert!(
        cacheability.finished.len() >= 2,
        "the table and the file are finished: {:?}",
        cacheability.finished
    );
    assert!(
        cacheability
            .finished
            .iter()
            .all(|(_, cacheable, _)| !cacheable),
        "a table whose scan a limit cut short, and the file holding it, are not cacheable: {:?}",
        cacheability.finished
    );
}

fn scanned_with_trust(file: &[u8], certificate_trust: CertificateTrust) -> ScanReport {
    scanned_with_trust_within(
        file,
        certificate_trust,
        Facts::NotGathered,
        Some(MOST_FILES_BUT_FOR_THE_TABLE),
    )
}

fn scanned_with_trust_and_room(file: &[u8], certificate_trust: CertificateTrust) -> ScanReport {
    scanned_with_trust_within(file, certificate_trust, Facts::NotGathered, None)
}

fn scanned_with_trust_and_facts(
    file: &[u8],
    certificate_trust: CertificateTrust,
    facts: Facts,
) -> ScanReport {
    scanned_with_trust_within(file, certificate_trust, facts, None)
}

fn scanned_with_trust_within(
    file: &[u8],
    certificate_trust: CertificateTrust,
    facts: Facts,
    most_files: Option<u64>,
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust,
        facts,
        ..ScanSettings::default()
    };
    settings.limits.most_files = most_files;
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    )
}

const MOST_FILES_BUT_FOR_THE_TABLE: u64 = 3;

fn signed_container_then_a_detected_part(certificate_table: &[u8]) -> Vec<u8> {
    let signed = ContainerWriter::new()
        .trusted_by_its_signature(certificate_table)
        .end()
        .finish();
    ContainerWriter::new()
        .inverted(&signed)
        .inverted(&detected_part())
        .end()
        .finish()
}

fn limits_named(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|reached| reached.limit).collect()
}

#[test]
fn a_trusted_executables_certificate_table_spends_none_of_the_file_limit() {
    let file = signed_container_then_a_detected_part(CLEAN_TABLE);

    let trusting = scanned_with_trust(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = scanned_with_trust(&file, CertificateTrust::Never);

    assert_eq!(reported_names(&trusting), vec![DETECTION]);
    assert_eq!(limits_named(&trusting), Vec::<Limit>::new());
    assert_eq!(reported_names(&not_trusting), vec![DETECTION]);
    assert_eq!(limits_named(&not_trusting), Vec::<Limit>::new());
}

#[test]
fn an_untrusted_executables_certificate_table_leaves_the_file_count_as_with_trust_off() {
    let mut detected_table = CLEAN_TABLE.to_vec();
    detected_table.extend_from_slice(DETECTED_BODY);
    let file = signed_container_then_a_detected_part(&detected_table);

    let trusting = scanned_with_trust(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = scanned_with_trust(&file, CertificateTrust::Never);

    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(reported_names(&trusting), reported_names(&not_trusting));
    assert_eq!(limits_named(&trusting), limits_named(&not_trusting));
    assert!(
        reported_names(&trusting).len() >= 2,
        "the untrusted container and the part after it are both detected: {:?}",
        reported_names(&trusting)
    );
}

#[test]
fn an_executable_whose_bytes_are_produced_again_is_never_judged_for_trust() {
    let signed = ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();
    let file = ContainerWriter::new().regenerated(&signed).end().finish();
    let held_whole = scanned_with_trust_and_room(&signed, CertificateTrust::ByTrustingRules);
    assert_eq!(
        held_whole.verdict,
        Verdict::Trusted,
        "the same signed container held whole is trusted: {:?}",
        held_whole.limits
    );

    let trusting = scanned_with_trust_and_room(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = scanned_with_trust_and_room(&file, CertificateTrust::Never);

    assert_ne!(trusting.verdict, Verdict::Trusted);
    assert!(reported_names(&trusting).contains(&DETECTION));
    assert_eq!(limits_named(&trusting), Vec::<Limit>::new());
    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(reported_names(&trusting), reported_names(&not_trusting));
    assert_eq!(limits_named(&trusting), limits_named(&not_trusting));
}

fn scanned_with_a_short_trust_time(file: &[u8], cacheability: &mut Cacheability) -> ScanReport {
    let image = signed_test_container_image_builder()
        .unwrap()
        .finish()
        .unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    settings.limits.longest_certificate_trust = Some(TRUST_TIME_SHORTER_THAN_THE_TABLE);
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES),
        cacheability,
    )
}

#[test]
fn an_executable_left_untrusted_because_the_trust_time_ran_out_is_never_cacheable() {
    let signed = ContainerWriter::new()
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();
    let alone = scanned_with_a_short_trust_time(&signed, &mut Cacheability::default());
    assert_eq!(
        alone.verdict,
        Verdict::Trusted,
        "trusted alone: {:?}",
        alone.limits
    );
    let file = ContainerWriter::new()
        .stored(&signed_container_with_a_costly_table())
        .stored(&signed)
        .end()
        .finish();
    let mut cacheability = Cacheability::default();

    let report = scanned_with_a_short_trust_time(&file, &mut cacheability);

    assert_ne!(report.verdict, Verdict::Trusted);
    let signed_length = ObjectBytes::length(signed.as_slice());
    let later: Vec<bool> = cacheability
        .finished
        .iter()
        .filter(|(_, _, length)| *length == signed_length)
        .map(|(_, cacheable, _)| *cacheable)
        .collect();
    assert_eq!(
        later,
        vec![false],
        "the later executable, untrusted only because the trust time ran out, is not cacheable: {:?}",
        cacheability.finished
    );
}

fn signed_container_whose_table_leaves_content_unscanned() -> Vec<u8> {
    let table = ContainerWriter::new()
        .fact(FACT_OF_AN_ENCRYPTED_ARCHIVE)
        .end()
        .raw(&[0u8; 64])
        .finish();
    ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(&table)
        .end()
        .finish()
}

const FACT_OF_AN_ENCRYPTED_ARCHIVE: u8 = 1;

#[test]
fn a_certificate_table_that_leaves_content_unscanned_never_trusts_and_leaves_no_record() {
    let file = signed_container_whose_table_leaves_content_unscanned();

    let trusting =
        scanned_with_trust_and_facts(&file, CertificateTrust::ByTrustingRules, Facts::Gathered);
    let not_trusting =
        scanned_with_trust_and_facts(&file, CertificateTrust::Never, Facts::Gathered);

    assert_ne!(trusting.verdict, Verdict::Trusted);
    assert!(reported_names(&trusting).contains(&DETECTION));
    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(reported_names(&trusting), reported_names(&not_trusting));
    assert_eq!(limits_named(&trusting), limits_named(&not_trusting));
    assert_eq!(trusting.facts, not_trusting.facts);
    assert_eq!(
        trusting.not_scanned, not_trusting.not_scanned,
        "the table's own scan leaves no content-not-scanned record"
    );
}

const MAGIC_OF_A_KIND_NOTHING_OPENS: &[u8] = b"LHA!";

fn scanned_knowing_a_kind_nothing_opens(file: &[u8], not_scanned: NotScannedRecords) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    builder.add_type_magic(
        MagicTable::Files,
        0,
        MAGIC_OF_A_KIND_NOTHING_OPENS,
        ObjectKind::Lha,
    );
    describe(&mut builder, ObjectKind::Lha, None);
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            certificate_trust: CertificateTrust::ByTrustingRules,
            not_scanned,
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    )
}

#[test]
fn a_certificate_table_holding_a_kind_nothing_opens_never_trusts_whether_records_are_kept_or_dropped()
 {
    let mut unopened = MAGIC_OF_A_KIND_NOTHING_OPENS.to_vec();
    unopened.extend_from_slice(b" an archive nothing opens");
    let table = ContainerWriter::new()
        .stored(&unopened)
        .end()
        .raw(&[0u8; 64])
        .finish();
    let with_an_unopened_child = ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(&table)
        .end()
        .finish();
    let with_a_clean_table = signed_container_with_a_detected_part();

    for not_scanned in [NotScannedRecords::Kept, NotScannedRecords::Dropped] {
        let unopened_child =
            scanned_knowing_a_kind_nothing_opens(&with_an_unopened_child, not_scanned);
        let clean_table = scanned_knowing_a_kind_nothing_opens(&with_a_clean_table, not_scanned);

        assert_ne!(unopened_child.verdict, Verdict::Trusted, "{not_scanned:?}");
        assert!(
            reported_names(&unopened_child).contains(&DETECTION),
            "{not_scanned:?}"
        );
        assert_eq!(clean_table.verdict, Verdict::Trusted, "{not_scanned:?}");
    }
}

const FACT_OF_OVERLAPPING_PARTS: u8 = 2;
const OVERLAPPING_PARTS_ALERT: &str = "Test.Heuristics.OverlappingParts";

fn scanned_with_overlapping_parts(file: &[u8], alert_named: bool) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    if alert_named {
        builder
            .name_engine_alert(
                EngineAlert::OverlappingParts,
                OVERLAPPING_PARTS_ALERT,
                Indicator::Strong,
            )
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            facts: Facts::Gathered,
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    )
}

#[test]
fn a_fact_in_a_certificate_table_ends_trust_only_when_the_image_names_its_alert() {
    let table = ContainerWriter::new()
        .fact(FACT_OF_OVERLAPPING_PARTS)
        .end()
        .raw(&[0u8; 64])
        .finish();
    let file = ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish();

    let unnamed = scanned_with_overlapping_parts(&file, false);
    let named = scanned_with_overlapping_parts(&file, true);

    assert_eq!(unnamed.verdict, Verdict::Trusted, "{:?}", unnamed.limits);
    assert_ne!(named.verdict, Verdict::Trusted);
    assert_eq!(reported_names(&named), Vec::<&str>::new());
}

#[test]
fn a_certificate_table_whose_examination_ends_on_a_detection_is_never_cacheable() {
    let mut table = CLEAN_TABLE.to_vec();
    table.extend_from_slice(DETECTED_BODY);
    let file = ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish();
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut cacheability = Cacheability::default();

    let report = scan_with_modules(
        &image,
        &Held(&file),
        &ScanSettings::default(),
        FormatModules::new(LISTING_CERTIFICATES),
        &mut cacheability,
    );

    assert_ne!(report.verdict, Verdict::Trusted);
    let table_length = ObjectBytes::length(table.as_slice());
    let tables: Vec<bool> = cacheability
        .finished
        .iter()
        .filter(|(_, _, length)| *length == table_length)
        .map(|(_, cacheable, _)| *cacheable)
        .collect();
    assert_eq!(
        tables,
        vec![false],
        "a table whose examination a detection ended is not cacheable: {:?}",
        cacheability.finished
    );
}

struct FactsBeyondOnePerByte;

static FACTS_BEYOND_ONE_PER_BYTE: FactsBeyondOnePerByte = FactsBeyondOnePerByte;

const OUTPUTS_BEYOND_ANY_ALLOWANCE: u64 = 1 << 32;

struct UnalertedFacts {
    left: u64,
}

impl FormatModule for FactsBeyondOnePerByte {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::BinaryData]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(UnalertedFacts {
            left: OUTPUTS_BEYOND_ANY_ALLOWANCE,
        }))
    }
}

impl<'o> PartSource<'o> for UnalertedFacts {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left = self.left.saturating_sub(1);
        Ok(Some(ModuleOutput::Fact(Fact::ExternalLink)))
    }
}

const LISTING_CERTIFICATES_AND_EMITTING_FACTS: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &FACTS_BEYOND_ONE_PER_BYTE,
];

fn output_allowance_reached(file: &[u8], certificate_trust: CertificateTrust) -> Option<u64> {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust,
        ..ScanSettings::default()
    };
    settings.limits.most_uncounted_module_outputs = 0;
    let report = scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES_AND_EMITTING_FACTS),
        &mut Unobserved,
    );
    match report.completion {
        Completion::Incomplete(ScanFailure::ModuleOutputsBeyondBound { most }) => Some(most),
        _ => None,
    }
}

#[test]
fn a_rejected_certificate_table_leaves_the_output_allowance_as_with_trust_off() {
    let table_holding_more_than_its_signature = ContainerWriter::new()
        .stored(&[b't'; 4096])
        .raw(DETECTED_BODY)
        .end()
        .finish();
    let signed = ContainerWriter::new()
        .trusted_by_its_signature(&table_holding_more_than_its_signature)
        .end()
        .finish();
    let file = ContainerWriter::new()
        .stored(&signed)
        .stored(&detected_part())
        .end()
        .finish();

    let trusting = output_allowance_reached(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = output_allowance_reached(&file, CertificateTrust::Never);

    assert!(
        not_trusting.is_some(),
        "the member's facts pass the allowance"
    );
    assert_eq!(trusting, not_trusting);
}

const BASE_OUTPUT_ALLOWANCE: u64 = 100_000;
const TABLE_MEMBER_MARK: &[u8] = b"TABLEFACTS";
const FACTS_OF_THE_TABLE_MEMBER: u64 = 90_000;
const LATER_MEMBER_MARK: &[u8] = b"MEMBERFACTS";
const FACTS_OF_THE_LATER_MEMBER: u64 = 20_000;

struct FactsByMark;

static FACTS_BY_MARK: FactsByMark = FactsByMark;

impl FormatModule for FactsByMark {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut start = vec![0u8; LATER_MEMBER_MARK.len()];
        let read = object.read_at(0, &mut start).is_ok();
        let left = if read && start.starts_with(TABLE_MEMBER_MARK) {
            FACTS_OF_THE_TABLE_MEMBER
        } else if read && start.starts_with(LATER_MEMBER_MARK) {
            FACTS_OF_THE_LATER_MEMBER
        } else {
            0
        };
        Ok(Box::new(UnalertedFacts { left }))
    }
}

const LISTING_CERTIFICATES_AND_EMITTING_FACTS_BY_MARK: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &FACTS_BY_MARK,
];

fn scanned_with_a_base_output_allowance(
    file: &[u8],
    certificate_trust: CertificateTrust,
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust,
        ..ScanSettings::default()
    };
    settings.limits.most_uncounted_module_outputs = BASE_OUTPUT_ALLOWANCE;
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES_AND_EMITTING_FACTS_BY_MARK),
        &mut Unobserved,
    )
}

#[test]
fn an_accepted_certificate_table_leaves_the_output_allowance_as_with_trust_off() {
    let mut table_member = TABLE_MEMBER_MARK.to_vec();
    table_member.extend_from_slice(b" a member of the certificate table");
    let table = ContainerWriter::new()
        .stored(&table_member)
        .end()
        .raw(&[0u8; 64])
        .finish();
    let signed = ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish();
    let mut later_member = LATER_MEMBER_MARK.to_vec();
    later_member.extend_from_slice(b" a member after the signed one");
    let file = ContainerWriter::new()
        .stored(&signed)
        .stored(&later_member)
        .end()
        .finish();

    let trusting = scanned_with_a_base_output_allowance(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = scanned_with_a_base_output_allowance(&file, CertificateTrust::Never);

    assert!(
        matches!(not_trusting.completion, Completion::Complete),
        "{:?}",
        not_trusting.completion
    );
    assert!(
        matches!(trusting.completion, Completion::Complete),
        "{:?}",
        trusting.completion
    );
}

#[test]
fn a_member_of_a_certificate_table_cut_short_by_a_detection_is_never_cacheable() {
    let table = ContainerWriter::new()
        .stored(&detected_part())
        .end()
        .finish();
    let file = ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish();
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut cacheability = Cacheability::default();

    let report = scan_with_modules(
        &image,
        &Held(&file),
        &ScanSettings::default(),
        FormatModules::new(LISTING_CERTIFICATES),
        &mut cacheability,
    );

    assert_ne!(report.verdict, Verdict::Trusted);
    let member_length = ObjectBytes::length(detected_part().as_slice());
    let members: Vec<bool> = cacheability
        .finished
        .iter()
        .filter(|(_, _, length)| *length == member_length)
        .map(|(_, cacheable, _)| *cacheable)
        .collect();
    assert_eq!(
        members,
        vec![false],
        "a member whose scan a detection ended while trust was judged is not cacheable: {:?}",
        cacheability.finished
    );
}

struct UnreadableWhereTheTableStarts<'b> {
    file: &'b [u8],
    table_at: u64,
}

impl ObjectBytes for UnreadableWhereTheTableStarts<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.file)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.file.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if offset == self.table_at {
            return Err(InputError::Unreadable {
                offset,
                reason: std::io::Error::other("the certificate table cannot be read again"),
            });
        }
        self.file.read_again_at(offset, into)
    }
}

fn scanned_with_the_table_unreadable(
    file: &[u8],
    certificate_trust: CertificateTrust,
) -> ScanReport {
    let table_at = file
        .windows(CLEAN_TABLE.len())
        .position(|window| window == CLEAN_TABLE)
        .unwrap();
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &UnreadableWhereTheTableStarts {
            file,
            table_at: u64::try_from(table_at).unwrap(),
        },
        &ScanSettings {
            matching: Matching::EveryMatch,
            certificate_trust,
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    )
}

#[test]
fn a_read_that_fails_only_for_trust_declines_trust_and_the_executable_is_matched() {
    let file = signed_container_with_a_detected_part();

    let trusting = scanned_with_the_table_unreadable(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = scanned_with_the_table_unreadable(&file, CertificateTrust::Never);

    assert!(
        matches!(trusting.completion, Completion::Complete),
        "{:?}",
        trusting.completion
    );
    assert_ne!(trusting.verdict, Verdict::Trusted);
    assert!(reported_names(&trusting).contains(&DETECTION));
    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(reported_names(&trusting), reported_names(&not_trusting));
}

const FAILING_MEMBER_MARK: &[u8] = b"UNREADABLEMEMBER";

struct FailsOnItsMark;

static FAILS_ON_ITS_MARK: FailsOnItsMark = FailsOnItsMark;

impl FormatModule for FailsOnItsMark {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut start = vec![0u8; FAILING_MEMBER_MARK.len()];
        if object.read_at(0, &mut start).is_ok() && start == FAILING_MEMBER_MARK {
            return Err(ModuleError::Input(InputError::Unreadable {
                offset: 0,
                reason: std::io::Error::other("a member of the certificate table cannot be read"),
            }));
        }
        Ok(Box::new(UnalertedFacts { left: 0 }))
    }
}

const LISTING_CERTIFICATES_AND_FAILING_ON_A_MARK: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &FAILS_ON_ITS_MARK,
];

fn scanned_failing_on_a_mark(file: &[u8], certificate_trust: CertificateTrust) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &Held(file),
        &ScanSettings {
            matching: Matching::EveryMatch,
            certificate_trust,
            ..ScanSettings::default()
        },
        FormatModules::new(LISTING_CERTIFICATES_AND_FAILING_ON_A_MARK),
        &mut Unobserved,
    )
}

#[test]
fn a_failure_inside_trusts_work_declines_trust_and_the_executable_is_matched() {
    let mut failing_member = FAILING_MEMBER_MARK.to_vec();
    failing_member.extend_from_slice(b" a member of the certificate table");
    let table = ContainerWriter::new()
        .stored(&failing_member)
        .end()
        .raw(&[0u8; 64])
        .finish();
    let file = ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(&table)
        .end()
        .finish();

    let trusting = scanned_failing_on_a_mark(&file, CertificateTrust::ByTrustingRules);
    let not_trusting = scanned_failing_on_a_mark(&file, CertificateTrust::Never);

    assert!(
        matches!(trusting.completion, Completion::Complete),
        "{:?}",
        trusting.completion
    );
    assert_ne!(trusting.verdict, Verdict::Trusted);
    assert!(reported_names(&trusting).contains(&DETECTION));
    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(reported_names(&trusting), reported_names(&not_trusting));
    assert_eq!(limits_named(&trusting), limits_named(&not_trusting));
}

const AN_UNKNOWN_RECORD: &[u8] = b"?";
const BEYOND_THE_TABLE: u64 = 1 << 20;

#[test]
fn a_certificate_table_whose_walk_is_cut_short_never_trusts() {
    let nested_signed = ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();
    for (table, case) in [
        (
            ContainerWriter::new()
                .raw(AN_UNKNOWN_RECORD)
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a record the walk cannot read",
        ),
        (
            ContainerWriter::new()
                .window(BEYOND_THE_TABLE, 16)
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a part beyond the table",
        ),
        (
            ContainerWriter::new()
                .stored(&nested_signed)
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a signed object nested in the table",
        ),
    ] {
        let file = ContainerWriter::new()
            .stored(&detected_part())
            .trusted_by_its_signature(&table)
            .end()
            .finish();

        let trusting = scanned_with_trust_and_room(&file, CertificateTrust::ByTrustingRules);
        let not_trusting = scanned_with_trust_and_room(&file, CertificateTrust::Never);

        assert_ne!(trusting.verdict, Verdict::Trusted, "{case}");
        assert!(reported_names(&trusting).contains(&DETECTION), "{case}");
        assert_eq!(trusting.verdict, not_trusting.verdict, "{case}");
        assert_eq!(
            reported_names(&trusting),
            reported_names(&not_trusting),
            "{case}"
        );
    }
}

const MANY_CERTIFICATES_MARK: &[u8] = b"MANYCERTIFICATES";
const FEW_CERTIFICATES_MARK: &[u8] = b"FEWCERTIFICATES";
const CERTIFICATES_BEYOND_THE_OBJECTS_LENGTH: u64 = 10;

struct ListingCertificatesByMark;

static LISTING_CERTIFICATES_BY_MARK: ListingCertificatesByMark = ListingCertificatesByMark;

const ONLY_LISTING_CERTIFICATES_BY_MARK: &[&dyn FormatModule] = &[&LISTING_CERTIFICATES_BY_MARK];

struct CertificatesThenTrust {
    left: u64,
    every_one_read: bool,
    trusted: bool,
}

impl FormatModule for ListingCertificatesByMark {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn engine_feature_needed(&self) -> Option<EngineFeature> {
        Some(EngineFeature::ExecutableCertificates)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut start = vec![0u8; MANY_CERTIFICATES_MARK.len()];
        let read = object.read_at(0, &mut start).is_ok();
        let length = object.length();
        let left = if read && start.starts_with(MANY_CERTIFICATES_MARK) {
            length.saturating_add(CERTIFICATES_BEYOND_THE_OBJECTS_LENGTH)
        } else {
            1
        };
        Ok(Box::new(CertificatesThenTrust {
            left,
            every_one_read: false,
            trusted: false,
        }))
    }
}

impl<'o> PartSource<'o> for CertificatesThenTrust {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.left > 0 {
            self.left = self.left.saturating_sub(1);
            let certificate = EmbeddedCertificate {
                subject: [2; 20],
                serial: [2; 20],
                modulus: vec![0xc5; 128],
            };
            return Ok(Some(ModuleOutput::EmbeddedCertificate(certificate)));
        }
        if !self.every_one_read {
            self.every_one_read = true;
            return Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead));
        }
        if !self.trusted {
            self.trusted = true;
            return Ok(Some(ModuleOutput::ObjectTrusted {
                certificate_table: Part {
                    bytes: PartBytes::Produced(CLEAN_TABLE.to_vec()),
                    role: PartRole::Child { kind: None },
                },
            }));
        }
        Ok(None)
    }
}

fn scanned_listing_certificates_by_mark(file: &[u8]) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust: CertificateTrust::ByTrustingRules,
        ..ScanSettings::default()
    };
    settings.limits.most_uncounted_module_outputs = 0;
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(ONLY_LISTING_CERTIFICATES_BY_MARK),
        &mut Unobserved,
    )
}

#[test]
fn outputs_of_trusts_own_walk_beyond_the_output_allowance_decline_trust() {
    let mut beyond = MANY_CERTIFICATES_MARK.to_vec();
    beyond.extend_from_slice(b" ");
    beyond.extend_from_slice(DETECTED_BODY);
    let mut within = FEW_CERTIFICATES_MARK.to_vec();
    within.extend_from_slice(b" ");
    within.extend_from_slice(DETECTED_BODY);

    let declined = scanned_listing_certificates_by_mark(&beyond);
    let trusted = scanned_listing_certificates_by_mark(&within);

    assert!(
        matches!(declined.completion, Completion::Complete),
        "{:?}",
        declined.completion
    );
    assert_ne!(declined.verdict, Verdict::Trusted);
    assert!(reported_names(&declined).contains(&DETECTION));
    assert!(
        matches!(trusted.completion, Completion::Complete),
        "{:?}",
        trusted.completion
    );
    assert_eq!(trusted.verdict, Verdict::Trusted);
}
