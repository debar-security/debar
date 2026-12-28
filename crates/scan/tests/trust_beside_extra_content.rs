#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::{
    Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image, KindDescription,
    ObjectKind, OffsetsRecorded, OwnBytes, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, TypeFinding,
};
use debar_platform::input::InputError;
use debar_scan::{
    CertificateTrust, ExtraContentLimits, FormatModules, Limit, Matching, ObjectBytes, ScanReport,
    ScanSettings, SpillSpace, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, GENERIC, MAGIC, RECOGNITION, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER,
    TEST_CONTAINER_MODULE, add_body, exact, signed_test_container_image_builder,
};

const LISTING_CERTIFICATES: &[&dyn FormatModule] =
    &[&TEST_CONTAINER_MODULE, &SIGNED_TEST_CONTAINER_MODULE];
const FOUND_BY_DEBAR_ALONE: ObjectKind = ObjectKind::Rar5SelfExtracting;
const BODY: &[u8] = b"DETECTEDINEXTRACONTENT";
const DETECTION: &str = "Test.InExtraContent";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";
const EXTRA_BYTES_SMALLER_THAN_A_CHUNK: u64 = 4096;
const READS_OF_THE_TABLE_BEYOND_THE_REFERENCE: u32 = 16;
const TABLE_PADDING: usize = 64 * 1024;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn image() -> Vec<u8> {
    let mut builder = signed_test_container_image_builder().unwrap();
    builder.describe_object_kind(
        FOUND_BY_DEBAR_ALONE,
        KindDescription {
            format_name: "FoundByDebarAlone".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                left_for_the_full_scan: true,
                found_by: FoundBy::DebarAlone,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: TEST_CONTAINER,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::Any,
            }),
            executable: false,
        },
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(MAGIC),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: FOUND_BY_DEBAR_ALONE,
                required: None,
            }),
        })
        .unwrap();
    add_body(&mut builder, DETECTION, BODY).unwrap();
    builder.finish().unwrap()
}

fn scanned(
    file: &[u8],
    certificate_trust: CertificateTrust,
    extra: ExtraContentLimits,
) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust,
        ..ScanSettings::default()
    };
    settings.limits.extra_content = extra;
    settings.limits.most_produced_bytes_held = Some(extra.most_bytes_held);
    settings.limits.spill_space = SpillSpace::Bounded(0);
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(LISTING_CERTIFICATES),
        &mut Unobserved,
    )
}

fn names(report: &ScanReport) -> Vec<&str> {
    let mut names: Vec<_> = report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect();
    names.sort_unstable();
    names
}

fn limits_named(report: &ScanReport) -> Vec<Limit> {
    let mut limits: Vec<_> = report.limits.iter().map(|reached| reached.limit).collect();
    limits.sort_by_key(|limit| format!("{limit:?}"));
    limits.dedup();
    limits
}

fn inner_container() -> Vec<u8> {
    let mut stored = b"\x00\x00\x00\x00binary part ".to_vec();
    stored.extend_from_slice(BODY);
    ContainerWriter::new().stored(&stored).end().finish()
}

#[test]
fn a_find_by_debar_alone_inside_a_certificate_table_scans_alike_with_trust_on_and_off() {
    let table = ContainerWriter::new()
        .read_beyond_the_reference(READS_OF_THE_TABLE_BEYOND_THE_REFERENCE)
        .end()
        .raw(&inner_container())
        .raw(&vec![0; TABLE_PADDING])
        .finish();
    let file = ContainerWriter::new()
        .trusted_by_its_signature(&table)
        .end()
        .finish();

    let extra = ExtraContentLimits::default();

    let trusting = scanned(&file, CertificateTrust::ByTrustingRules, extra);
    let not_trusting = scanned(&file, CertificateTrust::Never, extra);

    assert_eq!(
        names(&trusting),
        names(&not_trusting),
        "{trusting:?}\n{not_trusting:?}"
    );
    assert!(names(&trusting).contains(&DETECTION), "{trusting:?}");
    assert_eq!(
        limits_named(&trusting),
        limits_named(&not_trusting),
        "{trusting:?}"
    );
    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(trusting.work_spent, not_trusting.work_spent);
}

#[test]
fn a_signed_executable_found_as_extra_content_never_names_the_extra_size_for_trust() {
    let signed = ContainerWriter::new()
        .stored(&{
            let mut stored = b"\x00\x00\x00\x00binary part ".to_vec();
            stored.extend_from_slice(BODY);
            stored
        })
        .trusted_with_its_table_held(CLEAN_TABLE)
        .end()
        .finish();
    let carrier = ContainerWriter::new().end().raw(&signed).finish();
    let extra = ExtraContentLimits {
        most_bytes_held: EXTRA_BYTES_SMALLER_THAN_A_CHUNK,
        ..ExtraContentLimits::default()
    };

    let trusting = scanned(&carrier, CertificateTrust::ByTrustingRules, extra);
    let not_trusting = scanned(&carrier, CertificateTrust::Never, extra);

    assert_eq!(
        names(&trusting),
        names(&not_trusting),
        "{trusting:?}\n{not_trusting:?}"
    );
    assert!(names(&trusting).contains(&DETECTION), "{trusting:?}");
    assert_eq!(trusting.verdict, not_trusting.verdict);
    for report in [&trusting, &not_trusting] {
        assert!(
            !limits_named(report).contains(&Limit::ExtraSize),
            "{report:?}"
        );
    }
    let mut trusting_but_for_the_spill_space = limits_named(&trusting);
    trusting_but_for_the_spill_space.retain(|limit| *limit != Limit::SpillSpace);
    assert_eq!(
        trusting_but_for_the_spill_space,
        limits_named(&not_trusting)
    );
    assert!(
        limits_named(&trusting).contains(&Limit::SpillSpace),
        "{trusting:?}"
    );
}
