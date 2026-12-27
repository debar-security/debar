#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::Fact;
use debar_formats::FormatModule;
use debar_image::{
    Category, ContainerSignature, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts,
    Image, Indicator, KindCondition, KindDescription, ObjectKind, OffsetsRecorded, OwnBytes,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SizeCondition, TypeFinding,
};
use debar_platform::input::InputError;
use debar_scan::{
    ExtraContentLimits, Facts, FormatModules, Limit, ObjectBytes, ScanReport, ScanSettings,
    ScanTime, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, DAMAGED_AFTER_THE_SCAN_TIME, GENERIC, MAGIC,
    READ_PAST_ITS_END_AFTER_THE_SCAN_TIME, RECOGNITION, TEST_CONTAINER, TEST_CONTAINER_MODULE,
    exact, test_container_image_builder,
};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const FOUND_BY_DEBAR_ALONE: ObjectKind = ObjectKind::Rar5SelfExtracting;
const ENTRY_SIZE: u32 = 4_321;
const ENTRY_DETECTION: &str = "Test.EntryPastTheAllowance";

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
    let mut builder = test_container_image_builder().unwrap();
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
    builder
        .add_container_signature(&ContainerSignature {
            name: ENTRY_DETECTION,
            indicator: Indicator::Strong,
            container: KindCondition::Kind(TEST_CONTAINER),
            container_size: SizeCondition::Any,
            entry_name: None,
            compressed_size: SizeCondition::Exactly(ENTRY_SIZE),
            real_size: SizeCondition::Any,
            encrypted: None,
            position: SizeCondition::Any,
            stated_check: None,
        })
        .unwrap();
    builder.finish().unwrap()
}

#[test]
fn an_extra_content_output_pulled_past_the_added_scan_time_names_that_limit_and_is_not_acted_on() {
    let inner = ContainerWriter::new()
        .entry_after_the_scan_time_is_spent(ENTRY_SIZE)
        .end()
        .finish();
    let report = scanned_as_extra_content(&inner);

    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::AddedScanTime),
        "{report:?}"
    );
    assert!(
        report
            .reported
            .iter()
            .all(|reported| reported.name != ENTRY_DETECTION),
        "{report:?}"
    );
}

fn scanned_as_extra_content(inner: &[u8]) -> ScanReport {
    let carrier = ContainerWriter::new().end().raw(inner).finish();
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        facts: Facts::Gathered,
        ..ScanSettings::default()
    };
    settings.limits.extra_content = ExtraContentLimits {
        longest_added_scan: ScanTime::from_milliseconds(1),
        ..ExtraContentLimits::default()
    };
    scan_with_modules(
        &image,
        &Held(&carrier),
        &settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    )
}

fn limits_named(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|event| event.limit).collect()
}

#[test]
fn a_failure_pulled_past_the_added_scan_time_is_kept_beside_that_limit() {
    let damaged = ContainerWriter::new()
        .failure_after_the_scan_time_is_spent(DAMAGED_AFTER_THE_SCAN_TIME)
        .end()
        .finish();
    let unreadable = ContainerWriter::new()
        .failure_after_the_scan_time_is_spent(READ_PAST_ITS_END_AFTER_THE_SCAN_TIME)
        .end()
        .finish();

    let report = scanned_as_extra_content(&damaged);
    assert!(
        limits_named(&report).contains(&Limit::AddedScanTime),
        "{report:?}"
    );
    assert!(
        report
            .facts
            .iter()
            .any(|found| matches!(found.fact, Fact::BrokenStructure { .. })),
        "{report:?}"
    );

    let report = scanned_as_extra_content(&unreadable);
    assert!(
        limits_named(&report).contains(&Limit::AddedScanTime),
        "{report:?}"
    );
    assert!(
        limits_named(&report).contains(&Limit::ExtraContentFailed),
        "{report:?}"
    );
}

fn parents_named_for_the_added_scan_time(first_in_the_queue: &[u8]) -> usize {
    let waiting = ContainerWriter::new().end().finish();
    let member = ContainerWriter::new()
        .end()
        .raw(first_in_the_queue)
        .raw(&waiting)
        .finish();
    let carrier = ContainerWriter::new()
        .stored(&member)
        .end()
        .raw(&waiting)
        .finish();
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings::default();
    settings.limits.extra_content = ExtraContentLimits {
        longest_added_scan: ScanTime::from_milliseconds(1),
        ..ExtraContentLimits::default()
    };

    let report = scan_with_modules(
        &image,
        &Held(&carrier),
        &settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    let mut parents_named: Vec<_> = report
        .limits
        .iter()
        .filter(|event| event.limit == Limit::AddedScanTime)
        .map(|event| event.layer)
        .collect();
    parents_named.sort_unstable();
    parents_named.dedup();
    parents_named.len()
}

#[test]
fn every_object_waiting_when_the_added_scan_time_is_spent_is_named_under_its_own_parent() {
    let failing_once_spent = ContainerWriter::new()
        .failure_after_the_scan_time_is_spent(READ_PAST_ITS_END_AFTER_THE_SCAN_TIME)
        .end()
        .finish();
    let stopped_once_spent = ContainerWriter::new()
        .scan_time_spent_while_the_walk_goes_on()
        .entry_after_the_scan_time_is_spent(ENTRY_SIZE)
        .end()
        .finish();

    assert_eq!(
        parents_named_for_the_added_scan_time(&failing_once_spent),
        3
    );
    assert_eq!(
        parents_named_for_the_added_scan_time(&stopped_once_spent),
        3
    );
}
