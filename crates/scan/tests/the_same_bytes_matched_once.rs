#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, Part,
    PartBytes, PartRole, PartSource, Stage,
};
use debar_image::{
    Category, ContentSubsignature, Expression, FoundBy, Image, ImageBuilder, Indicator,
    KindCondition, LogicalConditions, LogicalOutcome, LogicalSignature, ObjectKind, Placement,
    Subsignature,
};
use debar_scan::{
    FinishedObject, FormatModules, Matching, ObjectBytes, ObjectObserver, ScanReport, ScanSettings,
    Sight, Sighting, Unobserved, scan_with_modules,
};
use test_container::{
    GENERIC, MAGIC, TEST_CONTAINER, add_body, add_program_reading_every_byte, exact,
    test_container_image_builder,
};

const ALONE: u8 = b'A';
const STORED: u8 = b'S';
const RECORD_HEADER: u64 = 5;
const LENGTH: usize = 40_000;
const FOUND: &[u8] = b"FOUNDBODY";
const RUN: &[u8] = b"PROGRAMBODY";
const PLACED: &[u8] = b"PLACEDBODY";

struct RecordsMatchedAlone;

impl FormatModule for RecordsMatchedAlone {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        records: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Records {
            records,
            at: u64::try_from(MAGIC.len()).unwrap(),
        }))
    }
}

struct Records<'o> {
    records: Object<'o>,
    at: u64,
}

impl<'o> PartSource<'o> for Records<'o> {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.at == self.records.length() {
            return Ok(None);
        }
        let mut header = [0; 5];
        self.records.read_at(self.at, &mut header)?;
        let [role, length @ ..] = header;
        let offset = self.at + RECORD_HEADER;
        let length = u64::from(u32::from_le_bytes(length));
        self.at = offset + length;
        Ok(Some(ModuleOutput::Part(Part {
            bytes: PartBytes::Window { offset, length },
            role: if role == ALONE {
                PartRole::MatchedAlone {
                    kind: ObjectKind::BinaryData,
                }
            } else {
                PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                }
            },
        })))
    }
}

fn holding(records: &[(u8, &[u8])]) -> Vec<u8> {
    let mut container = MAGIC.to_vec();
    for (role, bytes) in records {
        container.push(*role);
        container.extend(u32::try_from(bytes.len()).unwrap().to_le_bytes());
        container.extend_from_slice(bytes);
    }
    container
}

fn bytes_with(body: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..LENGTH)
        .map(|at| u8::try_from((at * at + at / 7) % 251).unwrap())
        .collect();
    bytes.extend_from_slice(body);
    bytes
}

fn add_logical(
    builder: &mut ImageBuilder,
    name: &str,
    subsignature: Subsignature,
    conditions: &LogicalConditions,
) {
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: GENERIC,
            category: Category::Malware,
            name,
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[subsignature],
            conditions,
        })
        .unwrap();
}

fn image() -> Vec<u8> {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.Found", FOUND).unwrap();
    add_program_reading_every_byte(&mut builder, "Test.Program", RUN).unwrap();
    add_logical(
        &mut builder,
        "Test.TwoDeep",
        Subsignature::Content(ContentSubsignature {
            placement: Placement::Anywhere,
            patterns: vec![exact(PLACED)],
        }),
        &LogicalConditions {
            intermediates: vec![
                KindCondition::Kind(TEST_CONTAINER),
                KindCondition::Kind(TEST_CONTAINER),
            ],
            ..LogicalConditions::default()
        },
    );
    builder.finish().unwrap()
}

fn scanned(
    container: &[u8],
    settings: &ScanSettings<'_>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&RecordsMatchedAlone];
    scan_with_modules(
        &image,
        &container,
        settings,
        FormatModules::new(modules),
        observer,
    )
}

fn every_match() -> ScanSettings<'static> {
    ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    }
}

fn names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

fn work_on(records: &[(u8, &[u8])]) -> u64 {
    scanned(&holding(records), &every_match(), &mut Unobserved).work_spent
}

#[test]
fn bytes_that_held_nothing_are_not_matched_again() {
    let all_different: Vec<Vec<u8>> = (b'0'..b'5').map(|last| bytes_with(&[last])).collect();
    let different: Vec<(u8, &[u8])> = all_different
        .iter()
        .map(|bytes| (ALONE, bytes.as_slice()))
        .collect();
    let for_copies = work_on(&[different[0]; 5]);
    let for_different = work_on(&different);

    assert!(
        for_copies < for_different * 2 / 3,
        "five copies cost {for_copies}, five of other bytes {for_different}"
    );
}

#[test]
fn every_copy_of_bytes_that_held_something_is_matched() {
    for (body, name) in [(FOUND, "Test.Found"), (RUN, "Test.Program")] {
        let bytes = bytes_with(body);
        let report = scanned(
            &holding(&[(ALONE, bytes.as_slice()); 3]),
            &every_match(),
            &mut Unobserved,
        );
        let copies_and_the_container = [name; 4];
        assert_eq!(names(&report), copies_and_the_container);
    }
}

#[test]
fn the_same_bytes_are_matched_again_inside_other_kinds_of_object() {
    let bytes = bytes_with(PLACED);
    let inner = holding(&[(ALONE, &bytes)]);
    let report = scanned(
        &holding(&[(ALONE, &bytes), (STORED, &inner)]),
        &every_match(),
        &mut Unobserved,
    );

    assert_eq!(names(&report), ["Test.TwoDeep"]);
}

#[derive(Default)]
struct MatchedSeen(usize);

impl ObjectObserver for MatchedSeen {
    fn object_finished(&mut self, _: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        if matches!(
            sighting.sight,
            Sight::Matched {
                matched_as: ObjectKind::BinaryData,
                ..
            }
        ) {
            self.0 += 1;
        }
    }
}

#[test]
fn an_observer_of_what_is_matched_sees_every_copy() {
    let bytes = bytes_with(b"0");
    let mut seen = MatchedSeen::default();
    scanned(
        &holding(&[(ALONE, bytes.as_slice()); 3]),
        &every_match(),
        &mut seen,
    );

    assert_eq!(seen.0, 3);
}
