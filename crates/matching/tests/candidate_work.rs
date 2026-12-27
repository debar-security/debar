#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use debar_image::{
    Category, ContentSubsignature, Expression, Image, ImageBuilder, Indicator, KindDescription,
    LogicalConditions, LogicalOutcome, LogicalSignature, MaskedByte, ObjectKind, OwnBytes,
    PartMemory, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, SignatureProgramId, Subsignature,
};
use debar_matching::{
    GroupSelection, MatchedGroups, ObjectContext, PatternOutcomes, PatternRequest, PatternScan,
    PatternScanError, PatternSettings, UnwantedCategories, WorkMeter, scan_object_within,
};
use debar_platform::input::InputError;

const GENERIC: SignatureGroup = SignatureGroup(0);
const SMALL_ALLOWANCE: u64 = 100_000;
const STARTS_ALLOWED: u32 = 60_000;
const OBJECT_LENGTH: usize = 64 * 1024;
const RUN_LENGTH: usize = 64;
const HIGH_NIBBLE: u8 = 0xf0;
const ACCEPTED_BYTE: u8 = b'A';
const REFUSED_BYTE: u8 = b'1';

fn high_nibble_run() -> Pattern {
    Pattern {
        before: None,
        elements: vec![
            PatternElement::Byte(MaskedByte {
                value: ACCEPTED_BYTE & HIGH_NIBBLE,
                mask: HIGH_NIBBLE,
            });
            RUN_LENGTH
        ],
        after: None,
    }
}

fn image_of_one_signature_over_a_range(pattern: &Pattern) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: 0,
                shift: STARTS_ALLOWED,
            },
            report_rank: 0,
            pattern,
            outcome: PatternOutcome::Detection {
                name: "Test.Anchorless",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    describe_binary_data(&mut builder);
    builder.finish().unwrap()
}

fn describe_binary_data(builder: &mut ImageBuilder) {
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "BinaryData".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
}

fn request(object_length: u64) -> PatternRequest<'static> {
    PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    }
}

fn scanned(image: &Image<'_>, object: &[u8]) -> (usize, u64) {
    let mut work = WorkMeter::unlimited();
    let detections = scan_object_within(
        image,
        request(object.len() as u64),
        || Ok(None),
        object,
        &mut work,
    )
    .unwrap()
    .detections
    .len();
    (detections, work.spent())
}

#[test]
fn a_range_search_ended_by_a_match_at_its_first_start_charges_less_than_one_searched_to_its_end() {
    let image = image_of_one_signature_over_a_range(&high_nibble_run());
    let image = Image::open(&image).unwrap();

    let (found_at_first, work_found_at_first) =
        scanned(&image, &vec![ACCEPTED_BYTE; OBJECT_LENGTH]);
    let (found_nowhere, work_exhausted) = scanned(&image, &vec![REFUSED_BYTE; OBJECT_LENGTH]);

    assert_eq!((found_at_first, found_nowhere), (1, 0));
    assert!(
        work_found_at_first < work_exhausted,
        "{work_found_at_first} units for a match at the first start, {work_exhausted} for a range searched to its end"
    );
}

const MARKER: &[u8] = b"MARK";

fn image_of_a_marker_and_a_long_run_over_a_range() -> Vec<u8> {
    let marker = Pattern {
        before: None,
        elements: MARKER
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    let long_run = high_nibble_run();
    let mut builder = ImageBuilder::new();
    for (name, placement, pattern) in [
        ("Test.Marker", Placement::Anywhere, &marker),
        (
            "Test.Anchorless",
            Placement::FromStart {
                distance: 0,
                shift: STARTS_ALLOWED,
            },
            &long_run,
        ),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement,
                report_rank: 0,
                pattern,
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    describe_binary_data(&mut builder);
    builder.finish().unwrap()
}

#[test]
fn a_detection_found_before_the_work_ran_out_is_kept_when_matching_finishes() {
    let image = image_of_a_marker_and_a_long_run_over_a_range();
    let image = Image::open(&image).unwrap();
    let mut object = vec![REFUSED_BYTE; OBJECT_LENGTH];
    object[..MARKER.len()].copy_from_slice(MARKER);
    let work = WorkMeter::allowing(SMALL_ALLOWANCE);

    let mut scan = PatternScan::reusing_with_layout_for(
        &image,
        request(object.len() as u64),
        object.as_slice(),
        |_| Ok(None),
        &MatchedGroups::default(),
        &work,
    )
    .unwrap();
    scan.feed(&object).unwrap();
    work.charge(SMALL_ALLOWANCE);
    let outcomes = scan.finish().unwrap().into_outcomes().unwrap();

    assert!(work.ran_out());
    assert_eq!(outcomes.detections.len(), 1);
}

const LONGER_RUN_LENGTH: usize = 30_000;
const SHORTER_RUN_LENGTH: usize = 10_000;
const BYTE_IN_THE_GAP: u8 = b'.';
const SECOND_PART: u8 = b'Z';
const ALLOWANCES_TRIED: u64 = 40;

fn unrepeating_bytes(count: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    (0..count)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        })
        .collect()
}

fn longer_run() -> Vec<u8> {
    unrepeating_bytes(LONGER_RUN_LENGTH, 0x9e37_79b9)
}

fn shorter_run() -> Vec<u8> {
    unrepeating_bytes(SHORTER_RUN_LENGTH, 0x85eb_ca6b)
}

fn exactly(bytes: &[u8]) -> Vec<PatternElement> {
    bytes
        .iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn variable_width_first_part_then_a_second() -> Pattern {
    let mut elements = exactly(&longer_run());
    elements.push(PatternElement::Gap {
        minimum: 0,
        maximum: Some(2),
    });
    elements.extend(exactly(&shorter_run()));
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(4),
    });
    elements.extend(exactly(&[SECOND_PART]));
    Pattern {
        before: None,
        elements,
        after: None,
    }
}

fn image_of_a_marker_and_a_trigger_with_a_variable_width_first_part() -> Vec<u8> {
    let marker = Pattern {
        before: None,
        elements: MARKER
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    let mut builder = ImageBuilder::new();
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &marker,
            outcome: PatternOutcome::Detection {
                name: "Test.Marker",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder
        .add_logical_signature(&LogicalSignature {
            group: GENERIC,
            category: Category::Malware,
            name: "Test.Trigger",
            indicator: Indicator::Strong,
            outcome: LogicalOutcome::RunProgram(SignatureProgramId(0)),
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[Subsignature::Content(ContentSubsignature {
                in_either_case: false,
                placement: Placement::Anywhere,
                patterns: vec![variable_width_first_part_then_a_second()],
            })],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    describe_binary_data(&mut builder);
    builder.finish().unwrap()
}

fn marker_then_a_trigger() -> Vec<u8> {
    let mut object = MARKER.to_vec();
    object.extend(longer_run());
    object.push(BYTE_IN_THE_GAP);
    object.extend(shorter_run());
    object.push(SECOND_PART);
    object
}

fn matched_until_the_work_runs_out(
    image: &Image<'_>,
    object: &[u8],
    work: &WorkMeter,
) -> Result<PatternOutcomes, PatternScanError> {
    let mut scan = PatternScan::reusing_with_layout_for(
        image,
        request(object.len() as u64),
        object,
        |_| Ok(None),
        &MatchedGroups::default(),
        work,
    )?;
    let (marker, rest) = object.split_at(MARKER.len());
    for chunk in std::iter::once(marker).chain(rest.chunks(SHORTER_RUN_LENGTH)) {
        match scan.feed(chunk) {
            Ok(_) => {}
            Err(PatternScanError::Input(InputError::WorkSpent)) => return scan.cut_short(),
            Err(error) => return Err(error),
        }
    }
    scan.finish()?.into_outcomes()
}

#[test]
fn work_running_out_while_finding_where_a_trigger_part_started_keeps_the_earlier_detection() {
    let image = image_of_a_marker_and_a_trigger_with_a_variable_width_first_part();
    let image = Image::open(&image).unwrap();
    let object = marker_then_a_trigger();
    let (_, work_for_the_whole_scan) = scanned(&image, &object);
    let mut ran_out = 0;

    for tried in 1..ALLOWANCES_TRIED {
        let allowance = work_for_the_whole_scan * tried / ALLOWANCES_TRIED;
        let work = WorkMeter::allowing(allowance);
        let outcomes = matched_until_the_work_runs_out(&image, &object, &work)
            .unwrap_or_else(|error| panic!("allowance {allowance}: {error}"));
        assert_eq!(outcomes.detections.len(), 1, "allowance {allowance}");
        ran_out += usize::from(work.ran_out());
    }

    assert!(ran_out > 0, "no allowance ran out");
}

const REPEATED: [u8; 2] = [0x81, 0x82];
const PLACES_IN_THE_REPEATED_TEXT: u64 = (STARTS_ALLOWED / 2) as u64;

fn work_over_a_repeated_text(elements: Vec<PatternElement>) -> u64 {
    let pattern = Pattern {
        before: None,
        elements,
        after: None,
    };
    let image = image_of_one_signature_over_a_range(&pattern);
    let image = Image::open(&image).unwrap();
    let (found, work) = scanned(&image, &REPEATED.repeat(OBJECT_LENGTH / REPEATED.len()));
    assert_eq!(found, 0);
    work
}

#[test]
fn each_alternative_tried_from_many_places_is_charged_at_each_of_them() {
    let work_with = |alternatives: u8| {
        let mut elements = exactly(&REPEATED);
        elements.push(PatternElement::Choice(
            (0..alternatives)
                .map(|index| [ACCEPTED_BYTE, index].map(MaskedByte::exactly).to_vec())
                .collect(),
        ));
        work_over_a_repeated_text(elements)
    };

    let (few, many) = (work_with(2), work_with(102));

    assert!(
        many - few > 100 * PLACES_IN_THE_REPEATED_TEXT,
        "{few} units for 2 alternatives, {many} for 102"
    );
}

#[test]
fn each_range_of_ends_kept_for_the_next_part_is_charged() {
    let work_before = |maximum| {
        let mut elements = exactly(&REPEATED);
        elements.push(PatternElement::PartBreak {
            minimum: 1_000,
            maximum,
        });
        elements.extend(exactly(&[ACCEPTED_BYTE, REFUSED_BYTE]));
        work_over_a_repeated_text(elements)
    };

    let (earliest_kept, all_kept) = (work_before(None), work_before(Some(1_003)));

    assert!(
        all_kept - earliest_kept > 5 * PLACES_IN_THE_REPEATED_TEXT,
        "{earliest_kept} units with the earliest end kept, {all_kept} with every end kept"
    );
}
