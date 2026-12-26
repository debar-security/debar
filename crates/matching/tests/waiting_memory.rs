#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::alloc::System;

use cap::Cap;
use debar_image::{
    Category, Image, ImageBuilder, Indicator, KindDescription, MaskedByte, ObjectKind, OwnBytes,
    PartMemory, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup,
};
use debar_matching::{
    BYTES_FOR_A_WAITING_CANDIDATE, GroupSelection, MatchingBounds, ObjectContext, PatternOutcomes,
    PatternRequest, PatternScan, PatternSettings, UnwantedCategories,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const GENERIC: SignatureGroup = SignatureGroup(0);
const WAITING: [usize; 2] = [32_768, 40_000];
const PAST_THE_QUEUED_REACH: usize = 5_000;
const FED_AT_ONCE: usize = 256;

fn bytes(run: &[u8]) -> Vec<PatternElement> {
    run.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn image_of(signatures: &[Vec<PatternElement>]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    for (index, elements) in signatures.iter().enumerate() {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &Pattern {
                    before: None,
                    elements: elements.clone(),
                    after: None,
                },
                outcome: PatternOutcome::Detection {
                    name: &format!("Test.Waits-{index}"),
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "binary data".to_owned(),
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
    builder.finish().unwrap()
}

fn most_held_while_scanning(
    image: &Image<'_>,
    object: &[u8],
    waiting: u64,
) -> (usize, PatternOutcomes) {
    let bounds = MatchingBounds {
        waiting_candidates: Some(waiting),
        ..MatchingBounds::DEFAULT
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &bounds,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: u64::try_from(object.len()).unwrap(),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let up_to_the_highest_peak_so_far = ALLOCATOR
        .max_allocated()
        .saturating_sub(ALLOCATOR.allocated());
    let filled = vec![0u8; up_to_the_highest_peak_so_far];
    let before = ALLOCATOR.allocated();
    let mut scan = PatternScan::new(image, request, object, || Ok(None)).unwrap();
    for chunk in object.chunks(FED_AT_ONCE) {
        scan.feed(chunk).unwrap();
    }
    let end = scan.finish().unwrap();
    let most_held = ALLOCATOR.max_allocated().saturating_sub(before);
    drop(filled);
    (most_held, end.into_outcomes().unwrap())
}

fn waiting_for_an_absent_byte(first: &[u8], reach: u32) -> Vec<PatternElement> {
    let mut elements = bytes(first);
    elements.push(PatternElement::Gap {
        minimum: 0,
        maximum: Some(reach),
    });
    elements.extend(bytes(b"Q"));
    elements
}

#[test]
fn a_waiting_candidate_takes_no_more_memory_than_is_stated_for_it() {
    let one_signature = vec![waiting_for_an_absent_byte(b"AAAA", 900_000)];
    let many_signatures: Vec<Vec<PatternElement>> = (0..64)
        .map(|index| waiting_for_an_absent_byte(b"AAAA", 900_000 + index))
        .collect();
    for (name, signatures, at_one_position) in [
        ("many signatures", many_signatures, 64),
        ("one signature", one_signature, 1),
    ] {
        let bytes = image_of(&signatures);
        let image = Image::open(&bytes).unwrap();
        for waiting in WAITING {
            let anchored = waiting.checked_div(at_one_position).unwrap();
            let mut object = vec![b'A'; anchored.saturating_add(3)];
            object.resize(object.len().saturating_add(PAST_THE_QUEUED_REACH), b'z');
            let (none_waiting, _) = most_held_while_scanning(&image, &object, 0);
            let bound = u64::try_from(waiting).unwrap();
            let (held, outcomes) = most_held_while_scanning(&image, &object, bound);
            assert!(!outcomes.waiting_candidates_given_up, "{name}");
            let each = held.saturating_sub(none_waiting).div_ceil(waiting);
            println!("{name}, {waiting}: {each} bytes each");
            assert!(
                u64::try_from(each).unwrap() <= BYTES_FOR_A_WAITING_CANDIDATE,
                "{name}, {waiting}: {each} bytes each"
            );
        }
    }
}

#[test]
fn candidates_are_given_up_only_when_one_more_than_the_bound_would_wait() {
    const WAITING_AT_ONCE: u64 = 100;
    let bytes = image_of(&[waiting_for_an_absent_byte(b"AAAA", 900_000)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = vec![b'A'; usize::try_from(WAITING_AT_ONCE).unwrap().saturating_add(3)];
    object.resize(object.len().saturating_add(PAST_THE_QUEUED_REACH), b'z');

    for (bound, given_up) in [(WAITING_AT_ONCE, false), (WAITING_AT_ONCE - 1, true)] {
        let (_, outcomes) = most_held_while_scanning(&image, &object, bound);
        assert_eq!(
            outcomes.waiting_candidates_given_up, given_up,
            "a bound of {bound}"
        );
    }
}
