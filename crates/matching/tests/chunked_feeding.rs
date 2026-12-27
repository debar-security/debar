#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::range_plus_one
)]

use debar_image::{
    ByteSet, Category, ContentSubsignature, CountComparison, CountTest, EmbeddedObject, Expression,
    FoundAtAnOffset, HeldStarts, Hosts, Image, ImageBuilder, Indicator, KindDescription,
    LogicalConditions, LogicalOutcome, LogicalSignature, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, PartMemory, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, ReportWindows, SignatureGroup, SignatureProgramId, Subsignature, TypeFinding,
    TypingRules,
};
use debar_matching::{
    GroupSelection, MatchedGroups, MatchingBounds, ObjectContext, PatternOutcomes, PatternRequest,
    PatternScan, PatternSettings, Recording, ScanEnd, ScanProgress, UnwantedCategories, WorkMeter,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const OTHER: SignatureGroup = SignatureGroup(1);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const WHOLE_AND_SPLIT: [Option<&[usize]>; 8] = [
    None,
    Some(&[1]),
    Some(&[2]),
    Some(&[5]),
    Some(&[7, 3]),
    Some(&[13, 1]),
    Some(&[16]),
    Some(&[4096]),
];
const FOUND_KINDS: [ObjectKind; 3] = [ObjectKind::Rar, ObjectKind::Zip, ObjectKind::PosixTar];
const ALPHABET: [u8; 5] = [0x41, 0x42, 0x43, 0x2e, 0x00];
const ROUNDS: u32 = 1_000;

fn exactly(byte: u8) -> PatternElement {
    PatternElement::Byte(MaskedByte::exactly(byte))
}

fn exact_run(bytes: &[u8]) -> Vec<PatternElement> {
    bytes.iter().map(|byte| exactly(*byte)).collect()
}

fn pattern(elements: Vec<PatternElement>) -> Pattern {
    Pattern {
        before: None,
        elements,
        after: None,
    }
}

fn binary_data(recognising_types: bool) -> KindDescription {
    KindDescription {
        format_name: "binary data".to_owned(),
        groups: vec![GENERIC, OTHER],
        recognition: RecognitionRank::default(),
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types,
        },
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable: false,
    }
}

fn recognising(builder: &mut ImageBuilder) {
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.describe_object_kind(ObjectKind::BinaryData, binary_data(true));
    for (priority, kind) in (1..).zip(FOUND_KINDS) {
        builder.describe_object_kind(kind, found_at_every_offset_without_a_count(priority));
    }
}

fn found_at_every_offset_without_a_count(priority: u32) -> KindDescription {
    KindDescription {
        recognition: RecognitionRank {
            priority,
            ..RecognitionRank::default()
        },
        own_bytes: OwnBytes::NotMatched,
        found_at_an_offset: Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: ObjectKind::Rar,
                starts_before_the_match: 0,
                recorded: OffsetsRecorded::UpToTheFileCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: Hosts::Any,
        }),
        ..binary_data(false)
    }
}

fn named(image: &Image<'_>, outcomes: &PatternOutcomes) -> Vec<(String, Indicator)> {
    outcomes
        .detections
        .iter()
        .map(|detection| {
            let name = image.signature_name(detection.name).unwrap();
            (name.text, detection.indicator)
        })
        .collect()
}

fn outcomes_described(
    image: &Image<'_>,
    object: &[u8],
    chunks: &[usize],
    every_match: bool,
    bounds: &MatchingBounds,
) -> String {
    let outcomes = outcomes_fed_in_chunks(image, object, chunks, every_match, bounds);
    format!(
        "detections {:?}\ntypes {:?}\nlogical {:?}",
        named(image, &outcomes),
        outcomes.types_found,
        outcomes.logical.events
    )
}

fn outcomes_and_waiting_limit_described(
    image: &Image<'_>,
    object: &[u8],
    chunks: &[usize],
    every_match: bool,
    bounds: &MatchingBounds,
) -> String {
    let outcomes = outcomes_fed_in_chunks(image, object, chunks, every_match, bounds);
    format!(
        "detections {:?}\ntypes {:?}\nlogical {:?}\nwaiting candidates given up {}",
        named(image, &outcomes),
        outcomes.types_found,
        outcomes.logical.events,
        outcomes.waiting_candidates_given_up
    )
}

fn outcomes_fed_in_chunks(
    image: &Image<'_>,
    object: &[u8],
    chunks: &[usize],
    every_match: bool,
    bounds: &MatchingBounds,
) -> PatternOutcomes {
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(image, request, object, || Ok(None)).unwrap();
    loop {
        fed_in_chunks(&mut scan, object, chunks);
        let outcomes = match scan.finish().unwrap() {
            ScanEnd::Complete(outcomes) | ScanEnd::OutOfWork(outcomes) => outcomes,
            ScanEnd::SecondPassNeeded(second) => {
                scan = *second;
                continue;
            }
            ScanEnd::WholeObjectNeeded(waiting) => waiting
                .match_whole_object(&object)
                .unwrap()
                .into_outcomes()
                .unwrap(),
        };
        return outcomes;
    }
}

fn fed_in_chunks(scan: &mut PatternScan<'_, '_, '_>, object: &[u8], chunks: &[usize]) {
    let mut rest = object;
    let mut sizes = chunks.iter().cycle();
    while !rest.is_empty() {
        let size = (*sizes.next().unwrap()).clamp(1, rest.len());
        let (chunk, after) = rest.split_at(size);
        if scan.feed(chunk).unwrap() == ScanProgress::Stopped {
            let mut remaining = after;
            while !remaining.is_empty() {
                let (skipped, later) = remaining.split_at(remaining.len().min(4096));
                scan.feed(skipped).unwrap();
                remaining = later;
            }
            return;
        }
        rest = after;
    }
}

fn assert_the_same_whatever_the_chunks(image: &Image<'_>, object: &[u8], expected: &str) {
    let whole = [object.len()];
    for every_match in [true, false] {
        for chunks in WHOLE_AND_SPLIT.iter().map(|split| split.unwrap_or(&whole)) {
            assert_eq!(
                outcomes_described(image, object, chunks, every_match, &MatchingBounds::DEFAULT),
                expected,
                "chunks {chunks:?}, every_match {every_match}"
            );
        }
    }
}

#[test]
fn a_later_part_armed_at_the_anchor_of_an_earlier_part_is_verified_after_it_whatever_the_chunks() {
    let mut builder = ImageBuilder::new();
    builder.set_report_windows(
        GENERIC,
        ReportWindows {
            length: 41,
            overlap: 5,
        },
    );
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    let mut elements = vec![
        exactly(0x42),
        PatternElement::Gap {
            minimum: 1,
            maximum: Some(3),
        },
        exactly(0),
    ];
    elements.push(PatternElement::PartBreak {
        minimum: 2,
        maximum: Some(18),
    });
    elements.extend([
        exactly(0x42),
        exactly(0x41),
        exactly(0),
        PatternElement::Byte(MaskedByte::ANY),
        exactly(0x42),
    ]);
    let pattern = pattern(elements);
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern,
            outcome: PatternOutcome::Detection {
                name: "Test.Signature-2",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object: Vec<u8> = vec![
        0x43, 0x43, 0x2e, 0x2e, 0x2e, 0x42, 0x42, 0x42, 0x2e, 0x42, 0x42, 0x2e, 0x41, 0x43, 0x00,
        0x42, 0x41, 0x43, 0x43, 0x2e, 0x00, 0x43, 0x42, 0x2e, 0x43, 0x00, 0x41, 0x42, 0x00, 0x42,
        0x00, 0x00, 0x00, 0x43, 0x41, 0x41, 0x2e, 0x2e, 0x41, 0x2e, 0x43, 0x00, 0x2e, 0x41, 0x42,
        0x42, 0x42, 0x41, 0x00, 0x00, 0x42, 0x00, 0x00, 0x2e, 0x00, 0x41, 0x42, 0x00, 0x2e, 0x41,
        0x43, 0x43, 0x2e, 0x2e, 0x43, 0x2e, 0x2e, 0x41, 0x2e, 0x42, 0x43, 0x00, 0x2e, 0x00, 0x43,
        0x00, 0x00, 0x41, 0x2e, 0x42, 0x00, 0x41, 0x42, 0x43, 0x41, 0x00, 0x42, 0x43, 0x41, 0x00,
        0x43, 0x41, 0x41, 0x42, 0x42, 0x00, 0x42, 0x41, 0x43, 0x2e, 0x42, 0x42, 0x41, 0x42, 0x42,
        0x00, 0x41, 0x00, 0x42, 0x42, 0x00, 0x2e, 0x2e, 0x43, 0x42, 0x2e, 0x2e, 0x43, 0x2e, 0x42,
        0x2e, 0x43, 0x00, 0x43, 0x00, 0x42, 0x2e, 0x41, 0x41, 0x00, 0x2e, 0x2e, 0x42, 0x42, 0x00,
        0x43, 0x42, 0x00, 0x41, 0x43, 0x41, 0x41, 0x43, 0x41, 0x00, 0x42, 0x43, 0x42, 0x00, 0x43,
        0x2e, 0x00, 0x2e, 0x43, 0x43, 0x43, 0x43, 0x2e, 0x2e, 0x42, 0x42, 0x41, 0x2e, 0x41, 0x00,
        0x2e, 0x00, 0x2e, 0x41, 0x42, 0x00, 0x2e, 0x43, 0x42, 0x00, 0x42, 0x42, 0x42, 0x00, 0x43,
        0x2e, 0x41, 0x00, 0x00, 0x42, 0x2e, 0x2e, 0x2e, 0x2e, 0x41, 0x41, 0x00, 0x00, 0x00, 0x42,
        0x00, 0x43, 0x00, 0x00, 0x43, 0x00, 0x00, 0x2e, 0x42, 0x00, 0x43, 0x42, 0x42, 0x42, 0x42,
        0x43, 0x41, 0x42, 0x42, 0x2e, 0x42, 0x41, 0x2e, 0x41, 0x42, 0x41, 0x42, 0x41, 0x41, 0x2e,
        0x2e, 0x43, 0x00, 0x42, 0x41, 0x41, 0x2e, 0x41, 0x42, 0x43, 0x41, 0x42, 0x43, 0x42, 0x00,
        0x42, 0x41, 0x42, 0x2e, 0x2e, 0x2e, 0x2e, 0x41, 0x41, 0x43, 0x2e, 0x41, 0x43, 0x2e, 0x00,
        0x43, 0x42, 0x2e, 0x00, 0x41, 0x43, 0x41, 0x42, 0x42, 0x42, 0x43, 0x43, 0x42, 0x41, 0x2e,
        0x42, 0x2e, 0x43, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x43, 0x43, 0x2e, 0x00, 0x2e, 0x43, 0x00,
        0x42, 0x00, 0x2e, 0x41, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e, 0x00, 0x2e, 0x41,
        0x43, 0x2e, 0x2e, 0x42, 0x2e, 0x00, 0x43, 0x2e, 0x43, 0x43, 0x42, 0x42, 0x2e, 0x41, 0x41,
        0x41, 0x41, 0x42, 0x2e, 0x43, 0x43, 0x41, 0x00, 0x42, 0x2e, 0x43, 0x00, 0x2e, 0x43, 0x2e,
        0x43, 0x43, 0x2e, 0x41, 0x43, 0x2e, 0x42, 0x42, 0x42, 0x42, 0x2e, 0x41, 0x2e,
    ];
    assert_the_same_whatever_the_chunks(&image, &object, "detections []\ntypes []\nlogical []");
}

#[test]
fn a_later_part_armed_again_after_expiring_is_found_once_at_each_position_whatever_the_chunks() {
    let mut builder = ImageBuilder::new();
    builder.set_report_windows(
        RECOGNITION,
        ReportWindows {
            length: 13,
            overlap: 1,
        },
    );
    builder.set_part_memory(RECOGNITION, PartMemory::FirstAndLatestEnds { latest: 3 });
    let mut elements = vec![
        exactly(b'A'),
        PatternElement::Gap {
            minimum: 0,
            maximum: Some(3),
        },
        exactly(0),
    ];
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(6),
    });
    elements.extend(exact_run(b".."));
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern(elements),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Rar,
                required: None,
            }),
        })
        .unwrap();
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object: Vec<u8> = vec![
        0x41, 0x41, 0x43, 0x43, 0x2e, 0x00, 0x43, 0x00, 0x41, 0x41, 0x42, 0x42, 0x41, 0x43, 0x42,
        0x42, 0x43, 0x41, 0x2e, 0x43, 0x2e, 0x2e, 0x41, 0x43, 0x2e, 0x42, 0x41, 0x2e, 0x00, 0x2e,
        0x00, 0x43, 0x43, 0x2e, 0x42, 0x42, 0x42, 0x43, 0x00, 0x41, 0x41, 0x41, 0x43, 0x43, 0x41,
        0x43, 0x42, 0x41, 0x41, 0x43, 0x41, 0x43, 0x42, 0x43, 0x41, 0x41, 0x42, 0x00, 0x41, 0x00,
        0x41, 0x43, 0x41, 0x41, 0x43, 0x00, 0x2e, 0x2e, 0x42, 0x42, 0x00, 0x00, 0x43, 0x42, 0x00,
        0x41, 0x2e, 0x43, 0x42, 0x42, 0x43, 0x42, 0x41, 0x41, 0x43, 0x00, 0x41, 0x43, 0x2e, 0x41,
        0x42, 0x00, 0x00, 0x00, 0x43, 0x00, 0x41, 0x41, 0x42, 0x42, 0x00, 0x41, 0x42, 0x41, 0x42,
        0x42, 0x00, 0x41, 0x41, 0x42, 0x00, 0x43, 0x2e, 0x2e, 0x41, 0x42, 0x41, 0x42, 0x43, 0x00,
        0x41, 0x43, 0x43, 0x00, 0x42, 0x00, 0x2e, 0x42, 0x00, 0x42, 0x2e, 0x42, 0x41, 0x41, 0x2e,
        0x41, 0x2e, 0x42, 0x00, 0x00, 0x42, 0x41, 0x41, 0x2e, 0x2e, 0x43, 0x00, 0x43, 0x41, 0x2e,
        0x43, 0x2e, 0x42, 0x41, 0x43, 0x41, 0x42, 0x00, 0x2e, 0x42, 0x43, 0x2e, 0x42, 0x43, 0x42,
        0x2e, 0x43, 0x41, 0x41, 0x00, 0x42, 0x43, 0x00, 0x41, 0x00, 0x2e, 0x43, 0x43, 0x42, 0x00,
        0x2e, 0x00, 0x00, 0x00, 0x43, 0x42, 0x41, 0x43, 0x43, 0x00, 0x42, 0x00, 0x43, 0x2e, 0x43,
        0x00, 0x42, 0x2e, 0x00, 0x41, 0x43, 0x41, 0x00, 0x41, 0x43, 0x00, 0x00, 0x43, 0x2e, 0x43,
        0x43, 0x2e, 0x41, 0x00, 0x43, 0x00, 0x00, 0x42, 0x42, 0x00, 0x41, 0x42, 0x2e, 0x2e, 0x41,
        0x2e, 0x41, 0x43, 0x43, 0x43, 0x42, 0x2e, 0x42, 0x00, 0x2e, 0x42, 0x41, 0x41, 0x00, 0x42,
        0x2e, 0x41, 0x41, 0x2e, 0x00, 0x43, 0x2e, 0x43, 0x41, 0x2e, 0x2e, 0x00, 0x42, 0x43, 0x43,
        0x00, 0x00, 0x41, 0x42, 0x41, 0x41, 0x2e, 0x00, 0x42, 0x42, 0x41, 0x2e, 0x42, 0x43, 0x43,
        0x2e, 0x43, 0x41, 0x41, 0x2e, 0x2e, 0x00, 0x41, 0x00, 0x2e, 0x00,
    ];
    assert_the_same_whatever_the_chunks(
        &image,
        &object,
        "detections []\ntypes [TypeFound { kind: Rar, offset: 58, recognised_at: 66, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 62, recognised_at: 66, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 63, recognised_at: 66, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 66, recognised_at: 66, recording: NotRecorded }, TypeFound { kind: Rar, offset: 107, recognised_at: 112, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 108, recognised_at: 112, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 135, recognised_at: 143, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 142, recognised_at: 143, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 241, recognised_at: 249, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 242, recognised_at: 249, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 248, recognised_at: 249, recording: WithinTheCount }, TypeFound { kind: Rar, offset: 249, recognised_at: 249, recording: NotRecorded }]\nlogical []",
    );
}

#[test]
fn two_later_parts_armed_at_one_anchor_are_verified_in_part_order_whatever_the_chunks() {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(RECOGNITION, PartMemory::FirstAndLatestEnds { latest: 1 });
    let mut elements = exact_run(b"AB");
    elements.push(PatternElement::PartBreak {
        minimum: 3,
        maximum: Some(16),
    });
    elements.extend(exact_run(b"A\0"));
    elements.push(PatternElement::PartBreak {
        minimum: 1,
        maximum: Some(3),
    });
    elements.extend(exact_run(b"A\0C"));
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern(elements),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Rar,
                required: None,
            }),
        })
        .unwrap();
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object: Vec<u8> = vec![
        0x43, 0x42, 0x42, 0x41, 0x41, 0x43, 0x43, 0x42, 0x43, 0x43, 0x43, 0x00, 0x43, 0x2e, 0x41,
        0x41, 0x00, 0x41, 0x00, 0x00, 0x43, 0x43, 0x42, 0x42, 0x2e, 0x43, 0x43, 0x42, 0x43, 0x00,
        0x41, 0x41, 0x2e, 0x43, 0x42, 0x42, 0x42, 0x42, 0x00, 0x2e, 0x42, 0x41, 0x00, 0x42, 0x41,
        0x43, 0x42, 0x2e, 0x2e, 0x00, 0x00, 0x43, 0x00, 0x43, 0x43, 0x42, 0x00, 0x42, 0x42, 0x41,
        0x00, 0x41, 0x42, 0x43, 0x41, 0x00, 0x41, 0x41, 0x41, 0x00, 0x41, 0x2e, 0x41, 0x41, 0x42,
        0x41, 0x00, 0x43, 0x41, 0x41, 0x41, 0x00, 0x43, 0x43, 0x43, 0x43, 0x42, 0x42, 0x42, 0x00,
        0x41, 0x41, 0x43, 0x41, 0x43, 0x42, 0x2e, 0x2e, 0x43, 0x00, 0x2e, 0x00, 0x2e, 0x41, 0x00,
        0x2e, 0x41, 0x41, 0x00, 0x2e, 0x42, 0x00, 0x43, 0x43, 0x43, 0x2e, 0x41, 0x43, 0x43, 0x43,
        0x42, 0x00, 0x42, 0x00, 0x41, 0x2e, 0x2e, 0x41, 0x42, 0x43, 0x41, 0x2e, 0x43, 0x42, 0x42,
        0x43, 0x00, 0x42, 0x00, 0x00, 0x41, 0x00, 0x2e, 0x42, 0x43, 0x41, 0x00, 0x41, 0x00, 0x2e,
        0x00, 0x43, 0x00, 0x42, 0x43, 0x41, 0x43, 0x2e, 0x2e, 0x2e, 0x42, 0x41, 0x00, 0x2e, 0x00,
        0x00, 0x00, 0x43, 0x2e, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x43, 0x2e, 0x42, 0x41, 0x00, 0x2e,
        0x00, 0x00, 0x41, 0x41, 0x42, 0x41, 0x43, 0x41, 0x42, 0x43, 0x41, 0x42, 0x42, 0x41, 0x43,
        0x42, 0x42, 0x41, 0x43, 0x41, 0x42, 0x2e, 0x00, 0x2e, 0x00, 0x43, 0x42, 0x00, 0x2e, 0x00,
        0x42, 0x42, 0x00, 0x42, 0x00, 0x00, 0x00, 0x43, 0x41, 0x42, 0x42, 0x41, 0x42, 0x2e, 0x2e,
        0x41, 0x43, 0x2e, 0x00, 0x00, 0x43, 0x42, 0x41, 0x00, 0x43, 0x41, 0x2e, 0x2e, 0x43, 0x2e,
        0x42, 0x42, 0x41, 0x00, 0x41, 0x42, 0x2e, 0x43, 0x00, 0x00, 0x42, 0x42, 0x43, 0x00, 0x41,
        0x00, 0x43, 0x00, 0x41, 0x42, 0x42, 0x2e, 0x43, 0x41, 0x00, 0x43, 0x43, 0x2e, 0x41, 0x43,
        0x00, 0x41, 0x42, 0x00, 0x2e, 0x2e, 0x00, 0x00,
    ];
    assert_the_same_whatever_the_chunks(&image, &object, "detections []\ntypes []\nlogical []");
}

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound.max(1)
    }

    fn byte(&mut self) -> u8 {
        ALPHABET[self.below(ALPHABET.len() as u64) as usize]
    }
}

fn random_part(random: &mut Random) -> Vec<PatternElement> {
    let mut elements = vec![exactly(random.byte())];
    for _ in 0..1 + random.below(3) {
        if random.below(4) == 0 {
            let minimum = random.below(3) as u32;
            elements.push(PatternElement::Gap {
                minimum,
                maximum: Some(minimum + random.below(4) as u32),
            });
        }
        elements.push(exactly(random.byte()));
    }
    elements
}

fn random_signature(random: &mut Random, shared_last_parts: [[u8; 2]; 2]) -> Pattern {
    let mut elements = random_part(random);
    for _ in 1..2 + random.below(2) {
        let minimum = random.below(4) as u32;
        elements.push(PatternElement::PartBreak {
            minimum,
            maximum: (random.below(5) != 0).then(|| minimum + random.below(20) as u32),
        });
        elements.extend(random_part(random));
    }
    if random.below(2) == 0 {
        elements.push(PatternElement::PartBreak {
            minimum: 0,
            maximum: (random.below(3) != 0).then(|| 20 + random.below(60) as u32),
        });
        elements.extend(exact_run(&shared_last_parts[random.below(2) as usize]));
    }
    pattern(elements)
}

fn long_first_part_signature(random: &mut Random) -> Vec<PatternElement> {
    let mut elements = vec![exactly(random.byte()), exactly(random.byte())];
    for _ in 0..1 + random.below(3) {
        elements.push(PatternElement::Gap {
            minimum: random.below(4) as u32,
            maximum: Some(4 + random.below(120) as u32),
        });
        elements.push(exactly(random.byte()));
    }
    let minimum = random.below(4) as u32;
    elements.push(PatternElement::PartBreak {
        minimum,
        maximum: (random.below(5) != 0).then(|| minimum + random.below(300) as u32),
    });
    elements.extend((0..4).map(|_| exactly(random.byte())));
    elements
}

fn image_of_long_first_parts(random: &mut Random) -> (Vec<u8>, Vec<Vec<PatternElement>>) {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(
        GENERIC,
        PartMemory::FirstAndLatestEnds {
            latest: 1 + random.below(4) as u32,
        },
    );
    let names = ["Test.LongFirst-0", "Test.LongFirst-1"];
    let signatures: Vec<Vec<PatternElement>> = (0..1 + random.below(2))
        .map(|_| long_first_part_signature(random))
        .collect();
    for (name, elements) in names.iter().zip(&signatures) {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &pattern(elements.clone()),
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    recognising(&mut builder);
    (builder.finish().unwrap(), signatures)
}

fn object_of_parts(random: &mut Random, signatures: &[Vec<PatternElement>]) -> Vec<u8> {
    let target = 50 + random.below(8000) as usize;
    let mut object = Vec::new();
    while object.len() < target {
        let elements = &signatures[random.below(signatures.len() as u64) as usize];
        let part_break = elements
            .iter()
            .position(|element| matches!(element, PatternElement::PartBreak { .. }))
            .unwrap();
        let later_part: Vec<u8> = elements[part_break + 1..]
            .iter()
            .filter_map(|element| match element {
                PatternElement::Byte(byte) => Some(byte.value),
                _ => None,
            })
            .collect();
        if random.below(2) == 0 {
            object.extend_from_slice(&later_part);
        } else {
            for element in &elements[..part_break] {
                match element {
                    PatternElement::Byte(byte) => object.push(byte.value),
                    PatternElement::Gap { minimum, maximum } => {
                        let most = maximum.unwrap_or(*minimum);
                        let length = (*minimum
                            + random.below(u64::from(most - *minimum) + 1) as u32)
                            as usize;
                        let gap_start = object.len();
                        object.resize(gap_start + length, BYTE_NO_PATTERN_HOLDS);
                        if length >= later_part.len() && random.below(2) == 0 {
                            let at = gap_start
                                + random.below((length - later_part.len() + 1) as u64) as usize;
                            object[at..at + later_part.len()].copy_from_slice(&later_part);
                        }
                    }
                    _ => {}
                }
            }
        }
        let filler = if random.below(5) == 0 { 2500 } else { 400 };
        object.resize(
            object.len() + random.below(filler) as usize,
            BYTE_NO_PATTERN_HOLDS,
        );
    }
    object
}

fn random_image(random: &mut Random) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let finds_types = random.below(2) == 0;
    let group = if finds_types { RECOGNITION } else { GENERIC };
    builder.set_report_windows(
        group,
        ReportWindows {
            length: 10 + random.below(60) as u32,
            overlap: 1 + random.below(8) as u32,
        },
    );
    builder.set_part_memory(
        group,
        if random.below(3) == 0 {
            PartMemory::EarliestEnd
        } else {
            PartMemory::FirstAndLatestEnds {
                latest: 1 + random.below(4) as u32,
            }
        },
    );
    let shared_last_parts = [
        [random.byte(), random.byte()],
        [random.byte(), random.byte()],
    ];
    let names = [
        "Test.Chained-0",
        "Test.Chained-1",
        "Test.Chained-2",
        "Test.Chained-3",
    ];
    for (index, name) in names.iter().enumerate().take(1 + random.below(4) as usize) {
        let outcome = if finds_types {
            PatternOutcome::TypeFound(TypeFinding {
                found: FOUND_KINDS[index % FOUND_KINDS.len()],
                required: None,
            })
        } else {
            PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            }
        };
        builder
            .add_pattern_signature(&PatternSignature {
                group,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &random_signature(random, shared_last_parts),
                outcome,
            })
            .unwrap();
    }
    recognising(&mut builder);
    builder.finish().unwrap()
}

#[test]
fn chained_signatures_give_the_whole_object_outcome_whatever_the_chunks() {
    let mut random = Random(0x5eed);
    for round in 0..ROUNDS {
        let bytes = random_image(&mut random);
        let image = Image::open(&bytes).unwrap();
        let object: Vec<u8> = (0..50 + random.below(400)).map(|_| random.byte()).collect();
        for every_match in [true, false] {
            let whole = outcomes_described(
                &image,
                &object,
                &[object.len()],
                every_match,
                &MatchingBounds::DEFAULT,
            );
            for chunks in WHOLE_AND_SPLIT.iter().flatten() {
                assert_eq!(
                    outcomes_described(
                        &image,
                        &object,
                        chunks,
                        every_match,
                        &MatchingBounds::DEFAULT
                    ),
                    whole,
                    "round {round}, chunks {chunks:?}, every_match {every_match}, object {object:02x?}"
                );
            }
        }
    }
}

#[test]
fn a_shared_last_part_of_two_signatures_is_verified_in_one_order_however_it_was_found() {
    let mut builder = ImageBuilder::new();
    for (first_part, found) in [(b"ABAB", ObjectKind::Rar), (b"BABA", ObjectKind::Zip)] {
        let mut elements = exact_run(first_part);
        elements.push(PatternElement::PartBreak {
            minimum: 0,
            maximum: Some(40),
        });
        elements.extend(exact_run(b"C."));
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &pattern(elements),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = vec![b'-'; 32];
    object[2..6].copy_from_slice(b"BABA");
    object[10..14].copy_from_slice(b"ABAB");
    object[30..32].copy_from_slice(b"C.");
    let whole = outcomes_described(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(whole.contains("Rar") && whole.contains("Zip"), "{whole}");
    assert_the_same_whatever_the_chunks(&image, &object, &whole);
}

const BYTE_NO_PATTERN_HOLDS: u8 = b'z';
const ROOM_FOR_PROGRAMS_TO_REST: usize = 17 * 1024;

const RESTING_ROUNDS: u32 = if cfg!(debug_assertions) { 60 } else { ROUNDS };

fn assert_resting_gives_the_outcome_of_a_scan_too_short_to_rest(
    image: &Image<'_>,
    object: &[u8],
    random_chunk: usize,
    round: u32,
) {
    let mut followed_by_room = object.to_vec();
    followed_by_room.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    let through_every_table_again = MatchingBounds {
        second_pass_programs: Some(0),
        ..MatchingBounds::DEFAULT
    };
    for (every_match, bounds) in [
        (true, &MatchingBounds::DEFAULT),
        (false, &MatchingBounds::DEFAULT),
        (true, &through_every_table_again),
    ] {
        let too_short_to_rest =
            outcomes_described(image, object, &[object.len()], every_match, bounds);
        for chunks in [
            &[followed_by_room.len()][..],
            &[1],
            &[random_chunk],
            &[7, 3],
            &[13, 1],
            &[4096],
        ] {
            assert_eq!(
                outcomes_described(image, &followed_by_room, chunks, every_match, bounds),
                too_short_to_rest,
                "round {round}, chunks {chunks:?}, every_match {every_match}, object {object:02x?}"
            );
        }
    }
}

#[test]
fn programs_put_to_rest_while_much_is_left_to_scan_give_the_outcome_of_a_scan_too_short_to_rest_them()
 {
    let mut random = Random(0x0a57);
    for round in 0..RESTING_ROUNDS {
        let (bytes, object) = match round % 3 {
            0 => {
                let bytes = random_image(&mut random);
                let object: Vec<u8> = (0..50 + random.below(6000))
                    .map(|_| random.byte())
                    .collect();
                (bytes, object)
            }
            1 => {
                let (bytes, signatures) = image_of_long_first_parts(&mut random);
                let object = object_of_parts(&mut random, &signatures);
                (bytes, object)
            }
            _ => {
                let (bytes, parts_of) = image_of_far_reaching_later_parts(&mut random);
                let object = object_of_scattered_parts(&mut random, &parts_of);
                (bytes, object)
            }
        };
        let image = Image::open(&bytes).unwrap();
        let random_chunk = 1 + random.below(64) as usize;
        assert_resting_gives_the_outcome_of_a_scan_too_short_to_rest(
            &image,
            &object,
            random_chunk,
            round,
        );
    }
}

fn far_reaching_later_parts_signature(random: &mut Random) -> Vec<Vec<PatternElement>> {
    let mut first = vec![exactly(random.byte() | 0x40), exactly(random.byte())];
    for _ in 0..random.below(3) {
        first.push(PatternElement::Gap {
            minimum: random.below(3) as u32,
            maximum: Some(3 + random.below(40) as u32),
        });
        first.push(exactly(random.byte()));
    }
    if random.below(2) == 0 {
        first.extend((0..2).map(|_| exactly(random.byte())));
    }
    let mut second: Vec<PatternElement> = (0..4).map(|_| exactly(random.byte())).collect();
    if random.below(3) != 0 {
        second.push(PatternElement::Gap {
            minimum: 0,
            maximum: Some(20 + random.below(400) as u32),
        });
        second.push(exactly(random.byte()));
    }
    let mut parts = vec![first, second];
    if random.below(3) == 0 {
        let mut third: Vec<PatternElement> = (0..4).map(|_| exactly(random.byte())).collect();
        if random.below(2) == 0 {
            third.push(PatternElement::Gap {
                minimum: 0,
                maximum: Some(20 + random.below(400) as u32),
            });
            third.push(exactly(random.byte()));
        }
        parts.push(third);
    }
    parts
}

fn image_of_far_reaching_later_parts(
    random: &mut Random,
) -> (Vec<u8>, Vec<Vec<Vec<PatternElement>>>) {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(
        GENERIC,
        PartMemory::FirstAndLatestEnds {
            latest: 1 + random.below(3) as u32,
        },
    );
    if random.below(2) == 0 {
        builder.set_report_windows(
            GENERIC,
            ReportWindows {
                length: 500 + random.below(2000) as u32,
                overlap: 1 + random.below(400) as u32,
            },
        );
    }
    let names = ["Test.FarLater-0", "Test.FarLater-1", "Test.FarLater-2"];
    let parts_of: Vec<Vec<Vec<PatternElement>>> = (0..1 + random.below(3))
        .map(|_| far_reaching_later_parts_signature(random))
        .collect();
    for (name, parts) in names.iter().zip(&parts_of) {
        let mut elements = Vec::new();
        for (at, part) in parts.iter().enumerate() {
            if at > 0 {
                let minimum = random.below(4) as u32;
                elements.push(PatternElement::PartBreak {
                    minimum,
                    maximum: (at == 1 || random.below(2) == 0)
                        .then(|| minimum + random.below(300) as u32),
                });
            }
            elements.extend(part.iter().cloned());
        }
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &pattern(elements),
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    recognising(&mut builder);
    (builder.finish().unwrap(), parts_of)
}

fn realise(random: &mut Random, elements: &[PatternElement], object: &mut Vec<u8>) {
    for element in elements {
        match element {
            PatternElement::Byte(byte) => object.push(byte.value),
            PatternElement::Gap { minimum, maximum } => {
                let most = maximum.unwrap_or(*minimum);
                let length = *minimum + random.below(u64::from(most - *minimum) + 1) as u32;
                for _ in 0..length {
                    object.push(if random.below(8) == 0 {
                        random.byte()
                    } else {
                        BYTE_NO_PATTERN_HOLDS
                    });
                }
            }
            _ => {}
        }
    }
}

fn object_of_scattered_parts(
    random: &mut Random,
    parts_of: &[Vec<Vec<PatternElement>>],
) -> Vec<u8> {
    let target = 50 + random.below(9000) as usize;
    let mut object = Vec::new();
    while object.len() < target {
        let parts = &parts_of[random.below(parts_of.len() as u64) as usize];
        let part = &parts[random.below(parts.len() as u64) as usize];
        realise(random, part, &mut object);
        let filler = [0, 3, 30, 300, 2500][random.below(5) as usize];
        object.resize(
            object.len() + random.below(filler + 1) as usize,
            BYTE_NO_PATTERN_HOLDS,
        );
    }
    object
}

#[test]
fn a_later_part_held_back_until_its_earlier_part_is_found_is_found_after_it_in_the_same_stretch() {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    let mut elements = exact_run(b"PART");
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: None,
    });
    elements.extend(exact_run(b"TAIL"));
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern(elements),
            outcome: PatternOutcome::Detection {
                name: "Test.Held-1",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = b"TAIL".to_vec();
    object.resize(6000, BYTE_NO_PATTERN_HOLDS);
    object.extend_from_slice(b"PART TAIL");
    object.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    let found = outcomes_described(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(found.contains("Test.Held-1"), "{found}");
    assert_the_same_whatever_the_chunks(&image, &object, &found);
}

#[test]
fn a_first_part_still_unread_when_a_lone_later_part_is_verified_chains_with_a_later_one() {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    let mut first: Vec<u8> = b"HEAD".to_vec();
    first.extend((0..46u32).map(|index| b'a' + (index % 26) as u8));
    first.extend_from_slice(b"TAIL");
    first.extend((0..146u32).map(|index| b'a' + (index % 26) as u8));
    let mut elements = exact_run(&first);
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(2000),
    });
    elements.extend(exact_run(b"TAIL"));
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern(elements),
            outcome: PatternOutcome::Detection {
                name: "Test.LookBack-1",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = first.clone();
    object.resize(3000, BYTE_NO_PATTERN_HOLDS);
    object.extend_from_slice(&first);
    object.resize(10_000, BYTE_NO_PATTERN_HOLDS);
    object.extend_from_slice(&first);
    object.resize(object.len() + 10, BYTE_NO_PATTERN_HOLDS);
    object.extend_from_slice(b"TAIL");
    object.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    let found = outcomes_described(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(found.contains("Test.LookBack-1"), "{found}");
    assert_the_same_whatever_the_chunks(&image, &object, &found);
}

fn assert_the_same_in_chunks_of_every_size(
    image: &Image<'_>,
    object: &[u8],
    bounds: &MatchingBounds,
    every_match: bool,
    expected: &str,
) {
    for size in 1..=object.len() {
        assert_eq!(
            outcomes_and_waiting_limit_described(image, object, &[size], every_match, bounds),
            expected,
            "chunks of {size}, every_match {every_match}"
        );
    }
}

fn add_detection(builder: &mut ImageBuilder, name: &str, elements: Vec<PatternElement>) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern(elements),
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
}

fn elements_waiting_far_for_the_last_part() -> Vec<PatternElement> {
    let mut elements = exact_run(b"HEAD");
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(100),
    });
    elements.extend(exact_run(b"MIDL"));
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: None,
    });
    elements.extend(exact_run(b"FARX"));
    elements.push(PatternElement::Gap {
        minimum: 0,
        maximum: Some(200),
    });
    elements.push(exactly(b'Q'));
    elements
}

fn image_waiting_far_for_its_last_part() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    add_detection(
        &mut builder,
        "Test.WaitsFar-1",
        elements_waiting_far_for_the_last_part(),
    );
    recognising(&mut builder);
    builder.finish().unwrap()
}

fn object_holding(placed: &[(usize, &[u8])]) -> Vec<u8> {
    let mut object = Vec::new();
    for (at, bytes) in placed {
        object.resize(*at, BYTE_NO_PATTERN_HOLDS);
        object.extend_from_slice(bytes);
    }
    object
}

#[test]
fn far_reaching_candidates_are_given_up_at_the_same_stream_positions_whatever_the_chunks() {
    let bytes = image_waiting_far_for_its_last_part();
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[
        (0, &b"HEAD"[..]),
        (14, b"MIDL"),
        (200, b"HEAD"),
        (300, b"FARX"),
        (310, b"HEAD"),
        (320, b"HEAD"),
        (330, b"HEAD"),
        (340, b"HEAD"),
        (360, b"MIDL"),
        (900, b"FARX"),
        (950, b"Q"),
    ]);
    object.resize(1200, BYTE_NO_PATTERN_HOLDS);
    let bounds = MatchingBounds {
        queued_reach: Some(128),
        waiting_candidates: Some(2),
        ..MatchingBounds::DEFAULT
    };
    for every_match in [true, false] {
        let whole = outcomes_and_waiting_limit_described(
            &image,
            &object,
            &[object.len()],
            every_match,
            &bounds,
        );
        assert!(whole.ends_with("given up true"), "{whole}");
        assert_the_same_in_chunks_of_every_size(&image, &object, &bounds, every_match, &whole);
    }
}

const TIGHT_ROUNDS: u32 = if cfg!(debug_assertions) { 90 } else { ROUNDS };

fn assert_a_tightly_bounded_scan_is_the_same_whatever_the_chunks(random: &mut Random) {
    let state = random.0;
    let (bytes, object) = if random.below(3) == 0 {
        let (bytes, signatures) = image_of_long_first_parts(random);
        let object = object_of_parts(random, &signatures);
        (bytes, object)
    } else {
        let (bytes, parts_of) = image_of_far_reaching_later_parts(random);
        let object = object_of_scattered_parts(random, &parts_of);
        (bytes, object)
    };
    let image = Image::open(&bytes).unwrap();
    let bounds = MatchingBounds {
        queued_reach: Some([16, 64, 256][random.below(3) as usize]),
        waiting_candidates: Some(1 + random.below(6)),
        ..MatchingBounds::DEFAULT
    };
    let mut followed_by_room = object.clone();
    followed_by_room.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    let random_chunks = [
        1 + random.below(64) as usize,
        1 + random.below(3000) as usize,
    ];
    for scanned in [&object, &followed_by_room] {
        for every_match in [true, false] {
            let whole = outcomes_and_waiting_limit_described(
                &image,
                scanned,
                &[scanned.len()],
                every_match,
                &bounds,
            );
            for chunks in [&[1][..], &[7, 3], &random_chunks, &[4096]] {
                assert_eq!(
                    outcomes_and_waiting_limit_described(
                        &image,
                        scanned,
                        chunks,
                        every_match,
                        &bounds
                    ),
                    whole,
                    "state {state:#x}, {} bytes, chunks {chunks:?}, every_match {every_match}, {bounds:?}",
                    scanned.len()
                );
            }
        }
    }
}

#[test]
fn tight_bounds_give_the_whole_object_outcome_whatever_the_chunks_with_and_without_programs_at_rest()
 {
    let mut random = Random(0x5e11);
    for _ in 0..TIGHT_ROUNDS {
        assert_a_tightly_bounded_scan_is_the_same_whatever_the_chunks(&mut random);
    }
}

#[test]
fn a_candidate_found_past_the_stop_is_never_counted_as_waiting_whatever_the_chunks() {
    const AN_ARRIVAL_PAST_THE_STOP: u64 = 0xe858_cd4a_7cb8_a9a9;
    assert_a_tightly_bounded_scan_is_the_same_whatever_the_chunks(&mut Random(
        AN_ARRIVAL_PAST_THE_STOP,
    ));
}

fn first_parts_left_after_a_detection() -> Vec<u8> {
    let mut object = object_holding(&[
        (0, &b"HEAD"[..]),
        (14, b"MIDL"),
        (200, b"HEAD"),
        (4200, b"FARX"),
        (4300, b"Q"),
        (4350, b"FARX"),
        (4420, b"HEAD"),
        (4430, b"HEAD"),
        (4440, b"HEAD"),
        (4450, b"HEAD"),
    ]);
    object.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    object
}

#[test]
fn a_first_part_at_rest_when_its_signature_is_detected_is_never_held_again_whatever_the_chunks() {
    let bytes = image_waiting_far_for_its_last_part();
    let image = Image::open(&bytes).unwrap();
    let object = first_parts_left_after_a_detection();
    let bounds = MatchingBounds {
        queued_reach: Some(128),
        waiting_candidates: Some(2),
        ..MatchingBounds::DEFAULT
    };
    for every_match in [true, false] {
        for chunks in [&[object.len()][..], &[1], &[7, 3], &[4096], &[5000]] {
            let found =
                outcomes_and_waiting_limit_described(&image, &object, chunks, every_match, &bounds);
            assert!(
                found.contains("Test.WaitsFar-1") && found.ends_with("given up false"),
                "chunks {chunks:?}, every_match {every_match}: {found}"
            );
        }
    }
}

const LETTERS_IN_BOTH_CASES: [u8; 5] = *b"AaBb.";
const VARIED_ROUNDS: u32 = if cfg!(debug_assertions) { 150 } else { 4_000 };

fn one_of<T: Copy>(random: &mut Random, choices: &[T]) -> T {
    choices[random.below(choices.len() as u64) as usize]
}

fn varied_part(random: &mut Random, alphabet: &[u8]) -> Vec<PatternElement> {
    let folded = random.below(5) == 0;
    let mut elements = vec![exactly(one_of(random, alphabet))];
    for _ in 1..one_of(random, &[1, 2, 2, 4, 5, 6, 9]) {
        let byte = one_of(random, alphabet);
        elements.push(if folded && byte.is_ascii_alphabetic() {
            PatternElement::Byte(MaskedByte {
                value: byte & 0xdf,
                mask: 0xdf,
            })
        } else {
            exactly(byte)
        });
    }
    for _ in 0..one_of(random, &[0, 0, 1, 1, 2]) {
        let minimum = random.below(4) as u32;
        let further = one_of(random, &[4, 30, 130, 400]);
        elements.push(PatternElement::Gap {
            minimum,
            maximum: Some(minimum + random.below(further) as u32),
        });
        for _ in 0..one_of(random, &[1, 1, 2, 4]) {
            elements.push(exactly(one_of(random, alphabet)));
        }
    }
    elements
}

fn varied_pattern(random: &mut Random, parts: &[Vec<PatternElement>]) -> Vec<PatternElement> {
    let mut elements = Vec::new();
    for at in 0..one_of(random, &[1, 2, 2, 3, 3, 4]) {
        if at > 0 {
            let least_below = one_of(random, &[1, 4, 40, 300, 300]);
            let minimum = random.below(least_below) as u32;
            let further = one_of(random, &[2, 2, 5, 60, 400, 3000]);
            elements.push(PatternElement::PartBreak {
                minimum,
                maximum: (random.below(3) != 0).then(|| minimum + random.below(further) as u32),
            });
        }
        elements.extend_from_slice(&parts[random.below(parts.len() as u64) as usize]);
    }
    elements
}

fn varied_placement(random: &mut Random) -> Placement {
    match random.below(6) {
        0 => Placement::FromStart {
            distance: random.below(300) as u32,
            shift: one_of(random, &[0, 0, 3, 500]),
        },
        1 => Placement::BeforeEnd {
            distance: 20 + random.below(900) as u32,
            shift: random.below(300) as u32,
        },
        _ => Placement::Anywhere,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeMarks {
    None,
    OverRangesOfStarts,
}

fn add_type_mark(
    builder: &mut ImageBuilder,
    placement: Placement,
    elements: Vec<PatternElement>,
    found: ObjectKind,
) -> bool {
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement,
            report_rank: 0,
            pattern: &pattern(elements),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found,
                required: None,
            }),
        })
        .is_ok()
}

fn range_of_starts(random: &mut Random) -> Placement {
    let shift = one_of(random, &[1, 40, 700, 4_095, 4_096, 9_000]);
    if random.below(4) == 0 {
        Placement::BeforeEnd {
            distance: shift + 20 + random.below(900) as u32,
            shift,
        }
    } else {
        Placement::FromStart {
            distance: one_of(random, &[0, 0, 1, 300]),
            shift,
        }
    }
}

fn varied_image(random: &mut Random, marks: TypeMarks) -> (Vec<u8>, Vec<Vec<PatternElement>>) {
    let alphabet = if random.below(2) == 0 {
        ALPHABET
    } else {
        LETTERS_IN_BOTH_CASES
    };
    loop {
        let parts: Vec<Vec<PatternElement>> = (0..1 + random.below(6))
            .map(|_| varied_part(random, &alphabet))
            .collect();
        let mut builder = ImageBuilder::new();
        builder.set_part_memory(
            GENERIC,
            if random.below(4) == 0 {
                PartMemory::EarliestEnd
            } else {
                PartMemory::FirstAndLatestEnds {
                    latest: 1 + random.below(5) as u32,
                }
            },
        );
        if random.below(2) == 0 {
            builder.set_report_windows(
                GENERIC,
                ReportWindows {
                    length: 40 + random.below(2000) as u32,
                    overlap: 1 + random.below(30) as u32,
                },
            );
        }
        let mut patterns = Vec::new();
        let mut accepted = true;
        for index in 0..one_of(random, &[1, 2, 3, 6, 12]) {
            let elements = varied_pattern(random, &parts);
            accepted &= builder
                .add_pattern_signature(&PatternSignature {
                    group: GENERIC,
                    category: one_of(
                        random,
                        &[
                            Category::Malware,
                            Category::Malware,
                            Category::Malware,
                            Category::PotentiallyUnwanted,
                        ],
                    ),
                    placement: varied_placement(random),
                    report_rank: 0,
                    pattern: &pattern(elements.clone()),
                    outcome: PatternOutcome::Detection {
                        name: &format!("Test.Varied-{index}"),
                        indicator: one_of(random, &[Indicator::Strong, Indicator::Weak]),
                    },
                })
                .is_ok();
            patterns.push(elements);
        }
        for index in 0..random.below(3) {
            let counted: Vec<Vec<PatternElement>> =
                (0..2).map(|_| varied_pattern(random, &parts)).collect();
            accepted &= builder
                .add_logical_signature(&LogicalSignature {
                    group: GENERIC,
                    category: Category::Malware,
                    name: &format!("Test.Counted-{index}"),
                    indicator: Indicator::Strong,
                    outcome: LogicalOutcome::Detection,
                    expression: &both_counted_past(random.below(3) as u32),
                    subsignatures: &counted
                        .iter()
                        .map(|elements| anywhere(elements.clone()))
                        .collect::<Vec<_>>(),
                    conditions: &LogicalConditions::default(),
                })
                .is_ok();
            patterns.extend(counted);
        }
        if marks == TypeMarks::OverRangesOfStarts {
            for index in 0..1 + random.below(4) as usize {
                let elements = varied_pattern(random, &parts);
                let placement = if index > 0 && random.below(2) == 0 {
                    Placement::Anywhere
                } else {
                    range_of_starts(random)
                };
                let found = FOUND_KINDS[index % FOUND_KINDS.len()];
                accepted &= add_type_mark(&mut builder, placement, elements.clone(), found);
                patterns.push(elements);
            }
        }
        recognising(&mut builder);
        if accepted && let Ok(image) = builder.finish() {
            return (image, patterns);
        }
    }
}

fn anywhere(elements: Vec<PatternElement>) -> Subsignature {
    Subsignature::Content(ContentSubsignature {
        placement: Placement::Anywhere,
        patterns: vec![pattern(elements)],
    })
}

fn both_counted_past(count: u32) -> Expression {
    let counted = |index| {
        Box::new(Expression::Subsignature {
            index,
            count: Some(CountTest {
                comparison: CountComparison::MoreThan(count),
                distinct_at_least: 0,
            }),
        })
    };
    Expression::All(counted(0), counted(1))
}

fn varied_object(random: &mut Random, patterns: &[Vec<PatternElement>]) -> Vec<u8> {
    let most = one_of(random, &[60, 400, 2000, 6000]);
    let target = random.below(most) as usize;
    let most_filler = one_of(random, &[0, 3, 30, 700]);
    let mut object = Vec::new();
    while object.len() < target {
        let elements = &patterns[random.below(patterns.len() as u64) as usize];
        let whole = random.below(3) == 0;
        for part in elements.split(|element| matches!(element, PatternElement::PartBreak { .. })) {
            if whole || random.below(2) == 0 {
                realise(random, part, &mut object);
            }
            let filler = random.below(most_filler + 1) as usize;
            object.resize(object.len() + filler, BYTE_NO_PATTERN_HOLDS);
        }
    }
    if random.below(2) == 0 {
        object.truncate(target);
    }
    let damaged_one_in = one_of(random, &[12, 60, u64::MAX, u64::MAX]);
    for byte in &mut object {
        if random.below(damaged_one_in) == 0 {
            *byte = BYTE_NO_PATTERN_HOLDS;
        }
    }
    if random.below(3) == 0 {
        object.resize(
            object.len() + ROOM_FOR_PROGRAMS_TO_REST,
            BYTE_NO_PATTERN_HOLDS,
        );
    }
    object.push(BYTE_NO_PATTERN_HOLDS);
    object
}

fn assert_alike_up_to_the_stop(one: &str, other: &str, case: &str) {
    let split = |described: &str| -> (Vec<String>, Vec<String>) {
        described
            .lines()
            .map(str::to_owned)
            .partition(|line| line.starts_with("types "))
    };
    let ((types, rest), (other_types, other_rest)) = (split(one), split(other));
    assert_eq!(rest, other_rest, "{case}");
    let finds = |types: &[String]| types.concat().trim_end_matches(']').to_owned();
    let (finds, other_finds) = (finds(&types), finds(&other_types));
    assert!(
        finds.starts_with(&other_finds) || other_finds.starts_with(&finds),
        "{case}: {finds} and {other_finds}"
    );
}

fn assert_a_varied_scan_is_the_same_whatever_the_chunks(random: &mut Random, marks: TypeMarks) {
    let state = random.0;
    let (bytes, patterns) = varied_image(random, marks);
    let image = Image::open(&bytes).unwrap();
    let object = varied_object(random, &patterns);
    let bounds = MatchingBounds {
        queued_reach: Some(one_of(random, &[8, 16, 64, 256, 4096])),
        waiting_candidates: one_of(random, &[Some(1), Some(2), Some(5), Some(40), None]),
        ..MatchingBounds::DEFAULT
    };
    let nothing_waits = MatchingBounds {
        queued_reach: None,
        waiting_candidates: None,
        ..MatchingBounds::DEFAULT
    };
    let random_chunks = [
        1 + random.below(64) as usize,
        1 + random.below(5000) as usize,
    ];
    for every_match in [true, false] {
        let described = |chunks: &[usize]| {
            outcomes_and_waiting_limit_described(&image, &object, chunks, every_match, &bounds)
        };
        let whole = described(&[object.len()]);
        if whole.ends_with("given up false") {
            let with_nothing_waiting = outcomes_and_waiting_limit_described(
                &image,
                &object,
                &[object.len()],
                every_match,
                &nothing_waits,
            );
            let case = format!(
                "state {state:#x}, every_match {every_match}, {bounds:?} against no waiting"
            );
            if every_match {
                assert_eq!(with_nothing_waiting, whole, "{case}");
            } else {
                assert_alike_up_to_the_stop(&with_nothing_waiting, &whole, &case);
            }
        }
        for chunks in [&[1][..], &[5], &[250], &random_chunks, &[4096], &[4099]] {
            assert_eq!(
                described(chunks),
                whole,
                "state {state:#x}, {} bytes, chunks {chunks:?}, every_match {every_match}, {bounds:?}",
                object.len()
            );
        }
    }
}

#[test]
fn varied_signatures_give_the_whole_object_outcome_whatever_the_chunks() {
    let mut random = Random(0x000f_eed5);
    for _ in 0..VARIED_ROUNDS {
        assert_a_varied_scan_is_the_same_whatever_the_chunks(&mut random, TypeMarks::None);
    }
}

#[test]
fn type_marks_over_ranges_of_starts_give_the_whole_object_outcome_whatever_the_chunks() {
    let mut random = Random(0x0007_9e5a);
    for _ in 0..VARIED_ROUNDS {
        assert_a_varied_scan_is_the_same_whatever_the_chunks(
            &mut random,
            TypeMarks::OverRangesOfStarts,
        );
    }
}

#[test]
fn type_marks_over_a_range_are_found_in_their_places_among_the_others_whatever_the_chunks() {
    let of_two_lengths = || {
        let mut mark = exact_run(b"RS");
        mark.push(PatternElement::Choice(vec![
            b"FX".map(MaskedByte::exactly).to_vec(),
            b"FXFX".map(MaskedByte::exactly).to_vec(),
        ]));
        mark
    };
    for ranged in [exact_run(b"RSFX"), of_two_lengths()] {
        let mut builder = ImageBuilder::new();
        let first_kilobytes = Placement::FromStart {
            distance: 0,
            shift: 9_000,
        };
        for (placement, mark, found) in [
            (first_kilobytes, ranged, FOUND_KINDS[0]),
            (Placement::Anywhere, exact_run(b"ZSFX"), FOUND_KINDS[1]),
        ] {
            let accepted = add_type_mark(&mut builder, placement, mark, found);
            assert!(accepted);
        }
        recognising(&mut builder);
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();
        let mut object = object_holding(&[
            (10, &b"RSFX"[..]),
            (50, b"ZSFX"),
            (54, b"RSFX"),
            (4_090, b"ZSFX"),
            (4_094, b"RSFXRSFX"),
            (8_996, b"ZSFXRSFXRSFX"),
            (12_000, b"ZSFX"),
        ]);
        object.resize(13_000, BYTE_NO_PATTERN_HOLDS);
        let outcomes = outcomes_fed_in_chunks(
            &image,
            &object,
            &[object.len()],
            true,
            &MatchingBounds::DEFAULT,
        );
        let found: Vec<(ObjectKind, u64)> = outcomes
            .types_found
            .iter()
            .map(|found| (found.kind, found.offset))
            .collect();
        let expected = [
            (0, 10),
            (1, 50),
            (0, 54),
            (1, 4_090),
            (0, 4_094),
            (0, 4_098),
            (1, 8_996),
            (0, 9_000),
            (1, 12_000),
        ];
        assert_eq!(found, expected.map(|(kind, at)| (FOUND_KINDS[kind], at)));
        let whole = outcomes_described(
            &image,
            &object,
            &[object.len()],
            true,
            &MatchingBounds::DEFAULT,
        );
        assert_the_same_whatever_the_chunks(&image, &object, &whole);
    }
}

fn assert_tightly_bounded_in_chunks_of_every_size(
    image: &[u8],
    object: &[u8],
    queued_reach: u64,
    waiting_candidates: u64,
    given_up: bool,
) {
    let image = Image::open(image).unwrap();
    let bounds = MatchingBounds {
        queued_reach: Some(queued_reach),
        waiting_candidates: Some(waiting_candidates),
        ..MatchingBounds::DEFAULT
    };
    for every_match in [true, false] {
        for size in 1..=object.len() {
            assert_eq!(
                outcomes_fed_in_chunks(&image, object, &[size], every_match, &bounds)
                    .waiting_candidates_given_up,
                given_up,
                "chunks of {size}, every_match {every_match}"
            );
        }
    }
}

fn image_detecting(placed: &[(Placement, Vec<PatternElement>)]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    for (index, (placement, elements)) in placed.iter().enumerate() {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: *placement,
                report_rank: 0,
                pattern: &pattern(elements.clone()),
                outcome: PatternOutcome::Detection {
                    name: &format!("Test.Placed-{index}"),
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    recognising(&mut builder);
    builder.finish().unwrap()
}

fn gap(minimum: u32, maximum: u32) -> PatternElement {
    PatternElement::Gap {
        minimum,
        maximum: Some(maximum),
    }
}

fn part_break(minimum: u32, maximum: u32) -> PatternElement {
    PatternElement::PartBreak {
        minimum,
        maximum: Some(maximum),
    }
}

#[test]
fn a_position_whose_neighbours_differ_never_becomes_a_candidate_whatever_the_chunks() {
    let mut elements = exact_run(b"BBBBB");
    elements.extend([gap(3, 188), exactly(b'Q')]);
    let image = image_detecting(&[(Placement::Anywhere, elements)]);
    let mut object = b"BBBBB".to_vec();
    object.resize(17, BYTE_NO_PATTERN_HOLDS);
    assert_tightly_bounded_in_chunks_of_every_size(&image, &object, 16, 1, false);
}

#[test]
fn a_run_of_near_misses_past_the_default_bound_hides_no_detection_whatever_the_chunks() {
    let mut elements = exact_run(b"BBBBB");
    elements.extend([gap(0, 210_000), exactly(b'Q')]);
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = b"BBBBBz".repeat(32_753);
    object.resize(object.len() + 5000, BYTE_NO_PATTERN_HOLDS);
    object.push(b'Q');
    object.resize(object.len() + 20, BYTE_NO_PATTERN_HOLDS);
    for chunk in [object.len(), 131_072, 4096, 1460] {
        let found = outcomes_and_waiting_limit_described(
            &image,
            &object,
            &[chunk],
            true,
            &MatchingBounds::DEFAULT,
        );
        assert!(
            found.contains("Test.Placed-0") && found.ends_with("given up false"),
            "chunks of {chunk}: {found}"
        );
    }
}

#[test]
fn a_position_between_two_stretches_a_later_part_may_start_in_is_treated_alike_whatever_the_chunks()
{
    let mut elements = exact_run(b"HEAD");
    elements.push(part_break(100, 101));
    elements.extend(exact_run(b"XY"));
    elements.extend([gap(0, 200), exactly(b'Q')]);
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[
        (0, b"HEAD"),
        (50, b"HEAD"),
        (120, b"XY"),
        (130, b"XY"),
        (155, b"XY"),
    ]);
    object.resize(600, BYTE_NO_PATTERN_HOLDS);
    let bounds = MatchingBounds {
        queued_reach: Some(64),
        waiting_candidates: Some(1),
        ..MatchingBounds::DEFAULT
    };
    for every_match in [true, false] {
        let whole = outcomes_and_waiting_limit_described(
            &image,
            &object,
            &[object.len()],
            every_match,
            &bounds,
        );
        assert_the_same_in_chunks_of_every_size(&image, &object, &bounds, every_match, &whole);
    }
}

#[test]
fn a_placed_signature_whose_anchor_is_absent_never_waits_whatever_the_chunks() {
    let placed: Vec<(Placement, Vec<PatternElement>)> = [10, 20]
        .map(|distance| {
            let mut elements = exact_run(b"ABCD");
            elements.extend([gap(0, 100), exactly(b'Q')]);
            (Placement::FromStart { distance, shift: 0 }, elements)
        })
        .into();
    let image = image_detecting(&placed);
    assert_tightly_bounded_in_chunks_of_every_size(
        &image,
        &[BYTE_NO_PATTERN_HOLDS; 200],
        16,
        1,
        false,
    );
}

fn fed_until_stopped(image: &Image<'_>, object: &[u8], chunk_length: usize) -> Option<usize> {
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: false,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(image, request, object, || Ok(None)).unwrap();
    object
        .chunks(chunk_length)
        .position(|chunk| scan.feed(chunk).unwrap() == ScanProgress::Stopped)
        .map(|chunk| (chunk + 1) * chunk_length)
}

#[test]
fn a_scan_that_stops_at_its_first_detection_stops_when_only_far_reaching_candidates_follow() {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    builder.set_report_windows(
        GENERIC,
        ReportWindows {
            length: 5000,
            overlap: 100,
        },
    );
    add_detection(&mut builder, "Test.Near-1", exact_run(b"NEAR"));
    let mut far = exact_run(b"FARX");
    far.extend([gap(0, 9000), exactly(b'Q')]);
    add_detection(&mut builder, "Test.Far-1", far);
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = b"NEAR".to_vec();
    object.extend(b"FARXzzzzzzzz".repeat(20_000));
    let fed = fed_until_stopped(&image, &object, 4096);
    assert!(
        fed.is_some_and(|fed| fed <= 5 * 4096),
        "stopped after {fed:?}"
    );
}

const LEAST_LEFT_FOR_A_PROGRAM_TO_REST: usize = 1 << 14;
const CHUNKS_WITHIN_AND_PAST_A_STRETCH: [&[usize]; 6] =
    [&[1 << 20], &[1], &[7, 3], &[300], &[4096], &[5000]];

fn assert_never_given_up(image: &[u8], object: &[u8]) {
    let image = Image::open(image).unwrap();
    let bounds = MatchingBounds {
        queued_reach: Some(128),
        waiting_candidates: Some(2),
        ..MatchingBounds::DEFAULT
    };
    for every_match in [true, false] {
        for chunks in CHUNKS_WITHIN_AND_PAST_A_STRETCH {
            let outcomes = outcomes_fed_in_chunks(&image, object, chunks, every_match, &bounds);
            assert!(
                !outcomes.waiting_candidates_given_up,
                "chunks {chunks:?}, every_match {every_match}"
            );
        }
    }
}

fn first_parts_behind_a_waiting_part(resting_from: usize) -> Vec<u8> {
    let mut object = object_holding(&[
        (0, b"HEAD"),
        (14, b"MIDL"),
        (resting_from, b"HEAD"),
        (resting_from + 100, b"FARX"),
        (resting_from + 110, b"HEAD"),
        (resting_from + 120, b"HEAD"),
        (resting_from + 130, b"HEAD"),
    ]);
    object.resize(
        resting_from + LEAST_LEFT_FOR_A_PROGRAM_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    object
}

#[test]
fn a_deferred_first_part_rests_by_what_is_left_after_it_whatever_the_chunks() {
    assert_never_given_up(
        &image_waiting_far_for_its_last_part(),
        &first_parts_behind_a_waiting_part(200),
    );
}

#[test]
fn a_first_part_that_adds_nothing_rests_by_what_is_left_after_it_whatever_the_chunks() {
    let mut elements = exact_run(b"HEAD");
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: None,
    });
    elements.extend(exact_run(b"FARX"));
    elements.extend([gap(0, 200), exactly(b'Q')]);
    assert_never_given_up(
        &image_detecting(&[(Placement::Anywhere, elements)]),
        &first_parts_behind_a_waiting_part(200),
    );
}

#[test]
fn a_first_part_at_rest_when_its_subsignature_is_counted_out_is_never_held_again() {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    builder
        .add_logical_signature(&LogicalSignature {
            group: GENERIC,
            category: Category::Malware,
            name: "Test.CountedOut-1",
            indicator: Indicator::Strong,
            outcome: LogicalOutcome::Detection,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[anywhere(elements_waiting_far_for_the_last_part())],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    recognising(&mut builder);
    assert_never_given_up(
        &builder.finish().unwrap(),
        &first_parts_left_after_a_detection(),
    );
}

#[test]
fn a_first_part_found_again_while_at_rest_keeps_no_earlier_end_from_being_remembered() {
    let mut elements = exact_run(b"HEAD");
    elements.push(part_break(20, 100));
    elements.extend(exact_run(b"MIDL"));
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[
        (0, b"HEAD"),
        (200, b"HEAD"),
        (210, b"HEAD"),
        (214, b"HEAD"),
        (228, b"MIDL"),
    ]);
    object.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );
    let whole = outcomes_described(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(whole.contains("Test.Placed-0"), "{whole}");
    assert_the_same_whatever_the_chunks(&image, &object, &whole);
}

#[test]
fn a_later_part_found_before_its_earlier_stretch_is_searched_too_whatever_the_chunks() {
    let mut elements = exact_run(b"AB");
    elements.push(PatternElement::Choice(vec![
        [
            &[MaskedByte::exactly(b'A'), MaskedByte::exactly(b'B')][..],
            &[MaskedByte::ANY; 6],
        ]
        .concat(),
        vec![MaskedByte::exactly(b'C')],
    ]));
    elements.push(part_break(0, 3));
    elements.extend(exact_run(b"XY"));
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[(500, b"ABABC.XY")]);
    object.resize(1000, BYTE_NO_PATTERN_HOLDS);
    let whole = outcomes_described(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(whole.contains("Test.Placed-0"), "{whole}");
    assert_the_same_whatever_the_chunks(&image, &object, &whole);
}

#[test]
fn a_far_reaching_candidate_of_a_detected_signature_never_waits_whatever_the_chunks() {
    let mut elements = exact_run(b"AAAA");
    elements.extend([gap(0, 9000), exactly(b'Q')]);
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[(1, b"AAAAzQ"), (100, b"AAAA")]);
    object.resize(9500, BYTE_NO_PATTERN_HOLDS);
    object.extend(b"AAAAz".repeat(6));
    object.resize(60_000, BYTE_NO_PATTERN_HOLDS);
    let bounds = MatchingBounds {
        waiting_candidates: Some(2),
        ..MatchingBounds::DEFAULT
    };
    for every_match in [true, false] {
        for chunks in CHUNKS_WITHIN_AND_PAST_A_STRETCH {
            let found =
                outcomes_and_waiting_limit_described(&image, &object, chunks, every_match, &bounds);
            assert!(
                found.contains("Test.Placed-0") && found.ends_with("given up false"),
                "chunks {chunks:?}, every_match {every_match}: {found}"
            );
        }
    }
}

#[test]
fn an_object_shorter_than_the_last_placed_anchor_is_scanned_to_its_end() {
    let bytes = image_detecting(&[
        (
            Placement::FromStart {
                distance: 5000,
                shift: 0,
            },
            exact_run(b"ABCD"),
        ),
        (Placement::Anywhere, exact_run(b"NEAR")),
    ]);
    let image = Image::open(&bytes).unwrap();
    let object = object_holding(&[(20, b"NEAR")]);
    let whole = outcomes_described(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(whole.contains("Test.Placed-1"), "{whole}");
    assert_the_same_whatever_the_chunks(&image, &object, &whole);
}

#[test]
fn a_scan_waits_for_no_more_than_128_kib_before_it_places_signatures() {
    const START_AWAITED: usize = 128 * 1024;
    let mut builder = ImageBuilder::new();
    builder.set_report_windows(
        GENERIC,
        ReportWindows {
            length: 5000,
            overlap: 100,
        },
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: 900_000,
                shift: 0,
            },
            report_rank: 0,
            pattern: &pattern(exact_run(b"ABCD")),
            outcome: PatternOutcome::Detection {
                name: "Test.PlacedFar-1",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    add_detection(&mut builder, "Test.Near-1", exact_run(b"NEAR"));
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = b"NEAR".to_vec();
    object.resize(1_000_000, BYTE_NO_PATTERN_HOLDS);
    let fed = fed_until_stopped(&image, &object, 4096);
    assert_eq!(fed, Some(START_AWAITED));
}

#[test]
fn a_byte_beside_a_short_anchor_is_awaited_however_far_it_may_lie_whatever_the_chunks() {
    let any = PatternElement::Byte(MaskedByte::ANY);
    let mut checked_after = exact_run(b"AB");
    checked_after.extend(vec![any.clone(); 125]);
    checked_after.push(exactly(b'C'));
    let mut checked_before = vec![exactly(b'C')];
    checked_before.extend(vec![any; 127]);
    checked_before.extend(exact_run(b"AB"));
    for mut elements in [checked_after, checked_before] {
        elements.extend([gap(0, 300), exactly(b'Q')]);
        let image = image_detecting(&[(Placement::Anywhere, elements)]);
        let mut object = object_holding(&[(200, b"AB")]);
        object.resize(900, BYTE_NO_PATTERN_HOLDS);
        assert_tightly_bounded_in_chunks_of_every_size(&image, &object, 16, 0, false);
    }
}

#[test]
fn a_longer_anchor_ending_past_the_last_placed_one_is_ruled_out_too() {
    let mut far = exact_run(b"ABCD");
    far.extend([gap(0, 300), exactly(b'Q')]);
    let image = image_detecting(&[
        (
            Placement::FromStart {
                distance: 20,
                shift: 0,
            },
            far,
        ),
        (
            Placement::FromStart {
                distance: 21,
                shift: 0,
            },
            exact_run(b"XY"),
        ),
    ]);
    let mut object = object_holding(&[(20, b"ABCE")]);
    object.resize(600, BYTE_NO_PATTERN_HOLDS);
    assert_tightly_bounded_in_chunks_of_every_size(&image, &object, 16, 0, false);
}

fn units_spent(elements: Vec<PatternElement>, object: &[u8]) -> u64 {
    units_spent_on(&image_detecting(&[(Placement::Anywhere, elements)]), object)
}

fn units_spent_on(bytes: &[u8], object: &[u8]) -> u64 {
    let image = Image::open(bytes).unwrap();
    let work = WorkMeter::unlimited();
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::reusing_with_layout_for(
        &image,
        request,
        object,
        |_| Ok(None),
        &MatchedGroups::default(),
        &work,
    )
    .unwrap();
    fed_in_chunks(&mut scan, object, &[object.len()]);
    scan.finish().unwrap();
    work.spent()
}

const UNITS_FOR_SEARCHING_40_000_BYTES_AGAIN: u64 = 1_000;

#[test]
fn searching_again_for_a_later_part_is_charged_by_the_bytes_searched() {
    let mut object = object_holding(&[(0, b"HEAD"), (45_000, b"Q")]);
    object.resize(50_000, BYTE_NO_PATTERN_HOLDS);
    let with_a_break_of = |most| {
        let mut elements = exact_run(b"HEAD");
        elements.extend([gap(0, 48_000), exactly(b'Q'), part_break(0, most)]);
        elements.extend(exact_run(b"XY"));
        elements
    };
    let mut early = object.clone();
    early[1..4].copy_from_slice(b"EAD");
    early[5] = b'Q';
    let searching_little = units_spent(with_a_break_of(10), &early);
    let searching_much = units_spent(with_a_break_of(44_000), &early);
    assert!(
        searching_much >= searching_little + UNITS_FOR_SEARCHING_40_000_BYTES_AGAIN,
        "{searching_much} units against {searching_little}"
    );
}

#[test]
fn searching_again_for_a_first_part_at_rest_is_charged_by_the_bytes_searched() {
    let mut object = object_holding(&[
        (0, b"HEAD"),
        (14, b"MIDL"),
        (200, b"HEAD"),
        (45_000, b"MIDL"),
    ]);
    object.resize(70_000, BYTE_NO_PATTERN_HOLDS);
    let with_a_break_of = |most| {
        let mut elements = exact_run(b"HEAD");
        elements.push(part_break(0, most));
        elements.extend(exact_run(b"MIDL"));
        elements.push(part_break(0, 5));
        elements.extend(exact_run(b"NEVER"));
        elements
    };
    let searching_little = units_spent(with_a_break_of(100), &object);
    let searching_much = units_spent(with_a_break_of(60_000), &object);
    assert!(
        searching_much >= searching_little + UNITS_FOR_SEARCHING_40_000_BYTES_AGAIN,
        "{searching_much} units against {searching_little}"
    );
}

#[test]
fn parts_found_at_one_position_are_verified_in_the_order_found_however_far_they_reach() {
    let mut elements = exact_run(b"AA");
    elements.push(part_break(22, 24));
    elements.extend(exact_run(b"AAA"));
    elements.push(gap(1, 2));
    elements.extend(exact_run(b"AAAA"));
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
    add_detection(&mut builder, "Test.OneOrder-1", elements);
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object = b"AAzAAzzzzzzzzzzzzzzzzzzzzzzAAAzAAAA";
    for queued_reach in [None, Some(4096), Some(8), Some(0)] {
        let bounds = MatchingBounds {
            queued_reach,
            ..MatchingBounds::DEFAULT
        };
        for size in 1..=object.len() {
            let found =
                outcomes_and_waiting_limit_described(&image, object, &[size], true, &bounds);
            assert!(
                found.contains("Test.OneOrder-1"),
                "queued reach {queued_reach:?}, chunks of {size}: {found}"
            );
        }
    }
}

const SHARED_PART_ROUNDS: u32 = if cfg!(debug_assertions) { 40 } else { 600 };

fn image_of_shared_parts(random: &mut Random) -> (Vec<u8>, Vec<Vec<PatternElement>>) {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(
        GENERIC,
        PartMemory::FirstAndLatestEnds {
            latest: 1 + random.below(4) as u32,
        },
    );
    let lengths = [2, 4, 4, 5];
    let shared: Vec<Vec<u8>> = (0..1 + random.below(3))
        .map(|_| {
            (0..one_of(random, &lengths))
                .map(|_| random.byte())
                .collect()
        })
        .collect();
    let mut parts: Vec<Vec<PatternElement>> = shared.iter().map(|part| exact_run(part)).collect();
    for index in 0..20 + random.below(60) {
        let own = [
            b'0' + (index / 10) as u8,
            b'0' + (index % 10) as u8,
            b'#',
            b'#',
        ];
        let shared = &shared[random.below(shared.len() as u64) as usize];
        let (first, later) = if random.below(2) == 0 {
            (exact_run(shared), exact_run(&own))
        } else {
            (exact_run(&own), exact_run(shared))
        };
        let mut elements = first;
        elements.push(PatternElement::PartBreak {
            minimum: 0,
            maximum: (random.below(3) == 0).then(|| random.below(600) as u32),
        });
        elements.extend(later);
        let name = format!("Test.Shared-{index}");
        if random.below(2) == 0 {
            add_detection(&mut builder, &name, elements);
        } else {
            builder
                .add_logical_signature(&LogicalSignature {
                    group: GENERIC,
                    category: Category::Malware,
                    name: &name,
                    indicator: Indicator::Strong,
                    outcome: LogicalOutcome::Detection,
                    expression: &both_counted_past(0),
                    subsignatures: &[anywhere(elements), anywhere(exact_run(&own))],
                    conditions: &LogicalConditions::default(),
                })
                .unwrap();
        }
        parts.push(exact_run(&own));
    }
    recognising(&mut builder);
    (builder.finish().unwrap(), parts)
}

#[test]
fn many_signatures_sharing_a_part_are_each_found_as_when_no_program_rests() {
    let mut random = Random(0x5a5a);
    for round in 0..SHARED_PART_ROUNDS {
        let (bytes, parts) = image_of_shared_parts(&mut random);
        let image = Image::open(&bytes).unwrap();
        let mut object = Vec::new();
        let target = 50 + random.below(9000) as usize;
        while object.len() < target {
            let part = if random.below(2) == 0 {
                &parts[0]
            } else {
                &parts[random.below(parts.len() as u64) as usize]
            };
            realise(&mut random, part, &mut object);
            let filler = one_of(&mut random, &[0, 3, 30, 200]);
            let filler = random.below(filler + 1) as usize;
            object.resize(object.len() + filler, BYTE_NO_PATTERN_HOLDS);
        }
        let random_chunk = 1 + random.below(64) as usize;
        assert_resting_gives_the_outcome_of_a_scan_too_short_to_rest(
            &image,
            &object,
            random_chunk,
            round,
        );
    }
}

fn numbered(index: u32) -> [u8; 4] {
    [
        b'0' + (index / 1000 % 10) as u8,
        b'0' + (index / 100 % 10) as u8,
        b'0' + (index / 10 % 10) as u8,
        b'0' + (index % 10) as u8,
    ]
}

fn followed_far_away_by(first: Vec<PatternElement>, later: &[u8]) -> Vec<PatternElement> {
    let mut elements = first;
    elements.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: None,
    });
    elements.extend(exact_run(later));
    elements
}

const SHARING_A_SHORT_ANCHOR_AT_REST: u32 = 20;
const SHARING_IT_AWAKE_BEYOND_A_LISTS_ROOM: u32 = 5_000;

#[test]
fn programs_too_many_to_list_beside_a_few_at_rest_cost_no_more_at_every_position() {
    let sharing = |awake: u32| {
        let mut builder = ImageBuilder::new();
        let beginning = |beside: u8| {
            vec![
                exactly(b'A'),
                exactly(b'B'),
                PatternElement::Byte(MaskedByte::ANY),
                exactly(beside),
            ]
        };
        for index in 0..SHARING_A_SHORT_ANCHOR_AT_REST {
            let elements = followed_far_away_by(beginning(b'C'), &numbered(index));
            add_detection(&mut builder, &format!("Test.Rests-{index}"), elements);
        }
        for index in 0..awake {
            let beside = 0x80 | (index % 0x80) as u8;
            let elements = followed_far_away_by(beginning(beside), &numbered(index));
            add_detection(&mut builder, &format!("Test.Awake-{index}"), elements);
        }
        recognising(&mut builder);
        builder.finish().unwrap()
    };
    let object = b"ABxC".repeat(1 << 14);

    let alone = units_spent_on(&sharing(0), &object);
    let beside_many = units_spent_on(&sharing(SHARING_IT_AWAKE_BEYOND_A_LISTS_ROOM), &object);

    assert!(
        beside_many <= alone.saturating_mul(4),
        "{beside_many} units beside many, {alone} without them"
    );
}

const FIRST_SHARED: [u8; 4] = [0xc3, 0x5e, 0x5d, 0xb4];
const LATER_SHARED: [u8; 4] = [0xd9, 0x5a, 0xc1, 0x98];
const AFTER_THE_FIRST_SHARED: [u8; 3] = [0x00, 0x20, 0x65];
const RESTING_ON_EACH_SHARED_PART: u32 = 18;
const MAKING_A_LONGER_ANCHOR_COMMONER: u32 = 120;

fn image_of_parts_waking_a_listed_successor(waking: usize) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    let mut signatures = Vec::new();
    for index in 0..RESTING_ON_EACH_SHARED_PART {
        signatures.push(followed_far_away_by(
            exact_run(&FIRST_SHARED),
            &numbered(index),
        ));
        signatures.push(followed_far_away_by(
            exact_run(&numbered(1_000 + index)),
            &LATER_SHARED,
        ));
    }
    let [_, second, third, fourth] = FIRST_SHARED;
    for (after, first_number) in AFTER_THE_FIRST_SHARED
        .into_iter()
        .take(waking)
        .zip((2_000..).step_by(1_000))
    {
        for index in 0..MAKING_A_LONGER_ANCHOR_COMMONER {
            signatures.push(followed_far_away_by(
                exact_run(&[second, third, fourth, after]),
                &numbered(first_number + index),
            ));
        }
        let mut wakes = exact_run(&FIRST_SHARED);
        wakes.push(exactly(after));
        signatures.push(followed_far_away_by(wakes, &LATER_SHARED));
    }
    for (identifier, elements) in (0..).zip(signatures) {
        builder
            .add_logical_signature(&LogicalSignature {
                group: GENERIC,
                category: Category::Malware,
                name: &format!("Test.Listed-{identifier}"),
                indicator: Indicator::Strong,
                outcome: LogicalOutcome::RunProgram(SignatureProgramId(identifier)),
                expression: &Expression::Subsignature {
                    index: 0,
                    count: None,
                },
                subsignatures: &[anywhere(elements)],
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
    }
    recognising(&mut builder);
    builder.finish().unwrap()
}

#[test]
fn a_part_found_through_a_list_of_awake_programs_wakes_its_successor() {
    let mut first_then_later = FIRST_SHARED.to_vec();
    first_then_later.extend(b"zz");
    first_then_later.extend(LATER_SHARED);
    first_then_later.extend(b"zz");
    for waking in 1..=AFTER_THE_FIRST_SHARED.len() {
        let bytes = image_of_parts_waking_a_listed_successor(waking);
        let image = Image::open(&bytes).unwrap();
        let mut object = first_then_later.repeat(200);
        for (after, later_parts) in AFTER_THE_FIRST_SHARED.into_iter().take(waking).zip(1..) {
            object.extend(FIRST_SHARED);
            object.push(after);
            for _ in 0..later_parts {
                object.extend(LATER_SHARED);
                object.push(b'z');
            }
            object.extend(first_then_later.repeat(3));
        }
        assert_resting_gives_the_outcome_of_a_scan_too_short_to_rest(&image, &object, 129, 0);
    }
}

#[derive(Clone, Copy)]
enum Letters {
    AsWritten,
    InEitherCase,
}

fn run_of(bytes: &[u8], letters: Letters) -> Vec<PatternElement> {
    const EVERY_BIT_BUT_THE_CASE: u8 = 0xdf;
    bytes
        .iter()
        .map(|byte| match letters {
            Letters::InEitherCase if byte.is_ascii_alphabetic() => {
                PatternElement::Byte(MaskedByte {
                    value: byte & EVERY_BIT_BUT_THE_CASE,
                    mask: EVERY_BIT_BUT_THE_CASE,
                })
            }
            Letters::InEitherCase | Letters::AsWritten => exactly(*byte),
        })
        .collect()
}

const WAKING_PART: &[u8] = b"Wake";

#[test]
fn a_part_found_in_the_tables_wakes_its_successor_left_out_of_a_list() {
    for letters in [Letters::AsWritten, Letters::InEitherCase] {
        let mut builder = ImageBuilder::new();
        for index in 0..RESTING_ON_EACH_SHARED_PART {
            let waits = followed_far_away_by(exact_run(&numbered(index)), &LATER_SHARED);
            add_detection(&mut builder, &format!("Test.Waits-{index}"), waits);
        }
        let wakes = followed_far_away_by(run_of(WAKING_PART, letters), &LATER_SHARED);
        add_detection(&mut builder, "Test.Woken", wakes);
        recognising(&mut builder);
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();

        let mut object = LATER_SHARED.repeat(2_000);
        object.extend(WAKING_PART);
        object.extend(LATER_SHARED);
        object.resize(ROOM_FOR_PROGRAMS_TO_REST * 2, BYTE_NO_PATTERN_HOLDS);

        let found = outcomes_described(
            &image,
            &object,
            &[object.len()],
            true,
            &MatchingBounds::DEFAULT,
        );
        assert!(found.contains("Test.Woken"), "{found}");
    }
}

const LIST_ROUNDS: u32 = if cfg!(debug_assertions) { 4 } else { 40 };
const TOO_SHORT_FOR_PROGRAMS_TO_REST: usize = 12_000;
const MOST_TIMES_VISITING_EVERY_PROGRAM: u64 = 2;
const ANCHORS_TO_SHARE: [&[u8]; 5] = [b"AB", b"CD", b"KLMN", b"PQRS", b"EF"];
const BEFORE_THE_WAKING_PARTS: &[u8] = b"UVUV";

fn own_part(index: u32) -> [u8; 5] {
    let seven_bits = |shift: u32| 0x80 | ((index >> shift) & 0x7f) as u8;
    [b'Y', seven_bits(0), seven_bits(7), 0xff, b'#']
}

fn waking_part(index: u32) -> [u8; 4] {
    [
        0xc0 | ((index / 64) & 63) as u8,
        0x81 | (index & 63) as u8,
        0xf5,
        0xe1,
    ]
}

struct SharedByMany {
    image: Vec<u8>,
    shared: Vec<&'static [u8]>,
    waking: u32,
}

fn shared_by_many(random: &mut Random) -> SharedByMany {
    let mut builder = ImageBuilder::new();
    let mut signatures = Vec::new();
    let shared: Vec<&[u8]> = (0..1 + random.below(3))
        .map(|_| one_of(random, &ANCHORS_TO_SHARE))
        .collect();
    let mut own = 0..;
    for anchor in &shared {
        for _ in 0..one_of(random, &[0, 20, 60, 700]) {
            let mut first = exact_run(anchor);
            first.push(PatternElement::Byte(MaskedByte::ANY));
            first.push(exactly(b'G'));
            signatures.push(followed_far_away_by(first, &own_part(own.next().unwrap())));
        }
        for _ in 0..one_of(random, &[0, 100, 700, 4_075, 4_095, 5_000]) {
            let index = own.next().unwrap();
            let mut first = exact_run(anchor);
            first.push(PatternElement::Byte(MaskedByte::ANY));
            first.push(exactly(0x80 | (index & 0x7f) as u8));
            signatures.push(followed_far_away_by(first, &own_part(index)));
        }
    }
    let waking = one_of(random, &[0, 40, 800]);
    for index in 0..waking {
        let mut elements =
            followed_far_away_by(exact_run(BEFORE_THE_WAKING_PARTS), &waking_part(index));
        elements.push(PatternElement::PartBreak {
            minimum: 0,
            maximum: None,
        });
        let woken = one_of(random, &shared);
        elements.extend(exact_run(woken));
        elements.push(exactly(b'!'));
        signatures.push(elements);
    }
    for (index, elements) in signatures.into_iter().enumerate() {
        add_detection(&mut builder, &format!("Test.Shared-{index}"), elements);
    }
    recognising(&mut builder);
    SharedByMany {
        image: builder.finish().unwrap(),
        shared,
        waking,
    }
}

fn object_of_events(random: &mut Random, by_many: &SharedByMany) -> Vec<u8> {
    let mut object = BEFORE_THE_WAKING_PARTS.to_vec();
    let length = one_of(random, &[20_000, 50_000]);
    while object.len() < length {
        let anchor = one_of(random, &by_many.shared);
        let mut visited = anchor.to_vec();
        visited.extend(one_of(random, &[&b"xG"[..], b"G!", b"!", b"zzzz"]));
        for _ in 0..one_of(random, &[1, 3, 100]) {
            if by_many.waking > 0 && random.below(2) == 0 {
                object.extend(waking_part(random.below(u64::from(by_many.waking)) as u32));
            }
            object.extend(&visited);
        }
        if random.below(40) == 0 {
            object.extend(own_part(random.below(5_000) as u32));
        }
    }
    object
}

#[test]
fn lists_of_awake_programs_cost_at_most_twice_visiting_every_program_whatever_the_events() {
    let mut random = Random(0x0011_5750);
    for round in 0..LIST_ROUNDS {
        let by_many = shared_by_many(&mut random);
        let object = object_of_events(&mut random, &by_many);
        let mut followed_by_room = object.clone();
        followed_by_room.resize(
            object.len() + ROOM_FOR_PROGRAMS_TO_REST,
            BYTE_NO_PATTERN_HOLDS,
        );

        let with_lists = units_spent_on(&by_many.image, &followed_by_room);
        let mut every_earlier_part = BEFORE_THE_WAKING_PARTS.to_vec();
        every_earlier_part.extend((0..by_many.waking).flat_map(waking_part));
        let earlier_parts_alone = units_spent_on(&by_many.image, &every_earlier_part);
        let stretches = object
            .chunks(TOO_SHORT_FOR_PROGRAMS_TO_REST - every_earlier_part.len())
            .map(|stretch| {
                let after_the_earlier_parts = [&every_earlier_part, stretch].concat();
                units_spent_on(&by_many.image, &after_the_earlier_parts) - earlier_parts_alone
            });
        let room = units_spent_on(&by_many.image, &followed_by_room[object.len()..]);
        let visiting_every_program: u64 = stretches.sum::<u64>() + room;

        assert!(
            with_lists <= MOST_TIMES_VISITING_EVERY_PROGRAM * visiting_every_program,
            "round {round}: {with_lists} units with lists, {visiting_every_program} without"
        );
    }
}

#[test]
fn a_mark_lists_a_start_found_beside_its_last_part_only_when_that_start_is_found_first() {
    let range = |shift| Placement::FromStart { distance: 0, shift };
    let shared_beginnings = [
        (&b"ABCD"[..], &b"ABCD"[..]),
        (b"ABCDE", b"ABCD"),
        (b"ABCD", b"ABCDE"),
    ];
    let mut cases = Vec::new();
    for (first, last) in shared_beginnings {
        let beside = &b"ABCDE"[..];
        cases.push((first, last, beside, range(20_000), &[2_000, 2_100][..]));
        cases.push((first, last, beside, Placement::Anywhere, &[2_000, 2_100]));
        cases.push((first, last, beside, range(2_050), &[2_000]));
    }
    for placement in [range(20_000), Placement::Anywhere] {
        cases.push((b"ABCD", b"ZABCD", b"ZABCDE", placement, &[2_001]));
    }
    for (first, last, found, placement, starts) in cases {
        let mut builder = ImageBuilder::new();
        builder.set_part_memory(RECOGNITION, PartMemory::FirstAndLatestEnds { latest: 8 });
        let mut mark = exact_run(first);
        mark.push(PatternElement::PartBreak {
            minimum: 10,
            maximum: Some(200),
        });
        mark.extend(exact_run(last));
        assert!(add_type_mark(&mut builder, placement, mark, FOUND_KINDS[0]));
        recognising(&mut builder);
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();
        let mut object = object_holding(&[(2_000, found), (2_100, found)]);
        object.resize(3_000, BYTE_NO_PATTERN_HOLDS);
        for chunks in [&[object.len()][..], &[1], &[7]] {
            let listed: Vec<u64> =
                outcomes_fed_in_chunks(&image, &object, chunks, true, &MatchingBounds::DEFAULT)
                    .types_found
                    .iter()
                    .filter(|found| found.recording != Recording::NotRecorded)
                    .map(|found| found.offset)
                    .collect();
            assert_eq!(listed, starts, "{placement:?}, {first:?} then {last:?}");
        }
    }
}

const UNITS_FOR_FINDING_EACH_LISTED_PROGRAM_AGAIN: u64 = 12_000;

#[test]
fn a_part_waking_its_successor_at_their_own_anchor_finds_no_other_program_twice() {
    let shared = |rest: &[PatternElement]| {
        let mut elements = exact_run(b"KLMN");
        elements.extend_from_slice(rest);
        elements
    };
    let beside = |byte| [PatternElement::Byte(MaskedByte::ANY), exactly(byte)];
    let mut builder = ImageBuilder::new();
    for index in 0..1_100 {
        let rests = followed_far_away_by(shared(&[]), &own_part(index));
        add_detection(&mut builder, &format!("Test.Rests-{index}"), rests);
    }
    for index in 1_100..2_100 {
        let mut awake = shared(&[gap(0, 3)]);
        awake.extend(exact_run(&own_part(index)));
        add_detection(&mut builder, &format!("Test.Awake-{index}"), awake);
    }
    let mut woken = shared(&beside(b'7'));
    woken.push(PatternElement::PartBreak {
        minimum: 0,
        maximum: None,
    });
    woken.extend(shared(&beside(b'8')));
    add_detection(&mut builder, "Test.Woken", woken);
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object_with = |first_part: &[u8]| {
        let mut object = b"KLMNzz".repeat(1_500);
        object.extend(first_part);
        object.extend(b"KLMNx8");
        object.resize(ROOM_FOR_PROGRAMS_TO_REST * 2, BYTE_NO_PATTERN_HOLDS);
        object
    };
    let (waking, waking_none) = (object_with(b"KLMNx7"), object_with(b"KLMNx6"));

    let found = outcomes_described(
        &image,
        &waking,
        &[waking.len()],
        true,
        &MatchingBounds::DEFAULT,
    );
    assert!(found.contains("Test.Woken"), "{found}");
    let extra = units_spent_on(&bytes, &waking) - units_spent_on(&bytes, &waking_none);
    assert!(
        extra < UNITS_FOR_FINDING_EACH_LISTED_PROGRAM_AGAIN,
        "{extra} units more for one part waking its successor"
    );
}

#[test]
fn a_candidate_refused_a_place_among_the_waiting_never_completes() {
    let mut elements = exact_run(b"HEAD");
    elements.extend([gap(0, 9_000), exactly(b'Q')]);
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[(0, &b"HEAD"[..]), (8_000, b"Q")]);
    object.resize(10_000, BYTE_NO_PATTERN_HOLDS);
    let bounded_to = |waiting_candidates| {
        let bounds = MatchingBounds {
            queued_reach: Some(64),
            waiting_candidates: Some(waiting_candidates),
            ..MatchingBounds::DEFAULT
        };
        let outcomes = outcomes_fed_in_chunks(&image, &object, &[100], true, &bounds);
        (
            outcomes.detections.len(),
            outcomes.waiting_candidates_given_up,
        )
    };
    assert_eq!(bounded_to(1), (1, false));
    assert_eq!(bounded_to(0), (0, true));
}

#[test]
fn a_candidate_refused_behind_its_own_waiting_leaves_its_place_to_the_next() {
    let break_of = |maximum| PatternElement::PartBreak {
        minimum: 0,
        maximum: Some(maximum),
    };
    let mut elements = exact_run(b"HEAD");
    elements.push(break_of(20_000));
    elements.extend(exact_run(b"BODY"));
    elements.extend([gap(0, 9_000), exactly(b'Q')]);
    let bytes = image_detecting(&[(Placement::Anywhere, elements)]);
    let image = Image::open(&bytes).unwrap();
    let mut object = object_holding(&[
        (0, &b"HEAD"[..]),
        (100, b"BODY"),
        (200, b"HEAD"),
        (300, b"BODY"),
        (9_200, b"Q"),
    ]);
    object.resize(10_000, BYTE_NO_PATTERN_HOLDS);
    let bounds = MatchingBounds {
        queued_reach: Some(64),
        waiting_candidates: Some(1),
        ..MatchingBounds::DEFAULT
    };

    let outcomes = outcomes_fed_in_chunks(&image, &object, &[100], true, &bounds);

    assert!(outcomes.waiting_candidates_given_up);
    assert_eq!(outcomes.detections.len(), 1);
}

#[test]
fn a_type_mark_found_is_searched_for_again_from_its_first_part_wherever_many_share_it() {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(RECOGNITION, PartMemory::FirstAndLatestEnds { latest: 8 });
    for index in 0..40 {
        let mark = followed_far_away_by(exact_run(b"KLMN"), &own_part(index));
        assert!(add_type_mark(
            &mut builder,
            Placement::Anywhere,
            mark,
            ObjectKind::Rar
        ));
    }
    recognising(&mut builder);
    builder.describe_object_kind(
        ObjectKind::Rar,
        KindDescription {
            recognition: RecognitionRank {
                always_replaces: true,
                ..RecognitionRank::default()
            },
            ..found_at_every_offset_without_a_count(1)
        },
    );
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = Vec::new();
    for _ in 0..3 {
        object.extend(b"KLMNzz".repeat(2_000));
        object.extend(own_part(7));
    }
    object.resize(
        object.len() + ROOM_FOR_PROGRAMS_TO_REST,
        BYTE_NO_PATTERN_HOLDS,
    );

    let found = outcomes_fed_in_chunks(
        &image,
        &object,
        &[object.len()],
        true,
        &MatchingBounds::DEFAULT,
    )
    .types_found;

    let first_and_last_parts: Vec<(u64, u64)> = found
        .iter()
        .filter(|found| found.recording != Recording::NotRecorded)
        .map(|found| (found.offset, found.recognised_at))
        .collect();
    assert_eq!(
        first_and_last_parts,
        [(0, 12_000), (12_005, 24_005), (24_010, 36_010)],
        "{found:?}"
    );
}

const PROGRAMS_LISTED_BEFORE_THEY_REST: u32 = 700;
const MOST_UNITS_FOR_THE_VISITS: u64 = 100_000;

#[test]
fn a_list_of_programs_since_put_to_rest_is_shortened_whatever_their_anchors_length() {
    for shared in [&b"KL"[..], b"KLMN"] {
        let beginning = |beside| {
            let mut elements = exact_run(shared);
            elements.extend([PatternElement::Byte(MaskedByte::ANY), exactly(beside)]);
            elements
        };
        let mut builder = ImageBuilder::new();
        for index in 0..PROGRAMS_LISTED_BEFORE_THEY_REST * 2 {
            let beside = if index < PROGRAMS_LISTED_BEFORE_THEY_REST {
                b'1'
            } else {
                b'2'
            };
            let elements = followed_far_away_by(beginning(beside), &own_part(index));
            add_detection(&mut builder, &format!("Test.Shared-{index}"), elements);
        }
        recognising(&mut builder);
        let bytes = builder.finish().unwrap();
        let units_to_visit = |times| {
            let mut object = [shared, b"x1zz"].concat().repeat(500);
            object.extend([shared, b"x2zz"].concat().repeat(500));
            object.extend([shared, b"zzzz"].concat().repeat(times));
            object.resize(
                object.len() + ROOM_FOR_PROGRAMS_TO_REST,
                BYTE_NO_PATTERN_HOLDS,
            );
            units_spent_on(&bytes, &object)
        };

        let extra = units_to_visit(20_000) - units_to_visit(10_000);

        assert!(
            extra < MOST_UNITS_FOR_THE_VISITS,
            "{extra} units for 10,000 visits more"
        );
    }
}

#[test]
fn placed_type_marks_are_found_in_the_order_they_were_loaded_in() {
    const LENGTH: u32 = 5_000;
    let from_start = Placement::FromStart {
        distance: 100,
        shift: 0,
    };
    let before_end = Placement::BeforeEnd {
        distance: LENGTH - 100,
        shift: 0,
    };
    let mut object = object_holding(&[(100, &b"PLACED"[..])]);
    object.resize(LENGTH as usize, BYTE_NO_PATTERN_HOLDS);
    for placements in [[from_start, before_end], [before_end, from_start]] {
        let mut builder = ImageBuilder::new();
        for (placement, kind) in placements.into_iter().zip(FOUND_KINDS) {
            let mark = exact_run(b"PLACED");
            assert!(add_type_mark(&mut builder, placement, mark, kind));
        }
        recognising(&mut builder);
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();
        let kinds: Vec<ObjectKind> = outcomes_fed_in_chunks(
            &image,
            &object,
            &[object.len()],
            true,
            &MatchingBounds::DEFAULT,
        )
        .types_found
        .into_iter()
        .map(|found| found.kind)
        .collect();
        assert_eq!(kinds, FOUND_KINDS[..2], "{placements:?}");
    }
}
