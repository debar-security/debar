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
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, HeldStarts, Hosts, Image, ImageBuilder,
    Indicator, KindDescription, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes, PartMemory,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    ReportWindows, SignatureGroup, TypeFinding, TypingRules,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternOutcomes, PatternRequest, PatternScan,
    PatternSettings, ScanEnd, ScanProgress, UnwantedCategories,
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
        outcomes.detections, outcomes.types_found, outcomes.logical.events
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
        outcomes.detections,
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
    for every_match in [true, false] {
        let too_short_to_rest = outcomes_described(
            image,
            object,
            &[object.len()],
            every_match,
            &MatchingBounds::DEFAULT,
        );
        for chunks in [
            &[followed_by_room.len()][..],
            &[1],
            &[random_chunk],
            &[7, 3],
            &[13, 1],
            &[4096],
        ] {
            assert_eq!(
                outcomes_described(
                    image,
                    &followed_by_room,
                    chunks,
                    every_match,
                    &MatchingBounds::DEFAULT
                ),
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

fn object_of_scattered_parts(
    random: &mut Random,
    parts_of: &[Vec<Vec<PatternElement>>],
) -> Vec<u8> {
    let target = 50 + random.below(9000) as usize;
    let mut object = Vec::new();
    while object.len() < target {
        let parts = &parts_of[random.below(parts_of.len() as u64) as usize];
        for element in &parts[random.below(parts.len() as u64) as usize] {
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

fn image_waiting_far_for_its_last_part() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 3 });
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
    add_detection(&mut builder, "Test.WaitsFar-1", elements);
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

#[test]
fn a_first_part_at_rest_when_its_signature_is_detected_is_never_held_again_whatever_the_chunks() {
    let bytes = image_waiting_far_for_its_last_part();
    let image = Image::open(&bytes).unwrap();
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
