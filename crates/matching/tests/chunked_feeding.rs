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

#[test]
fn far_reaching_candidates_are_given_up_at_the_same_stream_positions_whatever_the_chunks() {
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
    add_detection(&mut builder, "Test.GivenUp-1", elements);
    recognising(&mut builder);
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let mut object = Vec::new();
    for (at, what) in [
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
    ] {
        object.resize(at, b'-');
        object.extend_from_slice(what);
    }
    object.resize(1200, b'-');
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

fn realised(random: &mut Random, elements: &[PatternElement], object: &mut Vec<u8>) {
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
                        b'-'
                    });
                }
            }
            _ => {}
        }
    }
}

fn long_reaching_parts(random: &mut Random) -> Vec<Vec<PatternElement>> {
    let mut first = vec![exactly(random.byte() | 0x40), exactly(random.byte())];
    for _ in 0..random.below(3) {
        first.push(PatternElement::Gap {
            minimum: random.below(3) as u32,
            maximum: Some(3 + random.below(40) as u32),
        });
        first.push(exactly(random.byte()));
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
        parts.push((0..4).map(|_| exactly(random.byte())).collect());
    }
    parts
}

fn long_reaching_signature(
    random: &mut Random,
    parts: &[Vec<PatternElement>],
) -> Vec<PatternElement> {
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
    elements
}

#[test]
fn tight_waiting_and_queued_reach_bounds_give_the_whole_object_outcome_whatever_the_chunks() {
    let mut random = Random(0x5e11);
    let tight = [
        MatchingBounds {
            queued_reach: Some(256),
            waiting_candidates: Some(4),
            ..MatchingBounds::DEFAULT
        },
        MatchingBounds {
            queued_reach: Some(64),
            waiting_candidates: Some(2),
            ..MatchingBounds::DEFAULT
        },
    ];
    for round in 0..200 {
        let mut builder = ImageBuilder::new();
        builder.set_part_memory(
            GENERIC,
            PartMemory::FirstAndLatestEnds {
                latest: 1 + random.below(3) as u32,
            },
        );
        let names = ["Test.Reaching-0", "Test.Reaching-1", "Test.Reaching-2"];
        let mut parts_of = Vec::new();
        for name in names.iter().take(1 + random.below(3) as usize) {
            let parts = long_reaching_parts(&mut random);
            let elements = long_reaching_signature(&mut random, &parts);
            add_detection(&mut builder, name, elements);
            parts_of.push(parts);
        }
        recognising(&mut builder);
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();
        let mut object = Vec::new();
        let target = 50 + random.below(6000) as usize;
        while object.len() < target {
            let parts = &parts_of[random.below(parts_of.len() as u64) as usize];
            let part = &parts[random.below(parts.len() as u64) as usize];
            realised(&mut random, part, &mut object);
            let filler = [0, 3, 30, 300, 2500][random.below(5) as usize];
            let at = object.len() + random.below(filler + 1) as usize;
            object.resize(at, b'-');
        }
        let bounds = &tight[round % tight.len()];
        for every_match in [true, false] {
            let whole = outcomes_and_waiting_limit_described(
                &image,
                &object,
                &[object.len()],
                every_match,
                bounds,
            );
            for chunks in [
                &[1][..],
                &[2],
                &[3],
                &[7, 3],
                &[13, 1],
                &[64],
                &[500],
                &[4096],
            ] {
                assert_eq!(
                    outcomes_and_waiting_limit_described(
                        &image,
                        &object,
                        chunks,
                        every_match,
                        bounds
                    ),
                    whole,
                    "round {round}, chunks {chunks:?}, every_match {every_match}"
                );
            }
        }
    }
}
