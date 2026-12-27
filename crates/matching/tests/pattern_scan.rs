#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::range_plus_one
)]

use std::collections::BTreeSet;

use debar_image::{
    ByteBeside, ByteSet, Category, ContextTest, Image, ImageBuilder, Indicator, KindDescription,
    MaskedByte, ObjectKind, OwnBytes, PartMemory, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, ReportWindows, Side, SignatureGroup, TypeFinding,
    TypingRules,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, ObjectSource, PatternRequest, PatternScan,
    PatternSettings, ScanProgress, UnwantedCategories, scan_object,
};
use debar_platform::input::{InputError, ObjectBytes};

const GENERIC: SignatureGroup = SignatureGroup(0);

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }

    fn chance(&mut self, per_hundred: u64) -> bool {
        self.below(100) < per_hundred
    }
}

const ALPHABET: [u8; 4] = [0x41, 0x42, 0x0a, 0x20];

fn random_byte(random: &mut Random) -> u8 {
    ALPHABET[random.below(4) as usize]
}

fn random_masked(random: &mut Random) -> MaskedByte {
    match random.below(10) {
        0 => MaskedByte::ANY,
        1 => MaskedByte {
            value: random_byte(random) & 0xf0,
            mask: 0xf0,
        },
        2 => MaskedByte {
            value: random_byte(random) & 0x0f,
            mask: 0x0f,
        },
        _ => MaskedByte::exactly(random_byte(random)),
    }
}

fn random_set(random: &mut Random) -> ByteSet {
    ByteSet::of(ALPHABET.into_iter().filter(|_| random.chance(50)))
}

fn random_context(random: &mut Random) -> Option<ContextTest> {
    random.chance(20).then(|| random_test(random))
}

fn random_test(random: &mut Random) -> ContextTest {
    ContextTest {
        sequences: (0..1 + random.below(2))
            .map(|_| {
                (0..1 + random.below(2))
                    .map(|_| random_set(random))
                    .collect()
            })
            .collect(),
        negated: random.chance(30),
        satisfied_at_object_edge: random.chance(50),
        seen_where_the_object_ends_inside_it: random.chance(50),
    }
}

fn random_run(random: &mut Random, length: u64) -> Vec<MaskedByte> {
    (0..length)
        .map(|_| MaskedByte::exactly(random_byte(random)))
        .collect()
}

fn random_pattern(random: &mut Random) -> Pattern {
    let mut elements: Vec<PatternElement> = (0..1 + random.below(4))
        .map(|_| PatternElement::Byte(MaskedByte::exactly(random_byte(random))))
        .collect();
    for _ in 0..random.below(6) {
        let element = match random.below(11) {
            0 => PatternElement::Gap {
                minimum: random.below(3) as u32,
                maximum: None,
            },
            1 => {
                let minimum = random.below(3) as u32;
                PatternElement::Gap {
                    minimum,
                    maximum: Some(minimum + 1 + random.below(4) as u32),
                }
            }
            2 => PatternElement::Choice(
                (0..2 + random.below(2))
                    .map(|_| {
                        let length = 1 + random.below(3);
                        random_run(random, length)
                    })
                    .collect(),
            ),
            3 => {
                let width = 1 + random.below(2);
                PatternElement::NoneOf {
                    width: width as u32,
                    excluded: (0..1 + random.below(2))
                        .map(|_| random_run(random, width))
                        .collect(),
                }
            }
            4 => PatternElement::OneOf(random_set(random)),
            5 => {
                elements.push(PatternElement::PrecededBy(random_test(random)));
                PatternElement::Byte(random_masked(random))
            }
            6 => {
                elements.push(PatternElement::Byte(random_masked(random)));
                PatternElement::FollowedBy(random_test(random))
            }
            _ => PatternElement::Byte(random_masked(random)),
        };
        elements.push(element);
        for _ in 0..random.below(3) {
            elements.push(PatternElement::Byte(random_masked(random)));
        }
    }
    if matches!(elements.last(), Some(PatternElement::Gap { .. })) {
        elements.push(PatternElement::Byte(MaskedByte::exactly(random_byte(
            random,
        ))));
    }
    if random.chance(10) {
        elements.insert(0, random_byte_beside(random));
    }
    if random.chance(10) {
        elements.push(random_byte_beside(random));
    }
    Pattern {
        before: random_context(random),
        elements,
        after: random_context(random),
    }
}

fn random_byte_beside(random: &mut Random) -> PatternElement {
    let nearest = random.below(3) as u32;
    PatternElement::ByteBeside(ByteBeside {
        side: if random.chance(50) {
            Side::Before
        } else {
            Side::After
        },
        byte: random_masked(random),
        nearest,
        farthest: nearest + random.below(4) as u32,
    })
}

fn random_placement(random: &mut Random) -> Placement {
    match random.below(6) {
        0 => Placement::FromStart {
            distance: random.below(40) as u32,
            shift: random.below(10) as u32,
        },
        1 => Placement::BeforeEnd {
            distance: random.below(40) as u32,
            shift: random.below(10) as u32,
        },
        _ => Placement::Anywhere,
    }
}

struct Model {
    names: Vec<String>,
    patterns: Vec<Pattern>,
    placements: Vec<Placement>,
}

impl Model {
    fn random(random: &mut Random, count: usize) -> Self {
        let patterns: Vec<Pattern> = (0..count).map(|_| random_pattern(random)).collect();
        Self {
            names: (0..count)
                .map(|index| format!("Test.Pattern-{index}"))
                .collect(),
            placements: (0..count).map(|_| random_placement(random)).collect(),
            patterns,
        }
    }

    fn image(&self) -> Vec<u8> {
        self.image_remembering(PartMemory::EarliestEnd)
    }

    fn image_remembering(&self, memory: PartMemory) -> Vec<u8> {
        self.image_reporting_in(memory, None)
    }

    fn image_reporting_in(&self, memory: PartMemory, windows: Option<ReportWindows>) -> Vec<u8> {
        let mut builder = ImageBuilder::new();
        builder.set_part_memory(GENERIC, memory);
        if let Some(windows) = windows {
            builder.set_report_windows(GENERIC, windows);
        }
        for ((name, pattern), placement) in
            self.names.iter().zip(&self.patterns).zip(&self.placements)
        {
            builder
                .add_pattern_signature(&PatternSignature {
                    group: GENERIC,
                    category: Category::Malware,
                    placement: *placement,
                    report_rank: 0,
                    pattern,
                    outcome: PatternOutcome::Detection {
                        name,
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
}

fn context_holds(test: Option<&ContextTest>, object: &[u8], position: usize, before: bool) -> bool {
    let Some(test) = test else { return true };
    let at_edge = if before {
        position == 0
    } else {
        position >= object.len()
    };
    if at_edge {
        return test.satisfied_at_object_edge;
    }
    let seen = test.sequences.iter().any(|sequence| {
        let start = if before {
            position.checked_sub(sequence.len())
        } else {
            Some(position)
        };
        start.is_some_and(|start| {
            let end = start + sequence.len();
            let cut = end > object.len();
            (!cut || test.seen_where_the_object_ends_inside_it)
                && object[start..end.min(object.len())]
                    .iter()
                    .zip(sequence)
                    .all(|(byte, set)| set.contains(*byte))
        })
    });
    seen != test.negated
}

fn run_matches(run: &[MaskedByte], object: &[u8], position: usize) -> bool {
    object
        .get(position..position + run.len())
        .is_some_and(|window| {
            window
                .iter()
                .zip(run)
                .all(|(byte, masked)| masked.accepts(*byte))
        })
}

fn matches_from(
    pattern: &Pattern,
    elements: &[PatternElement],
    object: &[u8],
    position: usize,
) -> bool {
    let Some((first, rest)) = elements.split_first() else {
        return context_holds(pattern.after.as_ref(), object, position, false);
    };
    let next = |at: usize| matches_from(pattern, rest, object, at);
    match first {
        PatternElement::Byte(masked) => {
            object
                .get(position)
                .is_some_and(|byte| masked.accepts(*byte))
                && next(position + 1)
        }
        PatternElement::OneOf(set) => {
            object.get(position).is_some_and(|byte| set.contains(*byte)) && next(position + 1)
        }
        PatternElement::Gap { minimum, maximum }
        | PatternElement::PartBreak { minimum, maximum } => {
            let minimum = *minimum as usize;
            let longest = maximum.map_or(object.len(), |maximum| maximum as usize);
            (minimum..=longest)
                .map(|length| position + length)
                .take_while(|at| *at <= object.len())
                .any(next)
        }
        PatternElement::Choice(alternatives) => alternatives
            .iter()
            .any(|run| run_matches(run, object, position) && next(position + run.len())),
        PatternElement::NoneOf { width, excluded } => {
            let width = *width as usize;
            position + width <= object.len()
                && !excluded
                    .iter()
                    .any(|run| run.len() == width && run_matches(run, object, position))
                && next(position + width)
        }
        PatternElement::PrecededBy(test) => {
            context_holds(Some(test), object, position, true) && next(position)
        }
        PatternElement::FollowedBy(test) => {
            context_holds(Some(test), object, position, false) && next(position)
        }
        PatternElement::ByteBeside(beside) => {
            (beside.nearest as usize..=beside.farthest as usize)
                .filter_map(|between| match beside.side {
                    Side::Before => position.checked_sub(between + 1),
                    Side::After => Some(position + between),
                })
                .any(|at| {
                    object
                        .get(at)
                        .is_some_and(|byte| beside.byte.accepts(*byte))
                })
                && next(position)
        }
    }
}

fn naive_detections(model: &Model, object: &[u8]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for ((name, pattern), placement) in model
        .names
        .iter()
        .zip(&model.patterns)
        .zip(&model.placements)
    {
        let starts: Vec<usize> = match placement {
            Placement::Anywhere => (0..object.len()).collect(),
            Placement::FromStart { distance, shift } => {
                (*distance as usize..=(*distance + *shift) as usize).collect()
            }
            Placement::BeforeEnd { distance, shift } => {
                match object.len().checked_sub(*distance as usize) {
                    Some(first) => (first..=first + *shift as usize).collect(),
                    None => Vec::new(),
                }
            }
            Placement::InExecutable { .. } => Vec::new(),
        };
        let hit = starts
            .into_iter()
            .filter(|start| *start < object.len())
            .any(|start| {
                context_holds(pattern.before.as_ref(), object, start, true)
                    && matches_from(pattern, &pattern.elements, object, start)
            });
        if hit {
            found.insert(name.clone());
        }
    }
    found
}

fn engine_detections(
    image: &Image<'_>,
    object: &[u8],
    chunks: &[usize],
    every_match: bool,
) -> Vec<String> {
    engine_detections_within(image, object, chunks, every_match, &MatchingBounds::DEFAULT)
}

fn engine_detections_within(
    image: &Image<'_>,
    object: &[u8],
    chunks: &[usize],
    every_match: bool,
    bounds: &MatchingBounds,
) -> Vec<String> {
    detections_reading(
        image,
        object,
        ObjectSource::Held(object),
        chunks,
        every_match,
        bounds,
    )
}

fn detections_reading(
    image: &Image<'_>,
    object: &[u8],
    source: ObjectSource<'_>,
    chunks: &[usize],
    every_match: bool,
    bounds: &MatchingBounds,
) -> Vec<String> {
    let settings = PatternSettings {
        bounds,
        potentially_unwanted: false,
        unwanted_categories: UnwantedCategories::Every,
        every_match,
        largest_object_for_regular_expressions: None,
        most_files: None,
        most_extra_files: None,
        most_held_for_finds: None,
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings,
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(image, request, source, || Ok(None)).unwrap();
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
            break;
        }
        rest = after;
    }
    scan.finish()
        .unwrap()
        .into_outcomes()
        .unwrap()
        .detections
        .into_iter()
        .map(|detection| image.signature_name(detection.name).unwrap().text)
        .collect()
}

fn random_object(random: &mut Random) -> Vec<u8> {
    (0..random.below(300))
        .map(|_| random_byte(random))
        .collect()
}

#[test]
fn every_match_reports_what_a_naive_matcher_finds_over_random_patterns_and_objects() {
    let mut random = Random(1);
    for _ in 0..300 {
        let count = 1 + random.below(12) as usize;
        let model = Model::random(&mut random, count);
        let bytes = model.image();
        let image = Image::open(&bytes).unwrap();
        for _ in 0..10 {
            let object = random_object(&mut random);
            let expected = naive_detections(&model, &object);
            let found: BTreeSet<String> =
                engine_detections(&image, &object, &[object.len().max(1)], true)
                    .into_iter()
                    .collect();
            assert_eq!(found, expected, "object {object:02x?}");
        }
    }
}

#[test]
fn a_signature_is_reported_once_however_often_it_matches() {
    let pattern = Pattern {
        before: None,
        elements: b"AB"
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    let model = Model {
        names: vec!["Test.Twice".to_owned()],
        patterns: vec![pattern],
        placements: vec![Placement::Anywhere],
    };
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();

    assert_eq!(
        engine_detections(&image, b"xxABxxABxx", &[3], true),
        ["Test.Twice"]
    );
}

#[test]
fn every_split_of_an_object_into_chunks_gives_the_same_detections_in_the_same_order() {
    let mut random = Random(2);
    for _ in 0..2_000 {
        let count = 1 + random.below(12) as usize;
        let model = Model::random(&mut random, count);
        let bytes = model.image();
        let image = Image::open(&bytes).unwrap();
        let object = random_object(&mut random);
        for every_match in [true, false] {
            let whole = engine_detections(&image, &object, &[object.len().max(1)], every_match);
            for _ in 0..8 {
                let chunks: Vec<usize> = (0..1 + random.below(5))
                    .map(|_| 1 + random.below(40) as usize)
                    .collect();
                assert_eq!(
                    engine_detections(&image, &object, &chunks, every_match),
                    whole,
                    "chunks {chunks:?}, object {object:02x?}"
                );
            }
        }
    }
}

#[test]
fn a_match_far_beyond_the_first_chunks_is_found_whatever_the_chunk_size() {
    let mut pattern_bytes = b"DEBAR-PATTERN".to_vec();
    pattern_bytes.extend([0x00, 0xff]);
    let pattern = Pattern {
        before: None,
        elements: pattern_bytes
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .chain([PatternElement::Gap {
                minimum: 1000,
                maximum: Some(3000),
            }])
            .chain(
                b"END"
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte))),
            )
            .collect(),
        after: None,
    };
    let model = Model {
        names: vec!["Test.Far".to_owned()],
        patterns: vec![pattern],
        placements: vec![Placement::Anywhere],
    };
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let mut object = vec![b'.'; 300_000];
    let at = 131_072 - 7;
    object[at..at + pattern_bytes.len()].copy_from_slice(&pattern_bytes);
    object[at + pattern_bytes.len() + 2500..at + pattern_bytes.len() + 2503]
        .copy_from_slice(b"END");

    for chunk in [1, 7, 4096, 65_536, 131_072, 300_000] {
        assert_eq!(
            engine_detections(&image, &object, &[chunk], true),
            ["Test.Far"],
            "chunk {chunk}"
        );
    }
}

#[test]
fn a_later_part_waiting_beyond_the_probed_bytes_keeps_the_bytes_earlier_candidates_need() {
    let exactly = |byte: u8| PatternElement::Byte(MaskedByte::exactly(byte));
    let pattern = Pattern {
        before: None,
        elements: vec![
            exactly(b'A'),
            PatternElement::Gap {
                minimum: 1,
                maximum: None,
            },
            exactly(b'\n'),
            PatternElement::Gap {
                minimum: 0,
                maximum: None,
            },
            exactly(b'A'),
            exactly(b'B'),
        ],
        after: None,
    };
    let model = Model {
        names: vec!["Test.Chained".to_owned()],
        patterns: vec![pattern],
        placements: vec![Placement::Anywhere],
    };
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let object = b"ABBB BBBB\nBBBB BBAB";

    for every_match in [true, false] {
        assert_eq!(
            engine_detections(&image, object, &[1], every_match),
            ["Test.Chained"],
            "every_match {every_match}"
        );
    }
}

#[test]
fn detections_at_one_position_are_reported_in_signature_table_order_whatever_the_chunks() {
    let exactly = |byte: u8| PatternElement::Byte(MaskedByte::exactly(byte));
    let plain = Pattern {
        before: None,
        elements: vec![exactly(b'A')],
        after: None,
    };
    let chained = Pattern {
        before: None,
        elements: vec![
            exactly(b'\n'),
            exactly(b'\n'),
            PatternElement::Gap {
                minimum: 2,
                maximum: None,
            },
            exactly(b'A'),
            exactly(b' '),
        ],
        after: None,
    };
    let model = Model {
        names: vec!["Test.Plain".to_owned(), "Test.Chained".to_owned()],
        patterns: vec![plain, chained],
        placements: vec![Placement::Anywhere, Placement::Anywhere],
    };
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let object = b"\n\nBBBBBBBBA BB";

    for chunk in [1, 2, 5, object.len()] {
        assert_eq!(
            engine_detections(&image, object, &[chunk], true),
            ["Test.Plain", "Test.Chained"],
            "chunk {chunk}"
        );
    }
}

#[test]
fn a_type_recognition_pattern_is_found_at_every_offset_it_matches() {
    const RECOGNITION: SignatureGroup = SignatureGroup(15);
    let mark: Vec<PatternElement> = b"MARK"
        .iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect();
    let mut builder = ImageBuilder::new();
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: mark,
                after: None,
            },
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Rar,
                required: None,
            }),
        })
        .unwrap();
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "binary data".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let object = b"..MARK....MARK..";
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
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

    let outcomes = scan_object(&image, request, || Ok(None), object).unwrap();

    let offsets: Vec<u64> = outcomes
        .types_found
        .iter()
        .map(|found| found.offset)
        .collect();
    assert_eq!(offsets, [2, 10]);
}

#[test]
fn types_found_at_one_offset_keep_their_order_whether_or_not_one_waits_beside_the_queue() {
    const RECOGNITION: SignatureGroup = SignatureGroup(15);
    let reach = MatchingBounds::DEFAULT.queued_reach.unwrap();
    let gap = u32::try_from(reach).unwrap().saturating_add(1);
    let mark = || {
        b"MARK"
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
    };
    let within: Vec<PatternElement> = mark().collect();
    let beyond: Vec<PatternElement> = mark()
        .chain([
            PatternElement::Gap {
                minimum: gap,
                maximum: Some(gap),
            },
            PatternElement::Byte(MaskedByte::exactly(b'Z')),
        ])
        .collect();
    let mut object = b"..MARK".to_vec();
    object.resize(6 + usize::try_from(gap).unwrap(), b'.');
    object.extend_from_slice(b"Z..");
    for in_order in [
        [(&beyond, ObjectKind::Rar), (&within, ObjectKind::Zip)],
        [(&within, ObjectKind::Zip), (&beyond, ObjectKind::Rar)],
    ] {
        let mut builder = ImageBuilder::new();
        for (elements, found) in in_order {
            builder
                .add_pattern_signature(&PatternSignature {
                    group: RECOGNITION,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern: &Pattern {
                        before: None,
                        elements: elements.clone(),
                        after: None,
                    },
                    outcome: PatternOutcome::TypeFound(TypeFinding {
                        found,
                        required: None,
                    }),
                })
                .unwrap();
        }
        recognising_types_in(&mut builder, RECOGNITION);
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();
        let types_found = |bounds: &MatchingBounds| {
            let request = PatternRequest {
                selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::BinaryData),
                settings: PatternSettings {
                    bounds,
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
            scan_object(&image, request, || Ok(None), &object)
                .unwrap()
                .types_found
                .iter()
                .map(|found| (found.kind, found.offset))
                .collect::<Vec<_>>()
        };
        let in_anchor_order = types_found(&MatchingBounds {
            queued_reach: None,
            ..MatchingBounds::DEFAULT
        });
        assert_eq!(in_anchor_order.len(), 2, "{in_anchor_order:?}");
        assert_eq!(
            types_found(&MatchingBounds::DEFAULT),
            in_anchor_order,
            "added in the order {:?}",
            in_order.map(|(_, kind)| kind)
        );
    }
}

fn recognising_types_in(builder: &mut ImageBuilder, recognition: SignatureGroup) {
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(recognition),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "binary data".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
}

const LETTERS_AND_SPACES: [u8; 6] = [0x41, 0x42, 0x61, 0x62, 0x0a, 0x20];

fn letter_or_space(random: &mut Random) -> u8 {
    LETTERS_AND_SPACES[random.below(6) as usize]
}

fn case_folded_or_exact(random: &mut Random) -> MaskedByte {
    let byte = letter_or_space(random);
    if byte.is_ascii_alphabetic() && random.chance(50) {
        MaskedByte {
            value: byte.to_ascii_uppercase(),
            mask: 0xdf,
        }
    } else {
        MaskedByte::exactly(byte)
    }
}

fn pattern_placed_by_its_anchor(random: &mut Random) -> Pattern {
    let mut elements: Vec<PatternElement> = (0..2 + random.below(5))
        .map(|_| PatternElement::Byte(case_folded_or_exact(random)))
        .collect();
    if random.chance(30) {
        elements.push(PatternElement::Gap {
            minimum: random.below(3) as u32,
            maximum: Some(3 + random.below(3) as u32),
        });
        elements.push(PatternElement::Byte(case_folded_or_exact(random)));
    }
    Pattern {
        before: None,
        elements,
        after: None,
    }
}

#[test]
fn signatures_placed_at_a_fixed_offset_are_found_as_a_naive_matcher_finds_them_whatever_the_chunks()
{
    let mut random = Random(3);
    for _ in 0..400 {
        let count = 1 + random.below(16) as usize;
        let model = Model {
            names: (0..count)
                .map(|index| format!("Test.Placed-{index}"))
                .collect(),
            patterns: (0..count)
                .map(|_| pattern_placed_by_its_anchor(&mut random))
                .collect(),
            placements: (0..count)
                .map(|_| Placement::FromStart {
                    distance: random.below(12) as u32,
                    shift: 0,
                })
                .collect(),
        };
        let bytes = model.image();
        let image = Image::open(&bytes).unwrap();
        for _ in 0..10 {
            let object: Vec<u8> = (0..random.below(24))
                .map(|_| letter_or_space(&mut random))
                .collect();
            let expected = naive_detections(&model, &object);
            let first_match_whole =
                engine_detections(&image, &object, &[object.len().max(1)], false);
            for chunk in [1, 2, 3, 5, object.len().max(1)] {
                let found: BTreeSet<String> = engine_detections(&image, &object, &[chunk], true)
                    .into_iter()
                    .collect();
                assert_eq!(found, expected, "chunk {chunk}, object {object:02x?}");
                assert_eq!(
                    engine_detections(&image, &object, &[chunk], false),
                    first_match_whole,
                    "chunk {chunk}, object {object:02x?}"
                );
            }
        }
    }
}

fn exact_bytes(bytes: &[u8]) -> impl Iterator<Item = PatternElement> + '_ {
    bytes
        .iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
}

#[test]
fn a_test_inside_a_body_that_reaches_past_its_ends_sees_the_bytes_there_at_every_chunk_size() {
    let far_test = |bytes: &[u8]| ContextTest {
        sequences: vec![bytes.iter().map(|byte| ByteSet::of([*byte])).collect()],
        negated: false,
        satisfied_at_object_edge: false,
        seen_where_the_object_ends_inside_it: false,
    };
    let with_a_test_after = |first: &[u8], test: PatternElement, rest: &[u8]| Pattern {
        before: None,
        elements: exact_bytes(first)
            .chain([test])
            .chain(exact_bytes(rest))
            .collect(),
        after: None,
    };
    let model = Model {
        names: vec!["Test.Before".to_owned(), "Test.After".to_owned()],
        patterns: vec![
            with_a_test_after(
                b"a",
                PatternElement::PrecededBy(far_test(b"0123456789a")),
                b"bcd",
            ),
            with_a_test_after(
                b"efg",
                PatternElement::FollowedBy(far_test(b"h9876543210")),
                b"h",
            ),
        ],
        placements: vec![Placement::Anywhere; 2],
    };
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    for (object, found) in [
        (
            &b"....................0123456789abcd................................"[..],
            &["Test.Before"][..],
        ),
        (
            b"....................1123456789abcd................................",
            &[],
        ),
        (b"....................efgh9876543210", &["Test.After"]),
        (b"....................efgh987654321", &[]),
    ] {
        for chunk in 1..=object.len() {
            assert_eq!(
                engine_detections(&image, object, &[chunk], true),
                found,
                "chunk {chunk}, object {}",
                object.escape_ascii()
            );
        }
    }
}

fn two_parts(first: &[u8], minimum: u32, maximum: Option<u32>, second: &[u8]) -> Model {
    let mut elements: Vec<PatternElement> = exact_bytes(first).collect();
    elements.push(PatternElement::PartBreak { minimum, maximum });
    elements.extend(exact_bytes(second));
    Model {
        names: vec!["Test.Parts".to_owned()],
        patterns: vec![Pattern {
            before: None,
            elements,
            after: None,
        }],
        placements: vec![Placement::Anywhere],
    }
}

fn object_with(placed: &[(usize, &[u8])], length: usize) -> Vec<u8> {
    let mut object = vec![b'.'; length];
    for (at, bytes) in placed {
        object[*at..*at + bytes.len()].copy_from_slice(bytes);
    }
    object
}

#[test]
fn a_first_part_followed_by_others_too_close_to_the_next_part_still_admits_it() {
    let model = two_parts(b"abcd", 150, Some(200), b"efgh");
    let object = object_with(
        &[
            (0, b"abcd"),
            (100, b"abcd"),
            (104, b"abcd"),
            (250, b"abcd"),
            (260, b"abcd"),
            (280, b"efgh"),
        ],
        6000,
    );
    let detections = |latest: u32| {
        let bytes = model.image_remembering(PartMemory::FirstAndLatestEnds { latest });
        let image = Image::open(&bytes).unwrap();
        [1, 7, 64, 4096]
            .iter()
            .map(|chunk| engine_detections(&image, &object, &[*chunk], true))
            .collect::<BTreeSet<Vec<String>>>()
    };
    for latest in [2, 8] {
        assert_eq!(
            detections(latest),
            BTreeSet::from([vec!["Test.Parts".to_owned()]])
        );
    }
}

#[test]
fn a_first_part_seen_long_before_its_next_part_is_remembered_however_often_it_repeats() {
    let model = two_parts(b"abcd", 0, None, b"efgh");
    let bytes = model.image_remembering(PartMemory::FirstAndLatestEnds { latest: 2 });
    let image = Image::open(&bytes).unwrap();
    let mut placed: Vec<(usize, &[u8])> =
        (0..200).map(|index| (index * 50, &b"abcd"[..])).collect();
    placed.push((20_000, b"efgh"));
    let object = object_with(&placed, 30_000);
    for chunk in [1, 13, 4096] {
        assert_eq!(
            engine_detections(&image, &object, &[chunk], true),
            ["Test.Parts"]
        );
    }
    let later_first_part = object_with(&[(20_000, b"efgh"), (25_000, b"abcd")], 30_000);
    assert_eq!(
        engine_detections(&image, &later_first_part, &[4096], true),
        Vec::<String>::new()
    );
}

#[test]
fn a_next_part_found_only_within_its_gap_of_a_repeated_first_part_is_matched_at_every_chunk_size() {
    let model = two_parts(b"<scr", 0, Some(40), b"evil");
    let bytes = model.image_remembering(PartMemory::FirstAndLatestEnds { latest: 8 });
    let image = Image::open(&bytes).unwrap();
    let repeated: Vec<(usize, &[u8])> = (0..400).map(|index| (index * 100, &b"<scr"[..])).collect();
    let mut near = repeated.clone();
    near.push((30_030, b"evil"));
    let mut far = repeated;
    far.push((30_060, b"evil"));
    let near = object_with(&near, 41_000);
    let far = object_with(&far, 41_000);
    for chunk in [1, 9, 4096, 70_000] {
        assert_eq!(
            engine_detections(&image, &near, &[chunk], true),
            ["Test.Parts"]
        );
        assert_eq!(
            engine_detections(&image, &far, &[chunk], true),
            Vec::<String>::new()
        );
    }
}

fn chain_of_parts(parts: &[&[u8]], placement: Placement) -> Model {
    let mut elements = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            elements.push(PatternElement::PartBreak {
                minimum: 0,
                maximum: None,
            });
        }
        elements.extend(exact_bytes(part));
    }
    Model {
        names: vec!["Test.Chain".to_owned()],
        patterns: vec![Pattern {
            before: None,
            elements,
            after: None,
        }],
        placements: vec![placement],
    }
}

fn assert_found_at_every_chunk_size(model: &Model, object: &[u8]) {
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    for every_match in [true, false] {
        for chunk in [1, 7, 4096, 100_000] {
            assert_eq!(
                engine_detections(&image, object, &[chunk], every_match),
                ["Test.Chain"],
                "chunk {chunk}, every_match {every_match}"
            );
        }
    }
}

fn assert_chain_found_at_every_chunk_size(parts: &[&[u8]]) {
    let placed: Vec<(usize, &[u8])> = parts
        .iter()
        .enumerate()
        .map(|(index, part)| (100 + 1000 * index, *part))
        .collect();
    assert_found_at_every_chunk_size(
        &chain_of_parts(parts, Placement::Anywhere),
        &object_with(&placed, 1_000 * parts.len() + 10_000),
    );
}

#[test]
fn a_chain_whose_parts_without_an_anchor_each_wait_for_the_end_is_matched_to_its_last_part() {
    assert_chain_found_at_every_chunk_size(&[b"abcd", b"X", b"ij", b"Y", b"op", b"Z", b"uv"]);
}

#[test]
fn a_chain_of_ten_parts_without_an_anchor_between_anchored_parts_is_matched_to_its_last_part() {
    assert_chain_found_at_every_chunk_size(&[
        b"abcd", b"A", b"bc", b"B", b"cd", b"C", b"de", b"D", b"ef", b"E", b"fg", b"F", b"gh",
        b"G", b"hi", b"H", b"ij", b"I", b"jk", b"J", b"kl",
    ]);
}

#[test]
fn a_part_found_on_its_own_waits_for_a_first_part_placed_by_a_range_reaching_past_it() {
    let model = chain_of_parts(
        &[b"abcd", b"efgh"],
        Placement::FromStart {
            distance: 0,
            shift: 10_000,
        },
    );
    let object = object_with(&[(100, b"abcd"), (1_100, b"efgh")], 20_000);
    assert_found_at_every_chunk_size(&model, &object);
}

fn random_part_break(random: &mut Random) -> PatternElement {
    let minimum = random.below(3) as u32;
    PatternElement::PartBreak {
        minimum,
        maximum: random.chance(50).then(|| minimum + random.below(20) as u32),
    }
}

fn random_placement_with_ranges(random: &mut Random) -> Placement {
    match random.below(4) {
        0 => Placement::FromStart {
            distance: random.below(40) as u32,
            shift: random.below(300) as u32,
        },
        1 => Placement::BeforeEnd {
            distance: random.below(300) as u32,
            shift: random.below(300) as u32,
        },
        _ => Placement::Anywhere,
    }
}

fn random_chained_model(random: &mut Random, count: usize) -> Model {
    let patterns = (0..count)
        .map(|_| {
            let first = random_pattern(random);
            let mut elements = first.elements;
            for _ in 0..random.below(4) {
                elements.push(random_part_break(random));
                elements.extend(random_pattern(random).elements);
            }
            Pattern {
                before: first.before,
                elements,
                after: None,
            }
        })
        .collect();
    Model {
        names: (0..count)
            .map(|index| format!("Test.Chained-{index}"))
            .collect(),
        placements: (0..count)
            .map(|_| random_placement_with_ranges(random))
            .collect(),
        patterns,
    }
}

fn chunks_and_bounds() -> [(&'static [usize], MatchingBounds); 3] {
    [
        (&[usize::MAX], MatchingBounds::DEFAULT),
        (&[7, 1, 64], MatchingBounds::DEFAULT),
        (
            &[100],
            MatchingBounds {
                queued_reach: Some(16),
                ..MatchingBounds::DEFAULT
            },
        ),
    ]
}

#[test]
fn chains_of_random_parts_are_found_as_a_naive_matcher_finds_them() {
    let mut random = Random(0x0b0d);
    let mut found_in_all = 0;
    for _ in 0..1_500 {
        let model = random_chained_model(&mut random, 12);
        let image = model.image();
        let image = Image::open(&image).unwrap();
        let object = random_object(&mut random);
        let expected = naive_detections(&model, &object);
        found_in_all += expected.len();
        for (chunks, bounds) in chunks_and_bounds() {
            let found: BTreeSet<String> =
                engine_detections_within(&image, &object, chunks, true, &bounds)
                    .into_iter()
                    .collect();
            for (name, pattern) in model.names.iter().zip(&model.patterns) {
                assert_eq!(
                    found.contains(name),
                    expected.contains(name),
                    "{name} {pattern:?} fed by {chunks:?} in {object:?}"
                );
            }
        }
    }
    assert!(found_in_all > 1_000, "{found_in_all}");
}

fn cut_from_a_repeated_unit(random: &mut Random, unit: &[u8], longest: u64) -> Vec<MaskedByte> {
    let length = 1 + random.below(longest);
    let from = random.below(unit.len() as u64);
    (from..from + length)
        .map(|at| MaskedByte::exactly(unit[(at % unit.len() as u64) as usize]))
        .collect()
}

fn alternatives_cut_from_a_repeated_unit(random: &mut Random, unit: &[u8]) -> PatternElement {
    let longest = [3, 12, 40][random.below(3) as usize];
    let count = 2 + random.below(5);
    PatternElement::Choice(
        (0..count)
            .map(|_| cut_from_a_repeated_unit(random, unit, longest))
            .collect(),
    )
}

fn part_cut_from_a_repeated_unit(random: &mut Random, unit: &[u8]) -> Vec<PatternElement> {
    let mut elements = Vec::new();
    let mut run = cut_from_a_repeated_unit(random, unit, 4);
    run.push(MaskedByte::exactly(unit[0]));
    let beside = |random: &mut Random, side| {
        PatternElement::ByteBeside(ByteBeside {
            side,
            byte: MaskedByte::exactly(unit[random.below(unit.len() as u64) as usize]),
            nearest: random.below(2) as u32,
            farthest: 2 + random.below(8) as u32,
        })
    };
    if random.below(5) == 0 {
        elements.push(beside(random, Side::Before));
    }
    if random.below(2) == 0 {
        elements.push(alternatives_cut_from_a_repeated_unit(random, unit));
    }
    elements.extend(run.into_iter().map(PatternElement::Byte));
    if random.below(2) == 0 {
        elements.push(alternatives_cut_from_a_repeated_unit(random, unit));
    }
    if random.below(5) == 0 {
        elements.push(beside(random, Side::After));
    }
    elements
}

fn positions_after(
    element: &PatternElement,
    object: &[u8],
    positions: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    match element {
        PatternElement::Byte(byte) => positions
            .iter()
            .filter(|at| object.get(**at).is_some_and(|found| byte.accepts(*found)))
            .map(|at| at + 1)
            .collect(),
        PatternElement::Choice(strings) => positions
            .iter()
            .flat_map(|at| {
                strings
                    .iter()
                    .filter(|string| {
                        object.get(*at..*at + string.len()).is_some_and(|found| {
                            found
                                .iter()
                                .zip(*string)
                                .all(|(byte, test)| test.accepts(*byte))
                        })
                    })
                    .map(move |string| at + string.len())
            })
            .collect(),
        PatternElement::ByteBeside(beside) => positions
            .iter()
            .copied()
            .filter(|at| {
                (beside.nearest as usize..=beside.farthest as usize).any(|between| {
                    let tested = match beside.side {
                        Side::Before => at.checked_sub(between + 1),
                        Side::After => Some(at + between),
                    };
                    tested
                        .and_then(|tested| object.get(tested))
                        .is_some_and(|byte| beside.byte.accepts(*byte))
                })
            })
            .collect(),
        PatternElement::PartBreak { minimum, maximum } => {
            let mut starts = BTreeSet::new();
            for end in positions {
                let last = maximum.map_or(object.len(), |maximum| end + maximum as usize);
                starts.extend(end + *minimum as usize..=last.min(object.len()));
            }
            starts
        }
        _ => BTreeSet::new(),
    }
}

#[test]
fn parts_of_many_lengths_in_a_repeated_text_stay_within_the_ends_their_image_counts() {
    let mut random = Random(0x7167_4771);
    let mut found_in_all = 0;
    for round in 0..4_000 {
        let unit: &[u8] =
            [&b"\x81\x82"[..], b"\x81\x82\x91", b"\x81\x81\x82"][random.below(3) as usize];
        let mut elements = part_cut_from_a_repeated_unit(&mut random, unit);
        for _ in 0..=random.below(3) {
            let minimum = [0, 1, 5, 100][random.below(4) as usize];
            elements.push(PatternElement::PartBreak {
                minimum,
                maximum: Some(minimum + [1, 2, 3, 50][random.below(4) as usize]),
            });
            elements.extend(part_cut_from_a_repeated_unit(&mut random, unit));
        }
        let end_marker = random.below(2) == 0;
        if end_marker {
            elements.push(PatternElement::Byte(MaskedByte::exactly(0x99)));
        }
        let long = random.below(40) == 0;
        let placement = match random.below(3) {
            0 => Placement::FromStart {
                distance: random.below(9) as u32,
                shift: if long { 4_200 } else { 300 },
            },
            _ => Placement::Anywhere,
        };
        let length = if long { 9_000 } else { 500 };
        let mut object: Vec<u8> = unit.iter().copied().cycle().take(length).collect();
        for _ in 0..random.below(4) {
            let at = random.below(object.len() as u64) as usize;
            object[at] = [0x81, 0x82, 0x99][random.below(3) as usize];
        }
        if end_marker {
            object.push(0x99);
        }
        let starts = match placement {
            Placement::FromStart { distance, shift } => {
                (distance as usize..=(distance + shift) as usize).collect()
            }
            _ => (0..object.len()).collect(),
        };
        let expected = !elements
            .iter()
            .fold(starts, |positions, element| {
                positions_after(element, &object, &positions)
            })
            .is_empty();
        found_in_all += usize::from(expected);
        let model = Model {
            names: vec!["Test.Repeated".to_owned()],
            patterns: vec![Pattern {
                before: None,
                elements,
                after: None,
            }],
            placements: vec![placement],
        };
        let image = model.image();
        let image = Image::open(&image).unwrap();
        for chunks in [&[usize::MAX][..], &[97, 13][..]] {
            assert_eq!(
                !engine_detections(&image, &object, chunks, true).is_empty(),
                expected,
                "round {round}, chunks {chunks:?}, {:?} {:?}",
                model.placements,
                model.patterns
            );
        }
    }
    assert!((300..3_600).contains(&found_in_all), "{found_in_all}");
}

#[test]
fn candidates_waiting_beside_the_queue_give_the_detections_of_verifying_in_anchor_order() {
    let in_anchor_order = MatchingBounds {
        queued_reach: None,
        ..MatchingBounds::DEFAULT
    };
    let mut random = Random(3);
    for _ in 0..1_500 {
        let count = 1 + random.below(6) as usize;
        let model = random_chained_model(&mut random, count);
        let windows = (random.below(2) == 0).then(|| {
            let length = 1 + random.below(24) as u32;
            ReportWindows {
                length,
                overlap: random.below(u64::from(length)) as u32,
            }
        });
        let bytes = model.image_reporting_in(PartMemory::EarliestEnd, windows);
        let image = Image::open(&bytes).unwrap();
        for _ in 0..3 {
            let object = random_object(&mut random);
            let whole = [object.len().max(1)];
            for every_match in [true, false] {
                let expected = engine_detections_within(
                    &image,
                    &object,
                    &whole,
                    every_match,
                    &in_anchor_order,
                );
                for reach in [0, 2, 9] {
                    let waiting = MatchingBounds {
                        queued_reach: Some(reach),
                        ..MatchingBounds::DEFAULT
                    };
                    let chunks: Vec<usize> = (0..1 + random.below(4))
                        .map(|_| 1 + random.below(40) as usize)
                        .collect();
                    for split in [&whole[..], &chunks[..], &[1][..]] {
                        assert_eq!(
                            engine_detections_within(&image, &object, split, every_match, &waiting),
                            expected,
                            "reach {reach}, chunks {split:?}, every_match {every_match}, windows {windows:?}, object {object:02x?}"
                        );
                        assert_eq!(
                            detections_reading(
                                &image,
                                &object,
                                ObjectSource::Read(&OnlyReadAgain(&object)),
                                split,
                                every_match,
                                &MatchingBounds {
                                    whole_object_bytes: Some(0),
                                    ..waiting
                                },
                            ),
                            expected,
                            "read again: reach {reach}, chunks {split:?}, every_match {every_match}, windows {windows:?}, object {object:02x?}"
                        );
                    }
                }
            }
        }
    }
}

struct OnlyReadAgain<'b>(&'b [u8]);

impl ObjectBytes for OnlyReadAgain<'_> {
    fn length(&self) -> u64 {
        self.0.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn one_part_before_ab(
    first: Vec<PatternElement>,
    minimum: u32,
    maximum: u32,
    placement: Placement,
) -> Model {
    let mut elements = first;
    elements.push(PatternElement::PartBreak {
        minimum,
        maximum: Some(maximum),
    });
    elements.extend(exact_bytes(b"ab"));
    Model {
        names: vec!["Test.Chain".to_owned()],
        patterns: vec![Pattern {
            before: None,
            elements,
            after: None,
        }],
        placements: vec![placement],
    }
}

fn assert_found_alike_read_again(model: &Model, object: &[u8], expected: &[&str]) {
    assert_eq!(
        naive_detections(model, object),
        expected.iter().map(|name| (*name).to_owned()).collect()
    );
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let released_at_once = MatchingBounds {
        whole_object_bytes: Some(0),
        ..MatchingBounds::DEFAULT
    };
    let hidden = OnlyReadAgain(object);
    for chunks in [&[1][..], &[7, 13][..], &[4096][..], &[100_000][..]] {
        for every_match in [true, false] {
            assert_eq!(
                engine_detections(&image, object, chunks, every_match),
                expected,
                "chunks {chunks:?}, every_match {every_match}"
            );
            assert_eq!(
                detections_reading(
                    &image,
                    object,
                    ObjectSource::Read(&hidden),
                    chunks,
                    every_match,
                    &released_at_once,
                ),
                expected,
                "read again, chunks {chunks:?}, every_match {every_match}"
            );
        }
    }
}

#[test]
fn a_part_of_several_lengths_reaches_the_next_part_from_each_of_its_ends() {
    let exactly = |bytes: &[u8]| bytes.iter().copied().map(MaskedByte::exactly).collect();
    let mut first = vec![PatternElement::Choice(vec![exactly(b"a"), exactly(b"00")])];
    first.extend(exact_bytes(b"aa"));
    let model = one_part_before_ab(first, 3, 6, Placement::Anywhere);
    for (object, expected) in [
        (&b"aaaa~~~~~~ab"[..], &["Test.Chain"][..]),
        (&b"aaaa~~~~~~~ab"[..], &[][..]),
        (&b"aaa~~~ab"[..], &["Test.Chain"][..]),
        (&b"aaaa~~ab"[..], &["Test.Chain"][..]),
        (&b"aaaaa~~~~~~ab"[..], &["Test.Chain"][..]),
    ] {
        assert_found_alike_read_again(&model, object, expected);
    }
}

#[test]
fn a_first_part_placed_over_a_range_reaches_the_next_part_from_each_of_its_places() {
    let placed = |shift| {
        one_part_before_ab(
            exact_bytes(b"XYZZ").collect(),
            3,
            6,
            Placement::FromStart { distance: 0, shift },
        )
    };
    let near_the_second = b"XYZZ.......XYZZ....ab..";
    assert_found_alike_read_again(&placed(20), near_the_second, &["Test.Chain"]);
    assert_found_alike_read_again(&placed(11), near_the_second, &["Test.Chain"]);
    assert_found_alike_read_again(&placed(10), near_the_second, &[]);
    for places in [
        [100, 4_090, 9_000],
        [4_093, 4_097, 20_000],
        [8_191, 8_195, 16_384],
        [1, 2_000, 12_287],
    ] {
        let object = object_with(&places.map(|at| (at, &b"XYZZ"[..])), 30_000);
        for place in places {
            let mut object = object.clone();
            object[place + 9..place + 11].copy_from_slice(b"ab");
            assert_found_alike_read_again(&placed(20_000), &object, &["Test.Chain"]);
        }
    }
}

#[test]
fn a_byte_beside_a_part_is_no_part_of_the_distance_to_another_part_or_of_an_offset() {
    let beside = |side| {
        PatternElement::ByteBeside(ByteBeside {
            side,
            byte: MaskedByte::exactly(b'('),
            nearest: 1,
            farthest: 2,
        })
    };
    let mut before = vec![beside(Side::Before)];
    before.extend(exact_bytes(b"XYZZ"));
    let mut after: Vec<PatternElement> = exact_bytes(b"XYZZ").collect();
    after.push(beside(Side::After));
    let model = one_part_before_ab(
        before,
        3,
        6,
        Placement::FromStart {
            distance: 6,
            shift: 0,
        },
    );
    assert_found_alike_read_again(&model, b"....(.XYZZ...ab..", &["Test.Chain"]);
    assert_found_alike_read_again(&model, b"...(..XYZZ...ab..", &["Test.Chain"]);
    assert_found_alike_read_again(&model, b".....(XYZZ...ab..", &[]);
    assert_found_alike_read_again(&model, b"......(.XYZZ...ab..", &[]);
    let model = one_part_before_ab(after, 3, 6, Placement::Anywhere);
    assert_found_alike_read_again(&model, b"..XYZZ.(.ab..", &["Test.Chain"]);
    assert_found_alike_read_again(&model, b"..XYZZ..(...ab..", &["Test.Chain"]);
    assert_found_alike_read_again(&model, b"..XYZZ..(....ab..", &[]);
    assert_found_alike_read_again(&model, b"..XYZZ(..ab..", &[]);
}

fn one_signature_anywhere(elements: Vec<PatternElement>) -> Model {
    Model {
        names: vec!["Test.Chain".to_owned()],
        patterns: vec![Pattern {
            before: None,
            elements,
            after: None,
        }],
        placements: vec![Placement::Anywhere],
    }
}

#[test]
fn a_byte_beside_a_part_is_found_up_to_both_edges_of_the_object_and_of_its_distance() {
    let beside = |side| {
        PatternElement::ByteBeside(ByteBeside {
            side,
            byte: MaskedByte::exactly(b'('),
            nearest: 0,
            farthest: 32,
        })
    };
    let mut before = vec![beside(Side::Before)];
    before.extend(exact_bytes(b"XYZZ"));
    let before = one_signature_anywhere(before);
    let mut after: Vec<PatternElement> = exact_bytes(b"XYZZ").collect();
    after.push(beside(Side::After));
    let after = one_signature_anywhere(after);
    for (between, expected) in [
        (0, &["Test.Chain"][..]),
        (5, &["Test.Chain"][..]),
        (32, &["Test.Chain"][..]),
        (33, &[][..]),
    ] {
        let dots = ".".repeat(between);
        for around in ["", "........................................"] {
            let object = format!("{around}({dots}XYZZ{around}");
            assert_found_alike_read_again(&before, object.as_bytes(), expected);
            let object = format!("{around}XYZZ{dots}({around}");
            assert_found_alike_read_again(&after, object.as_bytes(), expected);
        }
    }
}

#[test]
fn a_part_without_an_anchor_is_looked_for_after_the_last_place_of_a_first_part_over_a_range() {
    let high_nibble = |value: u8| PatternElement::Byte(MaskedByte { value, mask: 0xf0 });
    let mut elements: Vec<PatternElement> = exact_bytes(b"KK").collect();
    elements.push(PatternElement::PartBreak {
        minimum: 2,
        maximum: Some(4),
    });
    elements.extend([high_nibble(0xa0), high_nibble(0xb0)]);
    let mut model = one_signature_anywhere(elements);
    model.placements = vec![Placement::FromStart {
        distance: 0,
        shift: 20,
    }];
    for (between, expected) in [
        (1, &["Test.Chain"][..]),
        (4, &["Test.Chain"][..]),
        (5, &[][..]),
    ] {
        let mut object = b"KKKKKKKKKKKK".to_vec();
        object.resize(object.len() + between, b'.');
        object.extend([0xa5, 0xb5, b'.', b'.']);
        assert_found_alike_read_again(&model, &object, expected);
    }
}

#[test]
fn a_candidate_waiting_far_ahead_is_verified_from_its_bytes_read_again() {
    const REACH: u32 = 1 << 20;
    let in_parts = two_parts(b"PQRS", 0, None, b"TU");
    let model = Model {
        names: vec![
            "Test.FarAhead".to_owned(),
            "Test.FarAheadInParts".to_owned(),
        ],
        patterns: vec![
            Pattern {
                before: None,
                elements: exact_bytes(b"AxB").collect(),
                after: None,
            },
            in_parts.patterns[0].clone(),
        ],
        placements: vec![
            Placement::FromStart {
                distance: 0,
                shift: REACH,
            },
            Placement::FromStart {
                distance: 0,
                shift: REACH,
            },
        ],
    };
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let object = object_with(
        &[(100, b"PQRS"), (200, b"TU"), (300, b"AxB")],
        REACH as usize,
    );
    let hidden = OnlyReadAgain(&object);
    for every_match in [true, false] {
        let in_memory = engine_detections_within(
            &image,
            &object,
            &[object.len()],
            every_match,
            &MatchingBounds::DEFAULT,
        );
        for chunks in [&[4096][..], &[65_536][..], &[7, 13_001][..]] {
            let read_again = detections_reading(
                &image,
                &object,
                ObjectSource::Read(&hidden),
                chunks,
                every_match,
                &MatchingBounds::DEFAULT,
            );
            assert_eq!(
                read_again, in_memory,
                "chunks {chunks:?}, every_match {every_match}"
            );
        }
        if every_match {
            let mut found = in_memory.clone();
            found.sort();
            assert_eq!(found, ["Test.FarAhead", "Test.FarAheadInParts"]);
        }
    }
}

#[test]
fn a_part_whose_gap_reaches_past_the_end_is_matched_alike_read_again() {
    let released_at_once = MatchingBounds {
        whole_object_bytes: Some(0),
        ..MatchingBounds::DEFAULT
    };
    let model = two_parts(b"PQRS", 0, Some(200_000), b"Z");
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let object = object_with(&[(0, b"PQRS")], 10_000);
    let hidden = OnlyReadAgain(&object);
    for every_match in [true, false] {
        let in_memory = engine_detections_within(
            &image,
            &object,
            &[object.len()],
            every_match,
            &MatchingBounds::DEFAULT,
        );
        assert_eq!(in_memory, Vec::<String>::new());
        for chunks in [&[1024][..], &[4096][..], &[7, 13][..]] {
            assert_eq!(
                detections_reading(
                    &image,
                    &object,
                    ObjectSource::Read(&hidden),
                    chunks,
                    every_match,
                    &released_at_once,
                ),
                in_memory,
                "chunks {chunks:?}, every_match {every_match}"
            );
        }
    }
}

fn anywhere(names_and_bytes: &[(&str, &[u8])]) -> Model {
    Model {
        names: names_and_bytes
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
        patterns: names_and_bytes
            .iter()
            .map(|(_, bytes)| Pattern {
                before: None,
                elements: exact_bytes(bytes).collect(),
                after: None,
            })
            .collect(),
        placements: vec![Placement::Anywhere; names_and_bytes.len()],
    }
}

#[test]
fn signatures_in_and_after_runs_of_one_byte_are_found_as_a_naive_matcher_finds_them_at_every_chunk_size()
 {
    let model = anywhere(&[
        ("Test.Rar5", b"Rar!\x1a\x07\x01\x00"),
        ("Test.Rar4", b"Rar!\x1a\x07\x00"),
        ("Test.SpacesThenEnd", b"        end"),
        ("Test.Zeros", &[0; 16]),
        ("Test.SpacesThenMark", b"  \x1a\x07"),
    ]);
    let bytes = model.image();
    let image = Image::open(&bytes).unwrap();
    let mut random = Random(0x7275_6e73);
    for _ in 0..200 {
        let mut object = Vec::new();
        for _ in 0..random.below(8) {
            let run = if random.chance(50) { b' ' } else { 0 };
            object.extend(std::iter::repeat_n(run, random.below(300) as usize));
            match random.below(5) {
                0 => object.extend_from_slice(b"Rar!\x1a\x07\x01\x00"),
                1 => object.extend_from_slice(b"Rar!\x1a\x07\x00"),
                2 => object.extend_from_slice(b"end"),
                3 => object.extend_from_slice(b"\x1a\x07"),
                _ => object.push(b'.'),
            }
        }
        let expected = naive_detections(&model, &object);
        for chunk in [1, 3, 64, 4096] {
            let found: BTreeSet<String> = engine_detections(&image, &object, &[chunk], true)
                .into_iter()
                .collect();
            assert_eq!(found, expected, "chunk {chunk}, object {object:02x?}");
        }
    }
}

#[test]
fn rar_marks_between_runs_of_spaces_are_found_as_types_where_they_are_found_between_other_bytes() {
    const RECOGNITION: SignatureGroup = SignatureGroup(15);
    let mut builder = ImageBuilder::new();
    for (mark, found) in [
        (&b"Rar!\x1a\x07\x01\x00"[..], ObjectKind::Rar5SelfExtracting),
        (&b"Rar!\x1a\x07\x00"[..], ObjectKind::Rar),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &Pattern {
                    before: None,
                    elements: exact_bytes(mark).collect(),
                    after: None,
                },
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 64,
    });
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "binary data".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let types_found_between = |filler: u8| {
        let mut object = Vec::new();
        for (spaces, mark) in [
            (0, &b"Rar!\x1a\x07\x01\x00"[..]),
            (1, b"Rar!\x1a\x07\x00"),
            (4, b"Rar!\x1a\x07\x01\x00"),
            (5, b"Rar!\x1a\x07\x01\x00"),
            (63, b"Rar!\x1a\x07\x00"),
            (300, b"Rar!\x1a\x07\x01\x00"),
        ] {
            object.extend(std::iter::repeat_n(filler, spaces));
            object.extend_from_slice(mark);
        }
        object.extend(std::iter::repeat_n(filler, 40));
        types_found_in(&image, &object)
    };

    let between_spaces = types_found_between(b' ');

    assert_eq!(between_spaces, types_found_between(b'.'));
    assert!(
        between_spaces
            .iter()
            .any(|(_, kind)| *kind == ObjectKind::Rar5SelfExtracting)
    );
}

fn types_found_in(image: &Image<'_>, object: &[u8]) -> Vec<(u64, ObjectKind)> {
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

    scan_object(image, request, || Ok(None), object)
        .unwrap()
        .types_found
        .iter()
        .map(|found| (found.offset, found.kind))
        .collect()
}
