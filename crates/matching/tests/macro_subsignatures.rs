#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;

use debar_image::{
    Category, ContentSubsignature, CountComparison, CountTest, Expression, Image, ImageBuilder,
    Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MacroGroup,
    MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, ReportWindows, SignatureGroup, Subsignature,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternScan, PatternSettings,
    ScanEnd, UnwantedCategories, largest_matching_state_bytes,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const OTHER_GROUP: SignatureGroup = SignatureGroup(1);
const ALPHABET: [u8; 3] = *b"abc";
const HIGHEST_COUNT_TOLD_APART: u32 = 5;
const RUN: usize = 3;

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % bound.max(1)
    }

    fn text(&mut self, shortest: u64, longest: u64) -> Vec<u8> {
        (0..shortest + self.below(longest - shortest + 1))
            .map(|_| ALPHABET[self.below(3) as usize])
            .collect()
    }
}

#[derive(Debug, Clone)]
enum Sub {
    Bytes(Vec<u8>),
    Macro(MacroSubsignature),
}

struct Database {
    signatures: Vec<Vec<Sub>>,
    groups: Vec<(MacroGroup, Vec<u8>)>,
    windows: Option<ReportWindows>,
}

fn plain(bytes: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: bytes
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn group(number: u8) -> MacroGroup {
    MacroGroup::numbered(number).unwrap()
}

fn followed(minimum: u16, maximum: u16, number: u8) -> Sub {
    Sub::Macro(MacroSubsignature {
        group: group(number),
        minimum,
        maximum,
    })
}

fn image_of(database: &Database) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let conditions = LogicalConditions::default();
    for (number, subs) in database.signatures.iter().enumerate() {
        let subsignatures: Vec<Subsignature> = subs
            .iter()
            .map(|sub| match sub {
                Sub::Bytes(bytes) => Subsignature::Content(ContentSubsignature {
                    placement: Placement::Anywhere,
                    patterns: vec![plain(bytes)],
                }),
                Sub::Macro(subsignature) => Subsignature::Macro(*subsignature),
            })
            .collect();
        for index in 0..subs.len() as u16 {
            for count in 1..=HIGHEST_COUNT_TOLD_APART {
                let counted = |index, comparison| Expression::Subsignature {
                    index,
                    count: Some(CountTest {
                        comparison,
                        distinct_at_least: 0,
                    }),
                };
                let expression = (0..subs.len() as u16).filter(|other| *other != index).fold(
                    counted(index, CountComparison::Exactly(count)),
                    |expression, other| {
                        Expression::All(
                            Box::new(expression),
                            Box::new(Expression::Any(
                                Box::new(counted(other, CountComparison::Exactly(0))),
                                Box::new(counted(other, CountComparison::MoreThan(0))),
                            )),
                        )
                    },
                );
                builder
                    .add_logical_signature(&LogicalSignature {
                        outcome: LogicalOutcome::Detection,
                        group: GENERIC,
                        category: Category::Malware,
                        name: &format!("{number}.{index}={count}"),
                        indicator: Indicator::Strong,
                        expression: &expression,
                        subsignatures: &subsignatures,
                        conditions: &conditions,
                    })
                    .unwrap();
            }
        }
    }
    for (group, bytes) in &database.groups {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &plain(bytes),
                outcome: PatternOutcome::SeenByMacros(*group),
            })
            .unwrap();
    }
    if let Some(windows) = database.windows {
        builder.set_report_windows(GENERIC, windows);
    }
    describe_binary_data(&mut builder, vec![GENERIC]);
    builder.finish().unwrap()
}

fn describe_binary_data(builder: &mut ImageBuilder, groups: Vec<SignatureGroup>) {
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "binary data".to_owned(),
            groups,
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

fn detected(image: &[u8], object: &[u8], chunk: usize) -> Vec<String> {
    let image = Image::open(image).unwrap();
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(&image, request, object, || Ok(None)).unwrap();
    let outcomes = loop {
        for piece in object.chunks(chunk) {
            scan.feed(piece).unwrap();
        }
        match scan.finish().unwrap() {
            ScanEnd::Complete(outcomes) | ScanEnd::OutOfWork(outcomes) => break outcomes,
            ScanEnd::SecondPassNeeded(second) => scan = *second,
            ScanEnd::WholeObjectNeeded(waiting) => {
                break waiting
                    .match_whole_object(&object)
                    .unwrap()
                    .into_outcomes()
                    .unwrap();
            }
        }
    };
    outcomes
        .logical
        .detections()
        .map(|detection| detection.name.clone())
        .collect()
}

fn windows_of(object: &[u8], windows: Option<ReportWindows>) -> Vec<(usize, usize)> {
    let Some(windows) = windows else {
        return vec![(0, object.len())];
    };
    let (length, overlap) = (windows.length as usize, windows.overlap as usize);
    let mut spans = Vec::new();
    let mut from = 0;
    loop {
        let to = (from + length).min(object.len());
        spans.push((from, to));
        if to - from < length {
            return spans;
        }
        from += length - overlap;
    }
}

#[derive(Default, Clone, Copy)]
struct Counted {
    count: u32,
    last: Option<usize>,
}

fn tested(
    subs: &[Sub],
    counted: &mut [Counted],
    index: usize,
    start: Option<usize>,
    met: &BTreeMap<u8, usize>,
) {
    let Some(Sub::Macro(subsignature)) = subs.get(index + 1) else {
        return;
    };
    if counted[index].count < 2 {
        return;
    }
    let last = counted[index].last.unwrap();
    let holds = met
        .get(&subsignature.group.number())
        .copied()
        .filter(|met| {
            (last + usize::from(subsignature.minimum)..=last + usize::from(subsignature.maximum))
                .contains(met)
        });
    if let Some(met) = holds {
        counted[index + 1].count += 1;
        counted[index + 1].last = Some(met);
    } else {
        counted[index].count -= 1;
        counted[index].last = start;
    }
}

fn expected(database: &Database, object: &[u8]) -> Vec<String> {
    enum What {
        Group(u8),
        Sub(usize, usize),
    }
    let mut bodies: Vec<(&[u8], What)> = Vec::new();
    for (number, subs) in database.signatures.iter().enumerate() {
        for (index, sub) in subs.iter().enumerate() {
            if let Sub::Bytes(bytes) = sub {
                bodies.push((bytes, What::Sub(number, index)));
            }
        }
    }
    for (group, bytes) in &database.groups {
        bodies.push((bytes, What::Group(group.number())));
    }
    let mut met = BTreeMap::new();
    let mut counted: Vec<Vec<Counted>> = database
        .signatures
        .iter()
        .map(|subs| vec![Counted::default(); subs.len()])
        .collect();
    for (from, to) in windows_of(object, database.windows) {
        for met_at in from + 1..=to {
            for run in (1..=RUN).rev() {
                for (bytes, what) in &bodies {
                    let Some(start) = met_at.checked_sub(run).filter(|start| *start >= from) else {
                        continue;
                    };
                    if bytes.len().min(RUN) != run || !object[start..to].starts_with(bytes) {
                        continue;
                    }
                    match what {
                        What::Group(number) => {
                            met.insert(*number, start);
                        }
                        What::Sub(number, index) => {
                            let subs = &database.signatures[*number];
                            let counted = &mut counted[*number];
                            if counted[*index].last.is_some_and(|last| start <= last) {
                                continue;
                            }
                            let followed = matches!(subs.get(index + 1), Some(Sub::Macro(_)));
                            counted[*index].count += 1;
                            if counted[*index].count == 1 || !followed {
                                counted[*index].last = Some(start);
                            }
                            tested(subs, counted, *index, Some(start), &met);
                        }
                    }
                }
            }
        }
    }
    let mut names = Vec::new();
    for (number, subs) in database.signatures.iter().enumerate() {
        for index in 0..subs.len() {
            tested(subs, &mut counted[number], index, None, &met);
        }
        for (index, counted) in counted[number].iter().enumerate() {
            if (1..=HIGHEST_COUNT_TOLD_APART).contains(&counted.count) {
                names.push(format!("{number}.{index}={}", counted.count));
            }
        }
    }
    names
}

fn random_database(random: &mut Random) -> Database {
    let mut taken: Vec<Vec<u8>> = Vec::new();
    let mut unlike_the_others = |random: &mut Random, shortest: u64| loop {
        let text = random.text(shortest, 4);
        let run = text[..text.len().min(RUN)].to_vec();
        if !taken.contains(&run) {
            taken.push(run);
            return text;
        }
    };
    let groups = (0..=random.below(3))
        .map(|_| {
            (
                group(random.below(2) as u8 * 31),
                unlike_the_others(random, 2),
            )
        })
        .collect();
    let signatures = (0..=random.below(3))
        .map(|_| {
            let mut subs = Vec::new();
            if random.below(6) == 0 {
                subs.push(followed(0, 9, 0));
            }
            for _ in 0..=random.below(2) {
                subs.push(Sub::Bytes(unlike_the_others(random, 3)));
                for _ in 0..[1, 1, 1, 0, 2][random.below(5) as usize] {
                    let minimum = random.below(6) as u16;
                    subs.push(followed(
                        minimum,
                        minimum + random.below(9) as u16,
                        random.below(2) as u8 * 31,
                    ));
                }
            }
            subs
        })
        .collect();
    let length = 12 + random.below(20) as u32;
    Database {
        signatures,
        groups,
        windows: (random.below(2) == 0).then_some(ReportWindows { length, overlap: 4 }),
    }
}

#[test]
fn a_macro_counts_as_a_walk_that_meets_every_match_in_order_does_whatever_the_chunks() {
    let mut random = Random(1043);
    let mut found = 0;
    for round in 0..400 {
        let database = random_database(&mut random);
        let image = image_of(&database);
        for _ in 0..8 {
            let object = random.text(0, 90);
            let expected = expected(&database, &object);
            found += expected.len();
            for chunk in [1, 5, 1000] {
                assert_eq!(
                    detected(&image, &object, chunk),
                    expected,
                    "round {round}, chunk {chunk}, windows {:?}, {:?}, groups {:?}, object {}",
                    database.windows,
                    database.signatures,
                    database.groups,
                    object.escape_ascii()
                );
            }
        }
    }
    assert!(found > 4000, "{found}");
}

#[test]
fn a_group_met_in_another_signature_group_answers_no_macro() {
    for (bodies_of, reported) in [(GENERIC, true), (OTHER_GROUP, false)] {
        let mut builder = ImageBuilder::new();
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: GENERIC,
                category: Category::Malware,
                name: "Test.Macro",
                indicator: Indicator::Strong,
                expression: &Expression::All(
                    Box::new(Expression::Subsignature {
                        index: 0,
                        count: None,
                    }),
                    Box::new(Expression::Subsignature {
                        index: 1,
                        count: None,
                    }),
                ),
                subsignatures: &[
                    Subsignature::Content(ContentSubsignature {
                        placement: Placement::Anywhere,
                        patterns: vec![plain(b"abc")],
                    }),
                    Subsignature::Macro(MacroSubsignature {
                        group: group(7),
                        minimum: 3,
                        maximum: 5,
                    }),
                ],
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
        builder
            .add_pattern_signature(&PatternSignature {
                group: bodies_of,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &plain(b"xy"),
                outcome: PatternOutcome::SeenByMacros(group(7)),
            })
            .unwrap();
        describe_binary_data(&mut builder, vec![GENERIC, OTHER_GROUP]);
        let image = builder.finish().unwrap();
        assert_eq!(
            !detected(&image, b"--abcxy--abcxy--", 1000).is_empty(),
            reported
        );
    }
}

#[test]
fn an_image_with_macros_needs_room_for_the_matches_that_wait_for_their_turn() {
    let with = |subs: Vec<Sub>| {
        let image = image_of(&Database {
            signatures: vec![subs],
            groups: vec![(group(1), b"xyz".to_vec())],
            windows: None,
        });
        largest_matching_state_bytes(&Image::open(&image).unwrap()).unwrap()
    };
    let without_a_macro = with(vec![
        Sub::Bytes(b"abc".to_vec()),
        Sub::Bytes(b"abcd".to_vec()),
    ]);
    let with_a_macro = with(vec![Sub::Bytes(b"abc".to_vec()), followed(1, 2, 1)]);
    assert!(
        with_a_macro > without_a_macro,
        "{with_a_macro} {without_a_macro}"
    );
}
