#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::ops::Range;

use debar_image::{
    Category, ContentSubsignature, CountComparison, CountTest, Expression, Image, ImageBuilder,
    Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MacroGroup,
    MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, PartMemory, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, ReportWindows, SignatureGroup,
    Subsignature,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternScan, PatternSettings,
    ScanEnd, UnwantedCategories, largest_matching_state_bytes,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const OTHER_GROUP: SignatureGroup = SignatureGroup(1);
const LETTERS: [u8; 4] = *b"abcd";
const HIGHEST_COUNT_TOLD_APART: u32 = 5;
const RUN: usize = 3;
const LATEST_ENDS_REMEMBERED: usize = 2;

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
            .map(|_| LETTERS[self.below(4) as usize])
            .collect()
    }

    fn one_of<'a, T>(&mut self, choices: &'a [T]) -> &'a T {
        &choices[self.below(choices.len() as u64) as usize]
    }
}

#[derive(Debug, Clone)]
struct Part {
    least_before: usize,
    most_before: Option<usize>,
    exact: Vec<u8>,
    any_bytes: usize,
    far: Vec<u8>,
    then: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct Body {
    first_part_starts_at: Option<(usize, usize)>,
    parts: Vec<Part>,
}

#[derive(Debug, Clone)]
enum Sub {
    Body(Body),
    Macro(MacroSubsignature),
}

#[derive(Default)]
struct Database {
    signatures: Vec<Vec<Sub>>,
    groups: Vec<(MacroGroup, Body)>,
    beside: Vec<Body>,
    windows: Option<ReportWindows>,
}

fn exactly(bytes: &[u8]) -> Vec<MaskedByte> {
    bytes.iter().copied().map(MaskedByte::exactly).collect()
}

fn plain(bytes: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: exactly(bytes)
            .into_iter()
            .map(PatternElement::Byte)
            .collect(),
        after: None,
    }
}

impl Part {
    fn alone(exact: &[u8]) -> Self {
        Self {
            least_before: 0,
            most_before: None,
            exact: exact.to_vec(),
            any_bytes: 0,
            far: Vec::new(),
            then: Vec::new(),
        }
    }

    fn longest(&self) -> usize {
        self.exact.len()
            + self.any_bytes
            + self.far.len()
            + self.then.iter().map(Vec::len).max().unwrap_or(0)
    }

    fn written(&self, random: &mut Random) -> Vec<u8> {
        let mut bytes = self.exact.clone();
        let any_bytes = self.any_bytes as u64;
        bytes.extend(random.text(any_bytes, any_bytes));
        bytes.extend(&self.far);
        if !self.then.is_empty() {
            bytes.extend(random.one_of(&self.then));
        }
        bytes
    }

    fn end_at(&self, object: &[u8], start: usize) -> Option<usize> {
        let far = start + self.exact.len() + self.any_bytes;
        let end = far + self.far.len();
        let begins = object[start..].starts_with(&self.exact);
        let after = object.get(end..)?;
        if !begins || object[far..end] != self.far {
            return None;
        }
        if self.then.is_empty() {
            return Some(end);
        }
        self.then
            .iter()
            .filter(|choice| after.starts_with(choice))
            .map(|choice| end + choice.len())
            .min()
    }
}

impl Body {
    fn of_one_part(exact: &[u8]) -> Self {
        Self {
            first_part_starts_at: None,
            parts: vec![Part::alone(exact)],
        }
    }

    fn placement(&self) -> Placement {
        self.first_part_starts_at
            .map_or(Placement::Anywhere, |(first, last)| Placement::FromStart {
                distance: first as u32,
                shift: (last - first) as u32,
            })
    }

    fn pattern(&self) -> Pattern {
        let mut elements = Vec::new();
        for (index, part) in self.parts.iter().enumerate() {
            if index > 0 {
                elements.push(PatternElement::PartBreak {
                    minimum: part.least_before as u32,
                    maximum: part.most_before.map(|most| most as u32),
                });
            }
            elements.extend(exactly(&part.exact).into_iter().map(PatternElement::Byte));
            let any_bytes = std::iter::repeat_n(MaskedByte::ANY, part.any_bytes);
            elements.extend(any_bytes.map(PatternElement::Byte));
            elements.extend(exactly(&part.far).into_iter().map(PatternElement::Byte));
            if !part.then.is_empty() {
                elements.push(PatternElement::Choice(
                    part.then.iter().map(|choice| exactly(choice)).collect(),
                ));
            }
        }
        Pattern {
            before: None,
            elements,
            after: None,
        }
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
    builder_of(database).finish().unwrap()
}

fn builder_of(database: &Database) -> ImageBuilder {
    let mut builder = ImageBuilder::new();
    let conditions = LogicalConditions::default();
    for (number, subs) in database.signatures.iter().enumerate() {
        let subsignatures: Vec<Subsignature> = subs
            .iter()
            .map(|sub| match sub {
                Sub::Body(body) => Subsignature::Content(ContentSubsignature {
                    in_either_case: false,
                    placement: body.placement(),
                    patterns: vec![body.pattern()],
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
    let seen_by_macros = database
        .groups
        .iter()
        .map(|(group, body)| (body, PatternOutcome::SeenByMacros(*group)));
    let beside = database.beside.iter().map(|body| {
        let outcome = PatternOutcome::Detection {
            name: "Test.Beside",
            indicator: Indicator::Strong,
        };
        (body, outcome)
    });
    for (body, outcome) in seen_by_macros.chain(beside) {
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: body.placement(),
                report_rank: 0,
                pattern: &body.pattern(),
                outcome,
            })
            .unwrap();
    }
    if let Some(windows) = database.windows {
        builder.set_report_windows(GENERIC, windows);
    }
    builder.set_part_memory(
        GENERIC,
        PartMemory::FirstAndLatestEnds {
            latest: LATEST_ENDS_REMEMBERED as u32,
        },
    );
    describe_binary_data(&mut builder, vec![GENERIC]);
    builder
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

fn request(object: &[u8]) -> PatternRequest<'static> {
    PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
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
    }
}

fn detected(image: &[u8], object: &[u8], chunk: usize) -> Vec<String> {
    found_within(&MatchingBounds::DEFAULT, image, object, chunk)
}

fn found_within(bounds: &MatchingBounds, image: &[u8], object: &[u8], chunk: usize) -> Vec<String> {
    let image = Image::open(image).unwrap();
    let mut request = request(object);
    request.settings.bounds = bounds;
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
        .map(|detection| image.signature_name(detection.name).unwrap().text)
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

#[derive(Clone, Copy)]
enum BodyOf {
    Group(u8),
    Sub(usize, usize),
    NoMacro,
}

struct PartWalked<'d> {
    part: &'d Part,
    number: usize,
    body: usize,
}

#[derive(Default, Clone)]
struct Slots {
    held: Vec<usize>,
    written_last: usize,
}

impl Slots {
    fn write(&mut self, value: usize) -> usize {
        if self.held.len() <= LATEST_ENDS_REMEMBERED {
            self.held.push(value);
            self.written_last = self.held.len() - 1;
        } else {
            self.written_last = if self.written_last == LATEST_ENDS_REMEMBERED {
                1
            } else {
                self.written_last + 1
            };
            self.held[self.written_last] = value;
        }
        self.written_last
    }
}

#[derive(Default, Clone)]
struct Chained {
    ends: Vec<Slots>,
    starts: Vec<usize>,
}

impl Chained {
    fn completed_by(
        &mut self,
        parts: &[Part],
        number: usize,
        matched: Range<usize>,
    ) -> Option<usize> {
        self.ends.resize(parts.len(), Slots::default());
        if number == 1 {
            let slot = self.ends[0].write(matched.end);
            self.starts.resize(self.starts.len().max(slot + 1), 0);
            self.starts[slot] = matched.start;
            return None;
        }
        let part = &parts[number - 1];
        let slot = self.ends[number - 2].held.iter().position(|end| {
            matched.start >= end + part.least_before
                && part
                    .most_before
                    .is_none_or(|most| matched.start <= end + most)
        })?;
        if number == 2 {
            self.ends[0].held.swap(0, slot);
            self.starts.swap(0, slot);
        }
        if number == parts.len() {
            return Some(self.starts[0]);
        }
        self.ends[number - 1].write(matched.end);
        None
    }
}

fn every_body(database: &Database) -> Vec<(&Body, BodyOf)> {
    let mut bodies: Vec<(&Body, BodyOf)> = Vec::new();
    for (number, subs) in database.signatures.iter().enumerate() {
        for (index, sub) in subs.iter().enumerate() {
            if let Sub::Body(body) = sub {
                bodies.push((body, BodyOf::Sub(number, index)));
            }
        }
    }
    for (group, body) in &database.groups {
        bodies.push((body, BodyOf::Group(group.number())));
    }
    for body in &database.beside {
        bodies.push((body, BodyOf::NoMacro));
    }
    bodies
}

fn parts_in_the_order_walked<'d>(bodies: &[(&'d Body, BodyOf)]) -> Vec<PartWalked<'d>> {
    let mut walked: Vec<PartWalked<'d>> = Vec::new();
    for (body, (parts, _)) in bodies
        .iter()
        .map(|(body, of)| (&body.parts, of))
        .enumerate()
    {
        for (index, part) in parts.iter().enumerate() {
            walked.push(PartWalked {
                part,
                number: if parts.len() == 1 { 0 } else { index + 1 },
                body,
            });
        }
    }
    walked.sort_by_key(|walked| (Reverse(walked.part.exact.len().min(RUN)), walked.number));
    walked
}

fn expected(database: &Database, object: &[u8]) -> Vec<String> {
    let bodies = every_body(database);
    let walked = parts_in_the_order_walked(&bodies);
    let mut met = BTreeMap::new();
    let mut furthest_part = 1;
    let mut chained = vec![Chained::default(); bodies.len()];
    let mut counted: Vec<Vec<Counted>> = database
        .signatures
        .iter()
        .map(|subs| vec![Counted::default(); subs.len()])
        .collect();
    for (from, to) in windows_of(object, database.windows) {
        for met_at in from + 1..=to {
            for PartWalked { part, number, body } in &walked {
                let run = part.exact.len().min(RUN);
                let Some(start) = met_at.checked_sub(run).filter(|start| *start >= from) else {
                    continue;
                };
                let (of, belongs_to) = bodies[*body];
                let placed = of
                    .first_part_starts_at
                    .filter(|_| *number <= 1)
                    .is_none_or(|(first, last)| (first..=last).contains(&start));
                let Some(end) = part
                    .end_at(&object[..to], start)
                    .filter(|_| placed && *number <= furthest_part)
                else {
                    continue;
                };
                if let BodyOf::Group(group) = belongs_to {
                    met.insert(group, start);
                    continue;
                }
                let unpreceded = |ends: &[Slots]| {
                    ends.get(*number - 2)
                        .is_none_or(|before| before.held.is_empty())
                };
                if *number > 1 && unpreceded(&chained[*body].ends) {
                    continue;
                }
                let completed = if *number == 0 {
                    Some(start)
                } else {
                    furthest_part = furthest_part.max(*number + 1);
                    chained[*body].completed_by(&of.parts, *number, start..end)
                };
                let (Some(start), BodyOf::Sub(signature, index)) = (completed, belongs_to) else {
                    continue;
                };
                let subs = &database.signatures[signature];
                let counted = &mut counted[signature];
                let passed = |last: usize| start < last || (*number == 0 && start == last);
                if counted[index].last.is_some_and(passed) {
                    continue;
                }
                let followed = matches!(subs.get(index + 1), Some(Sub::Macro(_)));
                counted[index].count += 1;
                if counted[index].count == 1 || !followed {
                    counted[index].last = Some(start);
                }
                tested(subs, counted, index, Some(start), &met);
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

#[derive(Default)]
struct RunsTaken(Vec<Vec<u8>>);

impl RunsTaken {
    fn unlike_the_others(&mut self, random: &mut Random, shortest: u64) -> Vec<u8> {
        loop {
            let text = random.text(shortest, 4);
            let run = text[..text.len().min(RUN)].to_vec();
            if !self.0.contains(&run) {
                self.0.push(run);
                return text;
            }
        }
    }

    fn body(&mut self, random: &mut Random, most_parts: u64, shortest: u64) -> Body {
        let parts = (0..=random.below(most_parts))
            .map(|_| {
                let least_before = [0, 0, 1, 3, 5][random.below(5) as usize];
                let most_before =
                    [None, None, Some(1), Some(4), Some(12)][random.below(5) as usize];
                let exact = self.unlike_the_others(random, shortest);
                let reaches_far = exact.len() >= RUN && random.below(4) == 0;
                Part {
                    least_before,
                    most_before,
                    any_bytes: if reaches_far {
                        random.below(90) as usize
                    } else {
                        0
                    },
                    far: if reaches_far {
                        [b"zq", random.text(1, 2).as_slice()].concat()
                    } else {
                        Vec::new()
                    },
                    exact,
                    then: (0..[0, 0, 0, 2, 3][random.below(5) as usize])
                        .map(|_| random.text(1, 3))
                        .collect(),
                }
            })
            .collect();
        let first = random.below(12) as usize;
        Body {
            first_part_starts_at: (random.below(8) == 0)
                .then(|| (first, first + random.below(200) as usize)),
            parts,
        }
    }
}

fn random_database(random: &mut Random, (most_parts, most_beside): (u64, u64)) -> Database {
    let mut runs = RunsTaken::default();
    let groups = (0..=random.below(3))
        .map(|_| {
            let mut body = runs.body(random, most_parts.min(3), 2);
            body.first_part_starts_at = None;
            (group(random.below(2) as u8 * 31), body)
        })
        .collect();
    let signatures = (0..=random.below(2))
        .map(|_| {
            let mut subs = Vec::new();
            if random.below(6) == 0 {
                subs.push(followed(0, 9, 0));
            }
            for _ in 0..=random.below(2) {
                let macros_after = *random.one_of(&[1, 1, 1, 0, 2]);
                let most_parts = if macros_after == 0 { 1 } else { most_parts };
                subs.push(Sub::Body(runs.body(random, most_parts, 3)));
                for _ in 0..macros_after {
                    let minimum = random.below(6) as u16;
                    subs.push(followed(
                        minimum,
                        minimum + random.below(20) as u16,
                        random.below(2) as u8 * 31,
                    ));
                }
            }
            subs
        })
        .collect();
    let beside = (0..random.below(most_beside + 1))
        .map(|_| {
            let mut body = runs.body(random, 4, 2);
            for part in &mut body.parts {
                part.then.clear();
            }
            body
        })
        .collect();
    let mut database = Database {
        signatures,
        groups,
        beside,
        windows: None,
    };
    let overlap = every_body(&database)
        .iter()
        .flat_map(|(body, _)| &body.parts)
        .map(Part::longest)
        .max()
        .unwrap_or(0) as u32;
    database.windows = (random.below(2) == 0).then_some(ReportWindows {
        length: overlap * 2 + random.below(60) as u32,
        overlap,
    });
    database
}

fn random_object(random: &mut Random, database: &Database) -> Vec<u8> {
    let parts: Vec<Part> = every_body(database)
        .iter()
        .flat_map(|(body, _)| body.parts.clone())
        .collect();
    let bodies = every_body(database);
    let mut object = Vec::new();
    for _ in 0..random.below(24) {
        if random.below(3) == 0 {
            let (body, _) = bodies[random.below(bodies.len() as u64) as usize];
            for part in &body.parts {
                object.extend(random.text(0, 4));
                object.extend(part.written(random));
            }
        } else {
            let part = random.one_of(&parts);
            object.extend(part.written(random));
        }
        object.extend(random.text(0, 5));
    }
    object
}

fn compare_with_the_walk(seed: u64, rounds: usize, shape: (u64, u64)) -> usize {
    let mut random = Random(seed);
    let mut found = 0;
    for round in 0..rounds {
        let database = random_database(&mut random, shape);
        let image = image_of(&database);
        for _ in 0..12 {
            let object = random_object(&mut random, &database);
            let expected = expected(&database, &object);
            found += expected.len();
            for chunk in [1, 5, 1000] {
                assert_eq!(
                    detected(&image, &object, chunk),
                    expected,
                    "round {round}, chunk {chunk}, windows {:?}, {:?}, groups {:?}, beside {:?}, object {}",
                    database.windows,
                    database.signatures,
                    database.groups,
                    database.beside,
                    object.escape_ascii()
                );
            }
        }
    }
    found
}

#[test]
fn a_macro_counts_as_a_walk_that_meets_every_match_in_order_does_whatever_the_chunks() {
    let found = compare_with_the_walk(1043, 400, (1, 0));
    assert!(found > 4000, "{found}");
}

#[test]
fn a_macro_is_tested_from_the_start_the_walk_holds_first_however_many_parts_precede_it() {
    let found = compare_with_the_walk(1090, 600, (6, 0));
    assert!(found > 4000, "{found}");
}

#[test]
fn a_later_part_answers_a_macro_once_another_body_has_reached_the_part_before_it() {
    let found = compare_with_the_walk(184, 600, (4, 3));
    assert!(found > 4000, "{found}");
}

#[test]
fn of_two_parts_met_at_one_place_the_one_looked_for_by_the_longer_run_comes_first() {
    let two_parts = |first: &[u8], second: &[u8]| Body {
        first_part_starts_at: None,
        parts: vec![Part::alone(first), Part::alone(second)],
    };
    for (of_the_group, beside, reported) in
        [(&b"ab"[..], &b"cab"[..], true), (b"cab", b"ab", false)]
    {
        let database = Database {
            signatures: vec![vec![Sub::Body(Body::of_one_part(b"m=")), followed(0, 9, 1)]],
            groups: vec![(group(1), two_parts(b"never", of_the_group))],
            beside: vec![two_parts(beside, b"neither")],
            windows: None,
        };
        let object = b"m=cab....m=....";
        let expected = expected(&database, object);
        assert_eq!(expected.contains(&"0.1=2".to_owned()), reported);
        assert_eq!(detected(&image_of(&database), object, 4), expected);
    }
}

#[test]
fn a_body_placed_in_one_signature_and_free_in_another_is_counted_for_each_where_it_belongs() {
    let followed_mark = |first_part_starts_at| {
        vec![
            Sub::Body(Body {
                first_part_starts_at,
                ..Body::of_one_part(b"m=")
            }),
            followed(0, 9, 1),
        ]
    };
    let free = followed_mark(None);
    let placed = followed_mark(Some((2, 12)));
    for (signatures, number_of_the_placed) in [
        (vec![free.clone(), placed.clone()], 1),
        (vec![placed, free], 0),
    ] {
        let database = Database {
            signatures,
            groups: vec![(group(1), Body::of_one_part(b"xyz"))],
            ..Database::default()
        };
        let image = image_of(&database);
        for (object, found_where_placed) in [
            (&b"..m=xyz.m=xyz..."[..], true),
            (b"..m=xyz............m=xyz...", false),
        ] {
            let expected = expected(&database, object);
            let placed_answered = answered(&expected, number_of_the_placed);
            assert_eq!(placed_answered, found_where_placed);
            assert!(answered(&expected, 1 - number_of_the_placed));
            assert_eq!(detected(&image, object, 4), expected);
        }
    }
}

fn answered(names: &[String], signature: usize) -> bool {
    let counts_of_its_macro = format!("{signature}.1=");
    names
        .iter()
        .any(|name| name.starts_with(&counts_of_its_macro))
}

fn answered_by_a_third_part(beside: Body) -> Database {
    let three_parts = |parts: [&[u8]; 3]| Body {
        first_part_starts_at: None,
        parts: parts.map(Part::alone).to_vec(),
    };
    Database {
        signatures: vec![vec![Sub::Body(Body::of_one_part(b"m=")), followed(0, 9, 1)]],
        groups: vec![(group(1), three_parts([b"head", b"middle", b"xyz"]))],
        beside: vec![beside],
        windows: None,
    }
}

#[test]
fn a_body_that_another_subsignature_holds_back_reaches_the_part_before_a_later_part_all_the_same() {
    const HELD_BACK: &str = "Test.HeldBack";
    let reaching = Body {
        first_part_starts_at: None,
        parts: vec![Part::alone(b"aa"), Part::alone(b"bb"), Part::alone(b"qq")],
    };
    let content = |pattern| {
        Subsignature::Content(ContentSubsignature {
            in_either_case: false,
            placement: Placement::Anywhere,
            patterns: vec![pattern],
        })
    };
    let subsignatures = [content(plain(b"neverhere")), content(reaching.pattern())];
    let matched = |index| Box::new(Expression::Subsignature { index, count: None });
    let database = answered_by_a_third_part(reaching);
    let mut builder = builder_of(&Database {
        beside: Vec::new(),
        ..answered_by_a_third_part(Body::of_one_part(b"none"))
    });
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::Detection,
            group: GENERIC,
            category: Category::Malware,
            name: HELD_BACK,
            indicator: Indicator::Strong,
            expression: &Expression::All(matched(0), matched(1)),
            subsignatures: &subsignatures,
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
    let image = builder.finish().unwrap();
    for (object, macro_answered, held_back) in [
        (&b"..aa.bb..m=xyz..m=xyz.."[..], true, false),
        (b"..aa......m=xyz..m=xyz..", false, false),
        (b"..bb.aa...m=xyz..m=xyz..", false, false),
        (b"..aa.bb..neverhere..m=xyz..m=xyz..qq", true, true),
    ] {
        let mut expected = expected(&database, object);
        assert_eq!(answered(&expected, 0), macro_answered);
        expected.extend(held_back.then(|| HELD_BACK.to_owned()));
        assert_eq!(
            detected(&image, object, 4),
            expected,
            "{}",
            object.escape_ascii()
        );
    }
}

#[test]
fn a_part_too_short_to_be_looked_for_alone_is_reached_only_after_the_part_before_it() {
    let begins_then = |second: &[u8]| Body {
        first_part_starts_at: None,
        parts: vec![
            Part::alone(b"begin"),
            Part {
                most_before: Some(9),
                ..Part::alone(second)
            },
            Part::alone(b"never"),
        ],
    };
    for second in [b"Ac", b"\0\0"] {
        let database = answered_by_a_third_part(begins_then(second));
        let image = image_of(&database);
        for (before, between, macro_answered) in [
            (&b"begin.."[..], &b".."[..], true),
            (b"begin............", b"..", true),
            (b"", b"..", false),
            (b"", b".begin..", false),
            (b"begin", b"begin", true),
        ] {
            let object = [before, second, between, b"m=xyz..m=xyz.."].concat();
            let expected = expected(&database, &object);
            assert_eq!(answered(&expected, 0), macro_answered);
            assert_eq!(
                detected(&image, &object, 4),
                expected,
                "{}",
                object.escape_ascii()
            );
        }
    }
}

#[test]
fn a_signature_whose_macro_was_never_answered_for_want_of_waiting_room_is_not_judged_by_it() {
    const NOT_FOLLOWED: &str = "Test.NotFollowed";
    let far_reaching = |exact: &[u8]| {
        let mut pattern = plain(exact);
        pattern.elements.extend(std::iter::repeat_n(
            PatternElement::Byte(MaskedByte::ANY),
            6_000,
        ));
        pattern.elements.extend(plain(b"Q").elements);
        pattern
    };
    let none_waiting = MatchingBounds {
        waiting_candidates: Some(0),
        ..MatchingBounds::DEFAULT
    };
    let mut object = b"..m=xyz.m=xyz.".to_vec();
    object.resize(12_000, b'Q');
    for (before_the_macro, of_the_group) in [
        (far_reaching(b"m="), plain(b"xyz")),
        (plain(b"m="), far_reaching(b"xyz")),
    ] {
        let not_followed = Expression::Subsignature {
            index: 1,
            count: Some(CountTest {
                comparison: CountComparison::Exactly(0),
                distinct_at_least: 0,
            }),
        };
        let mut builder = ImageBuilder::new();
        builder
            .add_logical_signature(&LogicalSignature {
                outcome: LogicalOutcome::Detection,
                group: GENERIC,
                category: Category::Malware,
                name: NOT_FOLLOWED,
                indicator: Indicator::Strong,
                expression: &not_followed,
                subsignatures: &[
                    Subsignature::Content(ContentSubsignature {
                        in_either_case: false,
                        placement: Placement::Anywhere,
                        patterns: vec![before_the_macro],
                    }),
                    Subsignature::Macro(MacroSubsignature {
                        group: group(7),
                        minimum: 0,
                        maximum: 9,
                    }),
                ],
                conditions: &LogicalConditions::default(),
            })
            .unwrap();
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &of_the_group,
                outcome: PatternOutcome::SeenByMacros(group(7)),
            })
            .unwrap();
        describe_binary_data(&mut builder, vec![GENERIC]);
        let image = builder.finish().unwrap();
        for bounds in [&MatchingBounds::DEFAULT, &none_waiting] {
            assert_eq!(
                found_within(bounds, &image, &object, 1_000),
                Vec::<String>::new()
            );
            assert_eq!(
                found_within(bounds, &image, b"..m=....m=....", 1_000),
                [NOT_FOLLOWED]
            );
        }
    }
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
                        in_either_case: false,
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
            groups: vec![(group(1), Body::of_one_part(b"xyz"))],
            ..Database::default()
        });
        largest_matching_state_bytes(&Image::open(&image).unwrap()).unwrap()
    };
    let without_a_macro = with(vec![
        Sub::Body(Body::of_one_part(b"abc")),
        Sub::Body(Body::of_one_part(b"abcd")),
    ]);
    let with_a_macro = with(vec![
        Sub::Body(Body::of_one_part(b"abc")),
        followed(1, 2, 1),
    ]);
    assert!(
        with_a_macro > without_a_macro,
        "{with_a_macro} {without_a_macro}"
    );
}

#[test]
fn the_room_for_waiting_matches_grows_with_the_bodies_at_one_start_and_the_overlap_of_the_windows()
{
    let room = |second: &[u8], overlap: u32| {
        let image = image_of(&Database {
            signatures: vec![
                vec![Sub::Body(Body::of_one_part(b"abcd")), followed(1, 2, 1)],
                vec![Sub::Body(Body::of_one_part(second)), followed(1, 2, 1)],
            ],
            groups: vec![(group(1), Body::of_one_part(b"xyz"))],
            windows: Some(ReportWindows {
                length: WINDOW,
                overlap,
            }),
            ..Database::default()
        });
        largest_matching_state_bytes(&Image::open(&image).unwrap()).unwrap()
    };
    let apart = room(b"bcde", 100);
    let at_one_start = room(b"abce", 100).max(room(b"abcde", 100));
    let overlapping_more = room(b"bcde", 1_100);
    assert_eq!(room(b"abce", 100), apart);
    assert!(
        at_one_start >= apart + 200 * TURN_BYTES,
        "{at_one_start} {apart}"
    );
    assert!(
        overlapping_more >= apart + 1_000 * TURN_BYTES,
        "{overlapping_more} {apart}"
    );
}

const DEFAULT_ROOM: u64 = 128 << 20;
const LONGEST_OFFICIAL_PART: usize = 8_000;
const WINDOW: u32 = 128 << 10;
const FEWEST_MATCHES_WAITING: u64 = 64;
const TURN_BYTES: u64 = 32;

fn beside_a_body_as_long_as_the_longest(signatures: Vec<Vec<Sub>>) -> u64 {
    let image = image_of(&Database {
        signatures,
        groups: (0..8)
            .map(|number| {
                let body = format!("payload{number}");
                (group(number), Body::of_one_part(body.as_bytes()))
            })
            .collect(),
        beside: vec![Body::of_one_part(&vec![b'a'; LONGEST_OFFICIAL_PART])],
        windows: Some(ReportWindows {
            length: WINDOW,
            overlap: LONGEST_OFFICIAL_PART as u32,
        }),
    });
    largest_matching_state_bytes(&Image::open(&image).unwrap()).unwrap()
}

#[test]
fn hundreds_of_signatures_with_a_macro_beside_the_longest_body_fit_the_default_room() {
    let of_their_own = (0..600)
        .map(|number: usize| {
            let body = format!("mark{number:05}=");
            vec![
                Sub::Body(Body::of_one_part(body.as_bytes())),
                followed(0, 30, (number % 8) as u8),
            ]
        })
        .collect();
    let on_one_body = (0..600)
        .map(|number: usize| {
            vec![
                Sub::Body(Body::of_one_part(b"mark=")),
                followed(0, 30, (number % 8) as u8),
            ]
        })
        .collect();
    for signatures in [of_their_own, on_one_body] {
        let room = beside_a_body_as_long_as_the_longest(signatures);
        assert!(room < DEFAULT_ROOM / 4, "{room}");
    }
}

fn room_asked_for(image: &[u8]) -> u64 {
    largest_matching_state_bytes(&Image::open(image).unwrap()).unwrap()
}

fn most_held(image: &[u8], object: &[u8]) -> u64 {
    let image = Image::open(image).unwrap();
    let mut scan = PatternScan::new(&image, request(object), object, || Ok(None)).unwrap();
    object
        .chunks(40)
        .map(|piece| {
            scan.feed(piece).unwrap();
            scan.logical_state_bytes() as u64
        })
        .max()
        .unwrap_or(0)
}

#[test]
fn longer_bodies_and_more_parts_before_a_macro_ask_for_the_room_they_come_to_hold() {
    let image_of_bodies_with = |parts: Vec<Part>| {
        image_of(&Database {
            signatures: (0..3)
                .map(|_| {
                    let body = Body {
                        first_part_starts_at: None,
                        parts: parts.clone(),
                    };
                    vec![Sub::Body(body), followed(0, 9, 1)]
                })
                .collect(),
            groups: vec![(group(1), Body::of_one_part(b"xyz"))],
            ..Database::default()
        })
    };
    let smallest = image_of_bodies_with(vec![Part::alone(b"aaa"); 2]);
    let of_many_parts = image_of_bodies_with(vec![Part::alone(b"aaa"); 40]);
    let reaching_far = image_of_bodies_with(vec![
        Part {
            any_bytes: 500,
            ..Part::alone(b"aaa")
        };
        2
    ]);
    let object = [b'a'; 4_000];
    for (larger, name) in [
        (of_many_parts, "many parts"),
        (reaching_far, "a long reach"),
    ] {
        let room_added = room_asked_for(&larger) - room_asked_for(&smallest);
        let held_more = most_held(&larger, &object).saturating_sub(most_held(&smallest, &object));
        assert!(
            held_more > 0 && held_more <= room_added,
            "{name}: {held_more} more held in {room_added} more room"
        );
    }
}

#[test]
fn the_matches_that_wait_for_their_turn_are_held_in_the_room_the_image_asks_for() {
    let followed_run =
        |run: &[u8]| vec![Sub::Body(Body::of_one_part(run)), followed(0, u16::MAX, 1)];
    let image = image_of(&Database {
        signatures: vec![followed_run(b"aa"), followed_run(b"aaa")],
        groups: vec![(group(1), Body::of_one_part(b"aaaa"))],
        windows: Some(ReportWindows {
            length: 400,
            overlap: 150,
        }),
        ..Database::default()
    });
    let room = room_asked_for(&image);
    let with_no_match = most_held(&image, &[b'.'; 2_000]);
    let with_a_match_at_every_byte = most_held(&image, &[b'a'; 2_000]);
    assert!(
        with_a_match_at_every_byte > with_no_match + FEWEST_MATCHES_WAITING * TURN_BYTES
            && with_a_match_at_every_byte <= room,
        "{with_a_match_at_every_byte} {with_no_match} {room}"
    );
}
