#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use acceptance::{comparison_report_with, compile, detections, target_directory, write_file};

const SIGNATURES: usize = 400;
const SMALL_FILES: usize = 200;
const FILES_OVER_A_BLOCK: usize = 3;
const LETTERS: [u8; 4] = [0x81, 0x82, 0x91, 0x92];
const FILLER: u8 = 0xF0;
const HEX_DIGITS_OF_THE_SHORTEST_BODY: usize = 6;
const FILLER_AT_THE_END: usize = 64;
const BLOCK_BORDERS: [usize; 3] = [4_096, 65_536, 131_072];

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn within(&mut self, range: std::ops::RangeInclusive<usize>) -> usize {
        range.start() + self.below(range.end() - range.start() + 1)
    }

    fn one_in(&mut self, chances: usize) -> bool {
        self.below(chances) == 0
    }

    fn letter(&mut self) -> u8 {
        LETTERS[self.below(LETTERS.len())]
    }

    fn letters(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.letter()).collect()
    }
}

#[derive(Clone, Copy)]
struct Nibbles {
    high: Option<u8>,
    low: Option<u8>,
}

impl Nibbles {
    fn of(byte: u8) -> Self {
        Self {
            high: Some(byte >> 4),
            low: Some(byte & 0xF),
        }
    }

    fn random(random: &mut Random) -> Self {
        let whole = Self::of(random.letter());
        match random.below(6) {
            0 => Self {
                high: None,
                low: None,
            },
            1 => Self {
                high: None,
                ..whole
            },
            2 => Self { low: None, ..whole },
            _ => whole,
        }
    }

    fn whole_or_any(random: &mut Random) -> Self {
        if random.one_in(5) {
            Self {
                high: None,
                low: None,
            }
        } else {
            Self::of(random.letter())
        }
    }

    fn accepts(self, byte: u8) -> bool {
        self.high.is_none_or(|high| high == byte >> 4)
            && self.low.is_none_or(|low| low == byte & 0xF)
    }

    fn text(self) -> String {
        [self.high, self.low]
            .map(|nibble| nibble.map_or_else(|| "?".to_owned(), |nibble| format!("{nibble:x}")))
            .concat()
    }
}

struct LoneByte {
    byte: Nibbles,
    nearest: usize,
    farthest: usize,
}

impl LoneByte {
    fn random(random: &mut Random) -> Self {
        let nearest = random.within(0..=3);
        Self {
            byte: Nibbles::whole_or_any(random),
            nearest,
            farthest: nearest + random.within(0..=4),
        }
    }

    fn is_no_test(&self) -> bool {
        self.byte.high.is_none() && self.byte.low.is_none()
    }

    fn distance(&self) -> String {
        format!("[{}-{}]", self.nearest, self.farthest)
    }

    fn stands_before(&self, bytes: &[u8], start: usize) -> bool {
        self.is_no_test()
            || (self.nearest..=self.farthest).any(|between| {
                start
                    .checked_sub(between + 1)
                    .is_some_and(|at| self.byte.accepts(bytes[at]))
            })
    }

    fn stands_after(&self, bytes: &[u8], end: usize) -> bool {
        self.is_no_test()
            || (self.nearest..=self.farthest).any(|between| {
                bytes
                    .get(end + between)
                    .is_some_and(|byte| self.byte.accepts(*byte))
            })
    }
}

enum Element {
    Byte(Nibbles),
    OneOf(Vec<Vec<u8>>),
    NoneOf(Vec<Vec<u8>>),
}

impl Element {
    fn random(random: &mut Random) -> Self {
        match random.below(6) {
            0 => {
                let count = random.within(2..=3);
                let mut strings: Vec<Vec<u8>> = (0..count)
                    .map(|_| {
                        let length = random.within(1..=3);
                        random.letters(length)
                    })
                    .collect();
                if random.one_in(3) {
                    strings.insert(random.within(0..=count), Vec::new());
                }
                Self::OneOf(strings)
            }
            1 => {
                let width = random.within(1..=2);
                let count = random.within(1..=2);
                Self::NoneOf((0..count).map(|_| random.letters(width)).collect())
            }
            _ => Self::Byte(Nibbles::random(random)),
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Byte(byte) => byte.text(),
            Self::OneOf(strings) => format!("({})", alternatives(strings)),
            Self::NoneOf(strings) => format!("!({})", alternatives(strings)),
        }
    }

    fn is_a_single_byte(&self) -> bool {
        match self {
            Self::Byte(_) => true,
            Self::OneOf(strings) | Self::NoneOf(strings) => {
                strings.iter().all(|string| string.len() == 1)
            }
        }
    }

    fn ends(&self, bytes: &[u8], start: usize) -> Vec<usize> {
        match self {
            Self::Byte(byte) => bytes
                .get(start)
                .filter(|found| byte.accepts(**found))
                .map(|_| start + 1)
                .into_iter()
                .collect(),
            Self::OneOf(strings) => strings
                .iter()
                .filter(|string| bytes[start..].starts_with(string))
                .map(|string| start + string.len())
                .collect(),
            Self::NoneOf(strings) => {
                let end = start + strings[0].len();
                (end <= bytes.len()
                    && !strings
                        .iter()
                        .any(|string| bytes[start..].starts_with(string)))
                .then_some(end)
                .into_iter()
                .collect()
            }
        }
    }

    fn written(&self, random: &mut Random) -> Vec<u8> {
        match self {
            Self::Byte(byte) => vec![byte.high.unwrap_or(0x8) << 4 | byte.low.unwrap_or(0x1)],
            Self::OneOf(strings) => strings[random.below(strings.len())].clone(),
            Self::NoneOf(strings) => vec![FILLER; strings[0].len()],
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn alternatives(strings: &[Vec<u8>]) -> String {
    let strings: Vec<String> = strings.iter().map(|string| hex(string)).collect();
    strings.join("|")
}

#[derive(Clone, Copy)]
struct Distance {
    least: usize,
    most: Option<usize>,
}

impl Distance {
    fn random(random: &mut Random) -> Self {
        let least = if random.one_in(5) {
            random.within(20..=60)
        } else {
            random.below(6)
        };
        Self {
            least,
            most: (!random.one_in(6)).then(|| least + random.within(1..=6)),
        }
    }

    fn text(self) -> String {
        match (self.least, self.most) {
            (0, None) => "*".to_owned(),
            (least, None) => format!("{{{least}-}}"),
            (0, Some(most)) => format!("{{-{most}}}"),
            (least, Some(most)) => format!("{{{least}-{most}}}"),
        }
    }

    fn admits(self, end: usize, start: usize) -> bool {
        start >= end + self.least && self.most.is_none_or(|most| start <= end + most)
    }
}

fn begins_with_two_single_bytes_after_longer_strings(elements: &[Element]) -> bool {
    elements
        .iter()
        .skip_while(|element| !element.is_a_single_byte())
        .take_while(|element| element.is_a_single_byte())
        .count()
        >= 2
}

fn found_by(elements: &[Element]) -> usize {
    let fixed = |element: &Element| {
        matches!(
            element,
            Element::Byte(Nibbles {
                high: Some(_),
                low: Some(_),
            })
        )
    };
    let together = |length: usize| {
        (0..elements.len()).filter(move |start| {
            elements
                .get(*start..start + length)
                .is_some_and(|run| run.iter().all(fixed))
        })
    };
    together(3)
        .next()
        .or_else(|| together(2).next_back())
        .unwrap()
}

struct Part {
    lone_before: Option<LoneByte>,
    elements: Vec<Element>,
    lone_after: Option<LoneByte>,
}

impl Part {
    fn random(random: &mut Random) -> Self {
        let mut elements: Vec<Element> = (0..random.below(3))
            .map(|_| Element::random(random))
            .collect();
        let fixed = random.within(2..=3);
        elements.extend(
            random
                .letters(fixed)
                .into_iter()
                .map(|byte| Element::Byte(Nibbles::of(byte))),
        );
        for _ in 0..random.below(3) {
            elements.push(Element::random(random));
        }
        if !begins_with_two_single_bytes_after_longer_strings(&elements) {
            return Self::random(random);
        }
        Self {
            lone_before: random.one_in(6).then(|| LoneByte::random(random)),
            elements,
            lone_after: random.one_in(6).then(|| LoneByte::random(random)),
        }
    }

    fn text(&self) -> String {
        let mut text = String::new();
        if let Some(lone) = &self.lone_before {
            text += &lone.byte.text();
            text += &lone.distance();
        }
        for element in &self.elements {
            text += &element.text();
        }
        if let Some(lone) = &self.lone_after {
            text += &lone.distance();
            text += &lone.byte.text();
        }
        text
    }

    fn ends(&self, bytes: &[u8], start: usize) -> BTreeSet<usize> {
        if self
            .lone_before
            .as_ref()
            .is_some_and(|lone| !lone.stands_before(bytes, start))
        {
            return BTreeSet::new();
        }
        let mut reached = BTreeSet::from([start]);
        let found_by = found_by(&self.elements);
        for (index, element) in self.elements.iter().enumerate() {
            reached = reached
                .into_iter()
                .flat_map(|at| {
                    let mut ends = element.ends(bytes, at);
                    ends.retain(|end| index > found_by || *end > at);
                    ends
                })
                .collect();
        }
        reached.retain(|end| {
            self.lone_after
                .as_ref()
                .is_none_or(|lone| lone.stands_after(bytes, *end))
        });
        reached
    }
}

#[derive(Clone, Copy)]
enum Offset {
    Anywhere,
    At(usize),
    Within(usize, usize),
    BeforeTheEnd(usize),
    WithinBeforeTheEnd(usize, usize),
}

impl Offset {
    fn random(random: &mut Random) -> Self {
        match random.below(8) {
            0 => Self::At(random.below(24)),
            1 => Self::Within(random.below(24), random.within(1..=40)),
            2 => Self::Within(random.below(24), random.within(3_000..=9_000)),
            3 => Self::BeforeTheEnd(random.within(80..=130)),
            4 => Self::WithinBeforeTheEnd(random.within(100..=150), random.within(1..=40)),
            _ => Self::Anywhere,
        }
    }

    fn text(self) -> String {
        match self {
            Self::Anywhere => "*".to_owned(),
            Self::At(at) => format!("{at}"),
            Self::Within(at, more) => format!("{at},{more}"),
            Self::BeforeTheEnd(before) => format!("EOF-{before}"),
            Self::WithinBeforeTheEnd(before, more) => format!("EOF-{before},{more}"),
        }
    }

    fn admits(self, start: usize, length: usize) -> bool {
        match self {
            Self::Anywhere => true,
            Self::At(at) => start == at,
            Self::Within(at, more) => (at..=at + more).contains(&start),
            Self::BeforeTheEnd(before) => start + before == length,
            Self::WithinBeforeTheEnd(before, more) => {
                length >= before && (length..=length + more).contains(&(start + before))
            }
        }
    }
}

struct Body {
    offset: Offset,
    first: Part,
    later: Vec<(Distance, Part)>,
}

impl Body {
    fn random(random: &mut Random) -> Self {
        let body = Self {
            offset: Offset::random(random),
            first: Part::random(random),
            later: (0..random.within(0..=3))
                .map(|_| (Distance::random(random), Part::random(random)))
                .collect(),
        };
        if body.text().len() < HEX_DIGITS_OF_THE_SHORTEST_BODY {
            return Self::random(random);
        }
        body
    }

    fn text(&self) -> String {
        self.later
            .iter()
            .fold(self.first.text(), |text, (distance, part)| {
                text + &distance.text() + &part.text()
            })
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        let mut ends: BTreeSet<usize> = (0..bytes.len())
            .filter(|start| self.offset.admits(*start, bytes.len()))
            .flat_map(|start| self.first.ends(bytes, start))
            .collect();
        for (distance, part) in &self.later {
            let Some(first) = ends.first() else {
                return false;
            };
            ends = (*first..bytes.len())
                .filter(|start| ends.iter().any(|end| distance.admits(*end, *start)))
                .flat_map(|start| part.ends(bytes, start))
                .collect();
        }
        !ends.is_empty()
    }

    fn written(&self, random: &mut Random) -> Vec<u8> {
        let mut bytes = Vec::new();
        for element in &self.first.elements {
            bytes.extend(element.written(random));
        }
        for (distance, part) in &self.later {
            let more = distance.most.map_or(8, |most| most - distance.least);
            let between = distance.least + random.below(more + 2);
            let repeated = random.one_in(2);
            for _ in 0..between {
                let filler = if repeated { random.letter() } else { FILLER };
                bytes.push(filler);
            }
            for element in &part.elements {
                bytes.extend(element.written(random));
            }
        }
        bytes
    }
}

fn random_stretch(random: &mut Random, bodies: &[Body]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for _ in 0..random.within(2..=8) {
        match random.below(3) {
            0 => {
                let length = random.within(1..=30);
                bytes.extend(random.letters(length));
            }
            1 => bytes.extend(vec![FILLER; random.within(1..=20)]),
            _ => bytes.extend(bodies[random.below(bodies.len())].written(random)),
        }
    }
    bytes
}

fn small_file(random: &mut Random, bodies: &[Body]) -> Vec<u8> {
    let mut bytes = random_stretch(random, bodies);
    bytes.extend([FILLER; FILLER_AT_THE_END]);
    bytes
}

fn file_over_a_block(random: &mut Random, bodies: &[Body]) -> Vec<u8> {
    let mut bytes = small_file(random, bodies);
    for border in BLOCK_BORDERS {
        let stretch = random_stretch(random, bodies);
        bytes.resize(border - random.within(0..=stretch.len().min(200)), FILLER);
        bytes.extend(stretch);
    }
    bytes.extend([FILLER; FILLER_AT_THE_END]);
    bytes
}

fn expected(bodies: &[Body], bytes: &[u8]) -> BTreeSet<String> {
    bodies
        .iter()
        .enumerate()
        .filter(|(_, body)| body.matches(bytes))
        .map(|(index, _)| format!("Random.Body-{index}.UNOFFICIAL"))
        .collect()
}

fn found(image: &Path, input: &Path, into: &Path) -> BTreeSet<String> {
    detections(&comparison_report_with(image, &["--every-match"], input, into).unwrap())
        .into_iter()
        .collect()
}

#[test]
fn random_bodies_are_detected_where_a_plain_model_of_them_matches() {
    let directory = target_directory().join("acceptance").join("random-bodies");
    let databases = directory.join("databases");
    let files = directory.join("files");
    for made in [&databases, &files] {
        std::fs::create_dir_all(made).unwrap();
    }
    let mut random = Random(0x00b0_d1e5);
    let bodies: Vec<Body> = (0..SIGNATURES).map(|_| Body::random(&mut random)).collect();
    let mut database = String::new();
    for (index, body) in bodies.iter().enumerate() {
        writeln!(
            database,
            "Random.Body-{index}:0:{}:{}",
            body.offset.text(),
            body.text()
        )
        .unwrap();
    }
    write_file(&databases.join("random.ndb"), database.as_bytes()).unwrap();
    let image = compile(&databases, &directory, "random-bodies")
        .unwrap()
        .image;

    let mut answers = String::new();
    let mut expected_in_all = BTreeSet::new();
    let mut differences = Vec::new();
    for index in 0..SMALL_FILES + FILES_OVER_A_BLOCK {
        let bytes = if index < SMALL_FILES {
            small_file(&mut random, &bodies)
        } else {
            file_over_a_block(&mut random, &bodies)
        };
        let input = files.join(format!("{index:03}"));
        write_file(&input, &bytes).unwrap();
        let expected = expected(&bodies, &bytes);
        let found = found(&image, &input, &directory);
        for name in &expected {
            writeln!(answers, "{index:03} {name}").unwrap();
        }
        for name in expected.symmetric_difference(&found) {
            let detected = found.contains(name);
            differences.push(format!("file {index:03}, {name}, detected: {detected}"));
        }
        expected_in_all.extend(expected);
    }
    write_file(&directory.join("expected.txt"), answers.as_bytes()).unwrap();
    assert!(
        differences.is_empty(),
        "{} differences from the model in {}: {:?}",
        differences.len(),
        directory.display(),
        &differences[..differences.len().min(10)]
    );
    assert!(
        expected_in_all.len() > SIGNATURES / 3,
        "only {} of {SIGNATURES} bodies match in any file",
        expected_in_all.len()
    );
}
