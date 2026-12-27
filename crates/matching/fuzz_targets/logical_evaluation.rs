#![forbid(unsafe_code)]
#![no_main]

use debar_image::{
    Category, ContentSubsignature, CountComparison, CountTest, Expression, Image, ImageBuilder,
    Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MacroGroup,
    MacroSubsignature, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, ReportWindows, SignatureGroup,
    SignatureProgramId, Subsignature,
};
use debar_matching::{
    GroupSelection, LogicalFindings, ObjectContext, PatternRequest, PatternScan, PatternSettings,
    ScanEnd, UnwantedCategories,
};
use debar_platform::input::ObjectBytes;

const GENERIC: SignatureGroup = SignatureGroup(0);
const SUBSIGNATURES: [&[u8]; 4] = [b"abc", b"bcab", b"cabca", b"ABC"];
const BODIES_OF_GROUPS: [&[u8]; 4] = [b"ca", b"bca", b"abcab", b"cc"];
const BODIES_BESIDE: [&[u8]; 2] = [b"aabbcc", b"caacbb"];
const GROUPS: u8 = 2;
const WINDOW_OVERLAP: u32 = 6;
const DEEPEST: u32 = 6;

struct Choices<'d> {
    bytes: &'d [u8],
}

impl Choices<'_> {
    fn next(&mut self) -> u8 {
        match self.bytes.split_first() {
            Some((first, rest)) => {
                self.bytes = rest;
                *first
            }
            None => 0,
        }
    }
}

fn count(choices: &mut Choices<'_>) -> CountTest {
    let threshold = u32::from(choices.next() % 4);
    CountTest {
        comparison: match choices.next() % 3 {
            0 => CountComparison::Exactly(threshold),
            1 => CountComparison::MoreThan(threshold),
            _ => CountComparison::FewerThan(threshold),
        },
        distinct_at_least: u32::from(choices.next() % 3),
    }
}

fn expression_from(choices: &mut Choices<'_>, depth: u32) -> Expression {
    let choice = if depth >= DEEPEST {
        0
    } else {
        choices.next() % 5
    };
    let index = u16::from(choices.next() % 4);
    let deeper = depth.saturating_add(1);
    match choice {
        0 => Expression::Subsignature { index, count: None },
        1 => Expression::Subsignature {
            index,
            count: Some(count(choices)),
        },
        2 => Expression::All(
            Box::new(expression_from(choices, deeper)),
            Box::new(expression_from(choices, deeper)),
        ),
        3 => Expression::Any(
            Box::new(expression_from(choices, deeper)),
            Box::new(expression_from(choices, deeper)),
        ),
        _ => Expression::Block {
            inner: Box::new(expression_from(choices, deeper)),
            count: count(choices),
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Whole,
    InParts,
    InPartsOfVaryingLength,
    InThreePartsTheLastAnywhereBehind,
}

fn shape_from(choices: &mut Choices<'_>) -> Shape {
    match choices.next() % 5 {
        0 => Shape::InParts,
        1 => Shape::InPartsOfVaryingLength,
        2 => Shape::InThreePartsTheLastAnywhereBehind,
        _ => Shape::Whole,
    }
}

fn subsignature(bytes: &[u8], folded: bool, shape: Shape) -> ContentSubsignature {
    let mut elements: Vec<PatternElement> = bytes
        .iter()
        .map(|byte| {
            PatternElement::Byte(if folded && byte.is_ascii_alphabetic() {
                MaskedByte {
                    value: byte & !0x20,
                    mask: !0x20,
                }
            } else {
                MaskedByte::exactly(*byte)
            })
        })
        .collect();
    if shape == Shape::InThreePartsTheLastAnywhereBehind && elements.len() > 4 {
        elements.insert(
            4,
            PatternElement::PartBreak {
                minimum: 1,
                maximum: None,
            },
        );
    }
    if shape != Shape::Whole && elements.len() > 2 {
        elements.insert(
            2,
            PatternElement::PartBreak {
                minimum: 0,
                maximum: Some(3),
            },
        );
        if shape == Shape::InPartsOfVaryingLength {
            elements.insert(
                1,
                PatternElement::Gap {
                    minimum: 0,
                    maximum: Some(2),
                },
            );
        }
    }
    ContentSubsignature {
        in_either_case: folded,
        placement: Placement::Anywhere,
        patterns: vec![Pattern {
            before: None,
            elements,
            after: None,
        }],
    }
}

fn outcome_from(choices: &mut Choices<'_>, index: u32) -> LogicalOutcome {
    if choices.next().is_multiple_of(2) {
        LogicalOutcome::Detection
    } else {
        LogicalOutcome::RunProgram(SignatureProgramId(index))
    }
}

fn group_from(choices: &mut Choices<'_>) -> Option<MacroGroup> {
    MacroGroup::numbered(choices.next() % GROUPS)
}

fn macro_from(choices: &mut Choices<'_>) -> Option<Subsignature> {
    let minimum = u16::from(choices.next() % 8);
    Some(Subsignature::Macro(MacroSubsignature {
        group: group_from(choices)?,
        minimum,
        maximum: minimum.saturating_add(u16::from(choices.next() % 16)),
    }))
}

fn add_bodies_of_groups(builder: &mut ImageBuilder, choices: &mut Choices<'_>) -> Option<()> {
    for body in BODIES_OF_GROUPS {
        let shape = shape_from(choices);
        let group = group_from(choices)?;
        for pattern in &subsignature(body, false, shape).patterns {
            builder
                .add_pattern_signature(&PatternSignature {
                    group: GENERIC,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern,
                    outcome: PatternOutcome::SeenByMacros(group),
                })
                .ok()?;
        }
    }
    for body in BODIES_BESIDE {
        if choices.next().is_multiple_of(2) {
            continue;
        }
        for pattern in &subsignature(body, false, shape_from(choices)).patterns {
            builder
                .add_pattern_signature(&PatternSignature {
                    group: GENERIC,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern,
                    outcome: PatternOutcome::Detection {
                        name: "Fuzz.Beside",
                        indicator: Indicator::Strong,
                    },
                })
                .ok()?;
        }
    }
    if choices.next().is_multiple_of(2) {
        builder.set_report_windows(
            GENERIC,
            ReportWindows {
                length: WINDOW_OVERLAP.saturating_add(1 + u32::from(choices.next() % 32)),
                overlap: WINDOW_OVERLAP,
            },
        );
    }
    Some(())
}

fn image_from(choices: &mut Choices<'_>) -> Option<Vec<u8>> {
    let mut builder = ImageBuilder::new();
    let names: Vec<String> = (0..4)
        .map(|index| format!("Fuzz.Logical-{index}"))
        .collect();
    let subsignatures: Vec<Subsignature> = SUBSIGNATURES
        .iter()
        .map(|bytes| {
            let folded = choices.next().is_multiple_of(2);
            let shape = shape_from(choices);
            if choices.next().is_multiple_of(3) {
                macro_from(choices)
            } else {
                Some(Subsignature::Content(subsignature(bytes, folded, shape)))
            }
        })
        .collect::<Option<_>>()?;
    add_bodies_of_groups(&mut builder, choices)?;
    let conditions = LogicalConditions::default();
    for (index, name) in (0u32..).zip(&names) {
        let expression = expression_from(choices, 0);
        let outcome = outcome_from(choices, index);
        builder
            .add_logical_signature(&LogicalSignature {
                outcome,
                group: GENERIC,
                category: Category::Malware,
                name,
                indicator: Indicator::Strong,
                expression: &expression,
                subsignatures: &subsignatures,
                conditions: &conditions,
            })
            .ok()?;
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
    builder.finish().ok()
}

#[expect(clippy::expect_used)]
fn logical_findings(image: &Image<'_>, object: &[u8], chunk: usize) -> LogicalFindings {
    let request = PatternRequest {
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
        object_length: ObjectBytes::length(object),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(image, request, object, || Ok(None)).expect("the scan starts");
    let outcomes = loop {
        for piece in object.chunks(chunk.max(1)) {
            scan.feed(piece).expect("a chunk is accepted");
        }
        match scan.finish().expect("the scan finishes") {
            ScanEnd::Complete(outcomes) | ScanEnd::OutOfWork(outcomes) => break outcomes,
            ScanEnd::SecondPassNeeded(second) => scan = *second,
            ScanEnd::WholeObjectNeeded(waiting) => {
                break waiting
                    .match_whole_object(&object)
                    .expect("the whole object is matched")
                    .into_outcomes()
                    .expect("the scan completes");
            }
        }
    };
    outcomes.logical
}

#[expect(clippy::expect_used)]
fn opened_image(bytes: &[u8]) -> Image<'_> {
    Image::open(bytes).expect("the built image opens")
}

fn fuzzed(data: &[u8]) {
    let Some((&shape_length, rest)) = data.split_first() else {
        return;
    };
    let shape_length = usize::from(shape_length % 128).min(rest.len());
    let (shape, object) = rest.split_at(shape_length);
    let mut choices = Choices { bytes: shape };
    let Some(bytes) = image_from(&mut choices) else {
        return;
    };
    let image = opened_image(&bytes);
    let whole = logical_findings(&image, object, object.len());
    for trigger in whole.program_triggers() {
        assert!(trigger.subsignatures.iter().all(|facts| {
            facts
                .first_start
                .is_none_or(|start| facts.count > 0 && start < ObjectBytes::length(object))
        }));
    }
    let chunk = usize::from(choices.next()).max(1);
    assert_eq!(logical_findings(&image, object, chunk), whole);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
