#![forbid(unsafe_code)]
#![no_main]

use debar_image::{
    ByteBeside, ByteSet, Category, ContextTest, ExecutableAnchor, Image, ImageBuilder, Indicator,
    KindDescription, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, Side, SignatureGroup,
};
use debar_matching::{
    ExecutableLayout, ExecutableSection, GroupSelection, ObjectContext, PatternRequest,
    PatternScan, PatternSettings, UnwantedCategories,
};
use debar_platform::input::ObjectBytes;

const GENERIC: SignatureGroup = SignatureGroup(0);

fn exact(text: &[u8]) -> Vec<PatternElement> {
    text.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn mixed_elements() -> Vec<PatternElement> {
    let mut mixed = exact(b"ab");
    mixed.push(PatternElement::Choice(vec![
        vec![MaskedByte::exactly(b'c')],
        vec![MaskedByte::exactly(b'd'), MaskedByte::ANY],
    ]));
    mixed.push(PatternElement::NoneOf {
        width: 1,
        excluded: vec![vec![MaskedByte::exactly(b'x')]],
    });
    mixed.push(PatternElement::OneOf(ByteSet::of(*b"0123456789")));
    mixed.push(PatternElement::Byte(MaskedByte {
        value: 0x40,
        mask: 0xf0,
    }));
    for side in [Side::Before, Side::After] {
        mixed.push(PatternElement::ByteBeside(ByteBeside {
            side,
            byte: MaskedByte::exactly(b'a'),
            nearest: 0,
            farthest: 32,
        }));
    }
    mixed
}

fn line_end() -> ContextTest {
    ContextTest {
        sequences: vec![
            vec![ByteSet::of(*b"\n")],
            vec![ByteSet::of(*b"\r"), ByteSet::of(*b"\n")],
        ],
        negated: true,
        satisfied_at_object_edge: false,
        seen_where_the_object_ends_inside_it: true,
    }
}

fn word_edge() -> ContextTest {
    ContextTest {
        sequences: vec![vec![ByteSet::of(*b" .")]],
        negated: false,
        satisfied_at_object_edge: true,
        seen_where_the_object_ends_inside_it: false,
    }
}

fn tested_between_parts() -> Vec<PatternElement> {
    let mut elements = exact(b"zeta");
    elements.extend([
        PatternElement::FollowedBy(line_end()),
        PatternElement::FollowedBy(word_edge()),
        PatternElement::PartBreak {
            minimum: 0,
            maximum: Some(5),
        },
        PatternElement::PrecededBy(word_edge()),
    ]);
    elements.extend(exact(b"eta"));
    elements.push(PatternElement::FollowedBy(line_end()));
    elements.push(PatternElement::OneOf(ByteSet::of(0..=u8::MAX)));
    elements
}

fn fixed_patterns() -> Vec<(Pattern, Placement)> {
    let mut gapped = exact(b"MZ");
    gapped.push(PatternElement::Gap {
        minimum: 2,
        maximum: Some(40),
    });
    gapped.extend(exact(b"PE"));
    let mut chained = exact(b"alpha");
    chained.push(PatternElement::Gap {
        minimum: 0,
        maximum: None,
    });
    chained.extend(exact(b"beta"));
    chained.push(PatternElement::Gap {
        minimum: 3,
        maximum: None,
    });
    chained.extend(exact(b"gamma"));
    let mixed = mixed_elements();
    vec![
        plain(exact(b"EICAR-LIKE"), Placement::Anywhere),
        plain(gapped, Placement::Anywhere),
        plain(chained, Placement::Anywhere),
        plain(tested_between_parts(), Placement::Anywhere),
        (
            Pattern {
                before: Some(word_edge()),
                elements: mixed,
                after: Some(word_edge()),
            },
            Placement::Anywhere,
        ),
        plain(
            exact(b"%PDF"),
            Placement::FromStart {
                distance: 0,
                shift: 8,
            },
        ),
        plain(
            exact(b"END"),
            Placement::BeforeEnd {
                distance: 16,
                shift: 13,
            },
        ),
        plain(exact(b"q"), Placement::Anywhere),
        plain(
            exact(b"EP"),
            Placement::InExecutable {
                anchor: ExecutableAnchor::BeforeEntryPoint { distance: 3 },
                shift: 9,
            },
        ),
        plain(
            exact(b"S1"),
            Placement::InExecutable {
                anchor: ExecutableAnchor::SectionStart {
                    section: 1,
                    distance: 2,
                },
                shift: 4,
            },
        ),
        plain(
            exact(b"SE"),
            Placement::InExecutable {
                anchor: ExecutableAnchor::WholeSection {
                    section: 0,
                    start_only_from_length: Some(40),
                },
                shift: 6,
            },
        ),
        plain(
            exact(b"VI"),
            Placement::InExecutable {
                anchor: ExecutableAnchor::VersionInformation,
                shift: 0,
            },
        ),
        plain(
            exact(b"LAST"),
            Placement::InExecutable {
                anchor: ExecutableAnchor::LastSectionStart { distance: 0 },
                shift: 0,
            },
        ),
        plain(
            exact(b"TAIL"),
            Placement::InExecutable {
                anchor: ExecutableAnchor::BeforeEnd { distance: 4 },
                shift: 0,
            },
        ),
    ]
}

fn plain(elements: Vec<PatternElement>, placement: Placement) -> (Pattern, Placement) {
    (
        Pattern {
            before: None,
            elements,
            after: None,
        },
        placement,
    )
}

#[expect(clippy::expect_used)]
fn compiled_image() -> Vec<u8> {
    let names: Vec<String> = (0..fixed_patterns().len())
        .map(|index| format!("Fuzz.Pattern-{index}"))
        .collect();
    let patterns = fixed_patterns();
    let mut builder = ImageBuilder::new();
    for ((pattern, placement), name) in patterns.iter().zip(&names) {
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
            .expect("every fixed pattern compiles");
    }
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            format_name: "executable".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: true,
        },
    );
    builder.finish().expect("the fixed image builds")
}

#[expect(clippy::expect_used)]
fn detections(image: &Image<'_>, object: &[u8], chunk: usize) -> Vec<String> {
    let settings = PatternSettings {
        bounds: &debar_matching::MatchingBounds::DEFAULT,
        potentially_unwanted: false,
        unwanted_categories: UnwantedCategories::Every,
        every_match: true,
        largest_object_for_regular_expressions: None,
        most_files: None,
        most_extra_files: None,
        most_held_for_finds: None,
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
        settings,
        object_length: ObjectBytes::length(object),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let layout = ExecutableLayout {
        entry_point: u32::from(object.first().copied().unwrap_or(0)),
        sections: vec![
            ExecutableSection {
                start: 4,
                length: 20,
            },
            ExecutableSection {
                start: 30,
                length: 0,
            },
        ],
        version_information: [2, 40].into_iter().collect(),
    };
    let mut scan =
        PatternScan::new(image, request, object, || Ok(Some(layout))).expect("the scan starts");
    for piece in object.chunks(chunk.max(1)) {
        scan.feed(piece).expect("a chunk is accepted");
    }
    scan.finish()
        .and_then(debar_matching::ScanEnd::into_outcomes)
        .expect("the scan finishes")
        .detections
        .into_iter()
        .map(|detection| {
            image
                .signature_name(detection.name)
                .expect("the image is well formed")
                .text
        })
        .collect()
}

#[expect(clippy::expect_used)]
fn opened_image(bytes: &[u8]) -> Image<'_> {
    Image::open(bytes).expect("the fixed image opens")
}

fn fuzzed(data: &[u8]) {
    let Some((&chunk, object)) = data.split_first() else {
        return;
    };
    let bytes = compiled_image();
    let image = opened_image(&bytes);
    let whole = detections(&image, object, object.len());
    assert_eq!(detections(&image, object, usize::from(chunk)), whole);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
