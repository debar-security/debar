#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use std::cell::Cell;

use debar_image::{
    Category, ExecutableAnchor, Image, ImageBuilder, Indicator, KindDescription, MaskedByte,
    ObjectKind, OwnBytes, PartMemory, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup,
};
use debar_matching::{
    ExecutableLayout, ExecutableSection, GroupSelection, MatchedGroups, ObjectContext,
    PatternRequest, PatternScan, PatternScanError, PatternSettings, ScanEnd, UnwantedCategories,
    VersionInformationNeed, WorkMeter, scan_object_within,
};
use debar_platform::input::InputError;

const GENERIC: SignatureGroup = SignatureGroup(0);
const EXECUTABLES: SignatureGroup = SignatureGroup(1);
const MARKER: &[u8] = b"MARK";

fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn describe(
    builder: &mut ImageBuilder,
    kind: ObjectKind,
    groups: Vec<SignatureGroup>,
    executable: bool,
) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups,
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable,
        },
    );
}

fn image_with(signatures: &[(SignatureGroup, Placement, Pattern)]) -> Vec<u8> {
    let names: Vec<String> = (0..signatures.len())
        .map(|index| format!("Test.{index}"))
        .collect();
    let mut builder = ImageBuilder::new();
    for ((group, placement, pattern), name) in signatures.iter().zip(&names) {
        builder
            .add_pattern_signature(&PatternSignature {
                group: *group,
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
    describe(
        &mut builder,
        ObjectKind::WindowsExecutable,
        vec![EXECUTABLES, GENERIC],
        true,
    );
    describe(&mut builder, ObjectKind::BinaryData, vec![GENERIC], false);
    builder.finish().unwrap()
}

fn layout() -> ExecutableLayout {
    ExecutableLayout {
        entry_point: 0x210,
        sections: vec![
            ExecutableSection {
                start: 0x100,
                length: 0x100,
            },
            ExecutableSection {
                start: 0x400,
                length: 0x200,
            },
        ],
        version_information: [0x700].into_iter().collect(),
    }
}

fn object_with_marker_at(length: usize, at: usize) -> Vec<u8> {
    let mut object = vec![0u8; length];
    object[at..at + MARKER.len()].copy_from_slice(MARKER);
    object
}

fn detected(
    image: &[u8],
    kind: ObjectKind,
    object: &[u8],
    layout: Option<ExecutableLayout>,
) -> bool {
    let image = Image::open(image).unwrap();
    let request = PatternRequest {
        selection: GroupSelection::ForKind(kind),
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
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::new(&image, request, object, || Ok(layout)).unwrap();
    scan.feed(object).unwrap();
    !scan
        .finish()
        .unwrap()
        .into_outcomes()
        .unwrap()
        .detections
        .is_empty()
}

fn in_executable(anchor: ExecutableAnchor, shift: u32) -> Placement {
    Placement::InExecutable { anchor, shift }
}

fn matches_only_at(placement: Placement, expected: &[usize]) {
    let image = image_with(&[(EXECUTABLES, placement, exact(MARKER))]);
    for at in (0..0x800).step_by(8).chain(expected.iter().copied()) {
        let object = object_with_marker_at(0x800, at);
        assert_eq!(
            detected(
                &image,
                ObjectKind::WindowsExecutable,
                &object,
                Some(layout())
            ),
            expected.contains(&at),
            "{placement:?} with the marker at {at:#x}"
        );
    }
}

#[test]
fn an_entry_point_offset_matches_at_its_resolved_position() {
    matches_only_at(
        in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0x10 }, 0),
        &[0x220],
    );
    matches_only_at(
        in_executable(ExecutableAnchor::BeforeEntryPoint { distance: 0x10 }, 0),
        &[0x200],
    );
}

#[test]
fn a_shift_widens_the_resolved_position_into_a_range() {
    matches_only_at(
        in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0 }, 8),
        &[0x210, 0x211, 0x215, 0x218],
    );
}

#[test]
fn section_offsets_resolve_against_the_section_table() {
    matches_only_at(
        in_executable(
            ExecutableAnchor::SectionStart {
                section: 1,
                distance: 0x10,
            },
            0,
        ),
        &[0x410],
    );
    matches_only_at(
        in_executable(ExecutableAnchor::LastSectionStart { distance: 0x20 }, 0),
        &[0x420],
    );
    matches_only_at(
        in_executable(
            ExecutableAnchor::SectionStart {
                section: 2,
                distance: 0,
            },
            0,
        ),
        &[],
    );
}

#[test]
fn a_whole_section_offset_matches_from_the_section_start_to_its_end_plus_the_shift() {
    let placement = in_executable(
        ExecutableAnchor::WholeSection {
            section: 0,
            start_only_from_length: None,
        },
        8,
    );
    let image = image_with(&[(EXECUTABLES, placement, exact(MARKER))]);
    for (at, expected) in [
        (0xff, false),
        (0x100, true),
        (0x180, true),
        (0x208, true),
        (0x209, false),
    ] {
        let object = object_with_marker_at(0x800, at);
        assert_eq!(
            detected(
                &image,
                ObjectKind::WindowsExecutable,
                &object,
                Some(layout())
            ),
            expected,
            "marker at {at:#x}"
        );
    }
}

#[test]
fn a_whole_section_offset_matches_only_at_the_section_start_in_a_large_object() {
    let placement = in_executable(
        ExecutableAnchor::WholeSection {
            section: 1,
            start_only_from_length: Some(0x1000),
        },
        0,
    );
    let image = image_with(&[(EXECUTABLES, placement, exact(MARKER))]);
    for (length, at, expected) in [
        (0x800, 0x410, true),
        (0x1000, 0x410, false),
        (0x1000, 0x400, true),
    ] {
        let object = object_with_marker_at(length, at);
        assert_eq!(
            detected(
                &image,
                ObjectKind::WindowsExecutable,
                &object,
                Some(layout())
            ),
            expected,
            "{length:#x} bytes, marker at {at:#x}"
        );
    }
}

#[test]
fn version_information_offsets_match_only_at_the_listed_positions() {
    matches_only_at(
        in_executable(ExecutableAnchor::VersionInformation, 0),
        &[0x700],
    );
}

#[test]
fn an_offset_that_wraps_below_zero_or_a_shift_that_wraps_never_matches() {
    matches_only_at(
        in_executable(ExecutableAnchor::BeforeEntryPoint { distance: 0x211 }, 0),
        &[],
    );
    matches_only_at(
        in_executable(ExecutableAnchor::BeforeEntryPoint { distance: 0x21a }, 20),
        &[],
    );
    matches_only_at(
        in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0 }, u32::MAX),
        &[],
    );
}

#[test]
fn without_an_executable_layout_only_absolute_and_unplaced_signatures_match() {
    let image = image_with(&[
        (
            EXECUTABLES,
            in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0 }, 0),
            exact(b"EPEP"),
        ),
        (
            GENERIC,
            Placement::BeforeEnd {
                distance: 4,
                shift: 0,
            },
            exact(b"TAIL"),
        ),
        (
            EXECUTABLES,
            Placement::FromStart {
                distance: 0,
                shift: 0,
            },
            exact(b"HEAD"),
        ),
    ]);
    let mut object = vec![0u8; 0x400];
    object[..4].copy_from_slice(b"HEAD");
    object[0x210..0x214].copy_from_slice(b"EPEP");
    object[0x3fc..].copy_from_slice(b"TAIL");
    let names = |layout: Option<ExecutableLayout>, kind| {
        let image = Image::open(&image).unwrap();
        let request = PatternRequest {
            selection: GroupSelection::ForKind(kind),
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
            object_length: object.len() as u64,
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        let mut scan = PatternScan::new(&image, request, &object[..], || Ok(layout)).unwrap();
        scan.feed(&object).unwrap();
        let mut names: Vec<String> = scan
            .finish()
            .unwrap()
            .into_outcomes()
            .unwrap()
            .detections
            .into_iter()
            .map(|detection| image.signature_name(detection.name).unwrap().text)
            .collect();
        names.sort();
        names
    };

    assert_eq!(
        names(Some(layout()), ObjectKind::WindowsExecutable),
        ["Test.0", "Test.1", "Test.2"]
    );
    assert_eq!(names(None, ObjectKind::WindowsExecutable), ["Test.2"]);
    assert_eq!(names(None, ObjectKind::BinaryData), ["Test.1"]);
}

#[test]
fn the_executable_layout_is_asked_for_only_for_an_executable_kind() {
    let image = image_with(&[(
        EXECUTABLES,
        in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0 }, 0),
        exact(MARKER),
    )]);
    let image = Image::open(&image).unwrap();
    let asked = Cell::new(0);
    for kind in [ObjectKind::BinaryData, ObjectKind::WindowsExecutable] {
        let request = PatternRequest {
            selection: GroupSelection::ForKind(kind),
            settings: PatternSettings::default(),
            object_length: 16,
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        let scan = PatternScan::new(&image, request, &[0u8; 16][..], || {
            asked.set(asked.get() + 1);
            Ok(None)
        })
        .unwrap();
        drop(scan);
    }
    assert_eq!(asked.get(), 1);
}

#[test]
fn a_body_split_by_a_bounded_gap_is_lost_when_nine_later_parts_overwrite_its_predecessor() {
    let mut elements = exact(b"ABCD").elements;
    elements.push(PatternElement::PartBreak {
        minimum: 40,
        maximum: Some(100),
    });
    elements.extend(exact(b"ZZZZ").elements);
    let pattern = Pattern {
        before: None,
        elements,
        after: None,
    };
    let mut builder = ImageBuilder::new();
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern,
            outcome: PatternOutcome::Detection {
                name: "Test.Ring",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    describe(&mut builder, ObjectKind::BinaryData, vec![GENERIC], false);
    let image = builder.finish().unwrap();
    for (too_close, expected) in [(6, true), (7, true), (8, false), (9, false), (10, false)] {
        let mut object = b"ABCD".to_vec();
        object.extend(vec![b'.'; 300]);
        object.extend_from_slice(b"ABCD");
        let zzzz = object.len() + 90;
        object.resize(zzzz - 4 * too_close, b'.');
        for _ in 0..too_close {
            object.extend_from_slice(b"ABCD");
        }
        object.extend_from_slice(b"ZZZZ");
        object.extend(vec![b'.'; 10]);
        assert_eq!(
            detected(&image, ObjectKind::BinaryData, &object, None),
            expected,
            "{too_close} too-close predecessors"
        );
    }
}

#[test]
fn version_information_is_wanted_only_where_a_selected_signature_is_placed_in_it() {
    let need = |placement: Placement, kind: ObjectKind| {
        let image = image_with(&[(EXECUTABLES, placement, exact(MARKER))]);
        let image = Image::open(&image).unwrap();
        let request = PatternRequest {
            selection: GroupSelection::ForKind(kind),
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
            object_length: 64,
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        let mut asked = None;
        PatternScan::reusing_with_layout_for(
            &image,
            request,
            &[0u8; 64][..],
            |need| {
                asked = Some(need);
                Ok(None)
            },
            &MatchedGroups::default(),
            &WorkMeter::unlimited(),
        )
        .unwrap();
        asked
    };
    let in_version_information = in_executable(ExecutableAnchor::VersionInformation, 0);
    let at_the_entry_point = in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0 }, 0);

    assert_eq!(
        need(in_version_information, ObjectKind::WindowsExecutable),
        Some(VersionInformationNeed::Wanted)
    );
    assert_eq!(
        need(at_the_entry_point, ObjectKind::WindowsExecutable),
        Some(VersionInformationNeed::NotWanted)
    );
    assert_eq!(need(in_version_information, ObjectKind::BinaryData), None);
}

fn placed_in_version_information_against_many_keys(work: &WorkMeter) -> bool {
    const SIGNATURES: u8 = 8;
    const KEYS: u64 = 1 << 16;
    let patterns: Vec<Pattern> = (0..SIGNATURES)
        .map(|index| exact(&[b'K', b'E', b'Y', b'0' + index]))
        .collect();
    let signatures: Vec<(SignatureGroup, Placement, Pattern)> = patterns
        .into_iter()
        .map(|pattern| {
            (
                EXECUTABLES,
                in_executable(ExecutableAnchor::VersionInformation, 0),
                pattern,
            )
        })
        .collect();
    let image = image_with(&signatures);
    let image = Image::open(&image).unwrap();
    let object = vec![0u8; usize::try_from(KEYS).unwrap()];
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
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
        object_length: KEYS,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let every_position_a_key = ExecutableLayout {
        version_information: (0..KEYS).collect(),
        ..layout()
    };
    let mut scan = PatternScan::reusing_with_layout_for(
        &image,
        request,
        &object[..],
        |_| Ok(Some(every_position_a_key)),
        &MatchedGroups::default(),
        work,
    )
    .unwrap();
    let fed = scan.feed(&object);
    let refused = matches!(fed, Err(PatternScanError::Input(InputError::WorkSpent)));
    assert!(refused || fed.is_ok());
    refused
}

#[test]
fn placing_signatures_at_every_version_information_key_is_charged_to_the_work_budget() {
    let work = WorkMeter::allowing(1 << 40);

    assert!(!placed_in_version_information_against_many_keys(&work));

    let eight_signatures_at_each_of_65536_keys = 8 * 65_536;
    assert!(work.spent() >= eight_signatures_at_each_of_65536_keys / 16);
}

#[test]
fn placing_signatures_at_version_information_keys_stops_within_the_work_budget() {
    let work = WorkMeter::allowing(10_000);

    assert!(placed_in_version_information_against_many_keys(&work));

    assert!(work.ran_out());
    assert!(work.spent() <= 10_000);
}

fn spent_placing_at_keys(pattern: Pattern, version_information: Vec<u64>) -> u64 {
    let image = image_with(&[(
        EXECUTABLES,
        in_executable(ExecutableAnchor::VersionInformation, 0),
        pattern,
    )]);
    let image = Image::open(&image).unwrap();
    let object = vec![0u8; 0x2000];
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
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
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut work = WorkMeter::unlimited();
    scan_object_within(
        &image,
        request,
        || {
            Ok(Some(ExecutableLayout {
                version_information: version_information.into_iter().collect(),
                ..layout()
            }))
        },
        &object,
        &mut work,
    )
    .unwrap();
    work.spent()
}

#[test]
fn version_information_candidates_are_charged_to_the_meter_a_scan_in_memory_is_given() {
    let positions: u64 = 1024;
    let without = spent_placing_at_keys(exact(MARKER), Vec::new());
    let with_candidates = spent_placing_at_keys(exact(MARKER), (0..positions).collect());

    assert!(
        with_candidates >= without + positions * 16 / 256,
        "{with_candidates} work with {positions} version-information positions, {without} without"
    );
}

#[test]
fn keys_too_near_the_end_for_a_signature_are_charged_as_looked_at_and_not_as_candidates() {
    let positions: u64 = 1024;
    let longer_than_what_follows_a_key = || exact(&[b'k'; 0x1f00]);
    let late_keys: Vec<u64> = (0..positions).map(|key| 0x1000 + key).collect();

    let without = spent_placing_at_keys(longer_than_what_follows_a_key(), Vec::new());
    let with_late_keys = spent_placing_at_keys(longer_than_what_follows_a_key(), late_keys);

    let looked_at = positions * 16 / 256;
    let spent = with_late_keys - without;
    assert!(
        (looked_at..=looked_at + 2).contains(&spent),
        "{spent} units for {positions} keys too near the end"
    );
}

#[test]
fn a_scan_in_memory_whose_placement_is_refused_finds_nothing_after_it() {
    let image = image_with(&[
        (
            EXECUTABLES,
            in_executable(ExecutableAnchor::VersionInformation, 0),
            exact(MARKER),
        ),
        (EXECUTABLES, Placement::Anywhere, exact(b"PLAINBODY")),
    ]);
    let image = Image::open(&image).unwrap();
    let mut object = vec![0u8; 0x2000];
    object[0x100..0x109].copy_from_slice(b"PLAINBODY");
    let scanned = |work: &mut WorkMeter, version_information: Vec<u64>| {
        let request = PatternRequest {
            selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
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
            object_length: object.len() as u64,
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        scan_object_within(
            &image,
            request,
            || {
                Ok(Some(ExecutableLayout {
                    version_information: version_information.into_iter().collect(),
                    ..layout()
                }))
            },
            &object,
            work,
        )
        .unwrap()
        .detections
        .len()
    };
    let every_position = || (0..0x2000).collect::<Vec<u64>>();
    let mut plain_work = WorkMeter::unlimited();
    let mut placed_work = WorkMeter::unlimited();
    assert_eq!(scanned(&mut plain_work, Vec::new()), 1);
    assert_eq!(scanned(&mut placed_work, every_position()), 1);
    let allowed = plain_work.spent() + 1;
    assert!(
        placed_work.spent() >= allowed + 256,
        "placement charges {} units beyond the plain scan's {allowed}",
        placed_work.spent() - allowed
    );

    let mut plain_within = WorkMeter::allowing(allowed);
    let mut placed_within = WorkMeter::allowing(allowed);
    let plain_found = scanned(&mut plain_within, Vec::new());
    let placed_found = scanned(&mut placed_within, every_position());

    assert_eq!((plain_found, plain_within.ran_out()), (1, false));
    assert_eq!((placed_found, placed_within.ran_out()), (0, true));
}

#[test]
fn a_scan_whose_executable_layout_ran_out_of_work_ends_out_of_work_and_finds_nothing_after_it() {
    let image = image_with(&[
        (
            EXECUTABLES,
            in_executable(ExecutableAnchor::VersionInformation, 0),
            exact(MARKER),
        ),
        (GENERIC, Placement::Anywhere, exact(b"PLAINBODY")),
    ]);
    let image = Image::open(&image).unwrap();
    let mut object = object_with_marker_at(0x800, 0x700);
    object[0x100..0x109].copy_from_slice(b"PLAINBODY");
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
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
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let mut scan = PatternScan::reusing_with_layout_for(
        &image,
        request,
        &object[..],
        |_| Err(InputError::WorkSpent),
        &MatchedGroups::default(),
        &WorkMeter::unlimited(),
    )
    .unwrap();

    let fed = scan.feed(&object);

    assert!(
        matches!(fed, Err(PatternScanError::Input(InputError::WorkSpent))),
        "{fed:?}"
    );
    let ended = scan.finish().unwrap();
    assert!(matches!(
        &ended,
        ScanEnd::OutOfWork(outcomes) if outcomes.detections.is_empty()
    ));
}

fn detected_in_order(
    signatures: &[(SignatureGroup, Placement, Pattern)],
    object: &[u8],
    keys: &[u64],
    chunk: usize,
    most_held_for_finds: Option<u64>,
) -> Vec<String> {
    let bytes = image_with(signatures);
    let image = Image::open(&bytes).unwrap();
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::WindowsExecutable),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds,
        },
        object_length: object.len() as u64,
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let layout = ExecutableLayout {
        version_information: keys.iter().copied().collect(),
        ..layout()
    };
    let mut scan = PatternScan::new(&image, request, object, || Ok(Some(layout))).unwrap();
    for piece in object.chunks(chunk) {
        scan.feed(piece).unwrap();
    }
    scan.finish()
        .unwrap()
        .into_outcomes()
        .unwrap()
        .detections
        .iter()
        .map(|detection| image.signature_name(detection.name).unwrap().text)
        .collect()
}

fn letters(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            b'a' + u8::try_from(state >> 40 & 3).unwrap()
        })
        .collect()
}

fn with_a_gap(first: &[u8], minimum: u32, maximum: Option<u32>, second: &[u8]) -> Pattern {
    let mut pattern = exact(first);
    pattern
        .elements
        .push(PatternElement::Gap { minimum, maximum });
    pattern.elements.extend(exact(second).elements);
    pattern
}

fn patterns_for_the_keys() -> Vec<Pattern> {
    vec![
        exact(b"abcda"),
        exact(b"dd"),
        exact(b"cbad"),
        with_a_gap(b"ab", 0, None, b"cccc"),
        with_a_gap(b"dc", 2, Some(40), b"bbba"),
        with_a_gap(b"dca", 5000, Some(6000), b"abca"),
        exact(b"dcbab"),
        exact(b"dddddddddddddddd"),
        with_a_gap(b"aa", 3, Some(3), b"cab"),
        exact(b"dd"),
    ]
}

#[test]
fn what_is_placed_at_many_keys_is_found_as_if_each_key_had_a_signature_of_its_own() {
    let between = |placement: Placement, text: &[u8]| (EXECUTABLES, placement, exact(text));
    let beside = [
        between(Placement::Anywhere, b"cdabcd"),
        between(
            Placement::FromStart {
                distance: 0,
                shift: 9_000,
            },
            b"dddaa",
        ),
        between(
            in_executable(ExecutableAnchor::LastSectionStart { distance: 0 }, 400),
            b"bbb",
        ),
    ];
    for seed in 1..=6u64 {
        let object = letters(20_000, seed);
        let keys: Vec<u64> = (0..20_000u64)
            .filter(|at| at * at * seed % 61 < 3 || *at > 19_990 || (8_190..8_194).contains(at))
            .collect();
        let at_the_keys: Vec<_> = patterns_for_the_keys()
            .into_iter()
            .map(|pattern| {
                (
                    EXECUTABLES,
                    in_executable(ExecutableAnchor::VersionInformation, 0),
                    pattern,
                )
            })
            .chain(beside.iter().cloned())
            .collect();
        let mut named = Vec::new();
        let mut at_each_key = Vec::new();
        for (index, (group, placement, pattern)) in at_the_keys.iter().enumerate() {
            let placements: Vec<Placement> = if index < patterns_for_the_keys().len() {
                keys.iter()
                    .map(|key| Placement::FromStart {
                        distance: u32::try_from(*key).unwrap(),
                        shift: 0,
                    })
                    .collect()
            } else {
                vec![*placement]
            };
            for placement in placements {
                named.push(format!("Test.{index}"));
                at_each_key.push((*group, placement, pattern.clone()));
            }
        }
        let mut expected: Vec<String> = Vec::new();
        for found in detected_in_order(&at_each_key, &object, &[], object.len(), None) {
            let index: usize = found.strip_prefix("Test.").unwrap().parse().unwrap();
            if !expected.contains(&named[index]) {
                expected.push(named[index].clone());
            }
        }
        assert!(expected.len() >= 9, "{expected:?}");

        for chunk in [object.len(), 1_000, 7] {
            assert_eq!(
                detected_in_order(&at_the_keys, &object, &keys, chunk, None),
                expected,
                "seed {seed}, {chunk} bytes at a time"
            );
        }
    }
}

#[test]
fn signatures_placed_at_a_key_are_found_before_one_found_there_by_its_text() {
    let mut object = vec![b'.'; 4096];
    object[1024..1031].copy_from_slice(b"KEYTEXT");
    let at_the_keys = in_executable(ExecutableAnchor::VersionInformation, 0);
    let signatures = [
        (EXECUTABLES, Placement::Anywhere, exact(b"KEYT")),
        (EXECUTABLES, at_the_keys, exact(b"KEYT")),
        (EXECUTABLES, at_the_keys, exact(b"KEYTEXT")),
        (EXECUTABLES, at_the_keys, exact(b"KEYTEXT.")),
    ];
    let found_with = |placement: Placement, keys: &[u64], most_held: u64| {
        let placed: Vec<_> = signatures
            .iter()
            .map(|(group, given, pattern)| {
                let placement = if *given == at_the_keys {
                    placement
                } else {
                    *given
                };
                (*group, placement, pattern.clone())
            })
            .collect();
        detected_in_order(&placed, &object, keys, object.len(), Some(most_held))
    };

    let at_one_place = Placement::FromStart {
        distance: 1024,
        shift: 0,
    };
    let mut numbers_listed = Vec::new();
    for most_held in (0..=2048).step_by(32) {
        let expected = found_with(at_one_place, &[], most_held);
        for keys in [&[1024][..], &[512, 1024, 2048]] {
            assert_eq!(
                found_with(at_the_keys, keys, most_held),
                expected,
                "{most_held} bytes, keys at {keys:?}"
            );
        }
        numbers_listed.push(expected.len());
    }
    numbers_listed.dedup();
    assert_eq!(numbers_listed, [0, 1, 2, 3, 4]);
}
