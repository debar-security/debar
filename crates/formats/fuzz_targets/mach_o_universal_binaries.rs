#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, EngineFeature, Image, ImageBuilder, Indicator, KindDescription, MagicTable,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    Completion, DeepestLevel, Facts, FinishedObject, FormatModules, LARGEST_OBJECT_LEFT_UNSCANNED,
    Limits, Matching, ObjectObserver, ScanFailure, ScanReport, ScanSettings, ScanTime,
    scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const UNIVERSAL_MAGIC: &[u8] = b"\xca\xfe\xba\xbe";
const THIN_MAGIC: &[u8] = b"\xcf\xfa\xed\xfe";
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const FIRST_SLICE_AT: u32 = 28;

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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, executable: bool) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable,
        },
    );
}

#[expect(clippy::unwrap_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let mut builder = ImageBuilder::new();
        builder.set_typing(TypingRules {
            prefix_length: 1024,
            recognition_group: Some(RECOGNITION),
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.set_engine_features(&[EngineFeature::MachOParsing]);
        builder.add_type_magic(
            MagicTable::Files,
            0,
            UNIVERSAL_MAGIC,
            ObjectKind::MachOUniversal,
        );
        builder.add_type_magic(MagicTable::Files, 0, THIN_MAGIC, ObjectKind::MachO);
        for kind in [ObjectKind::Text, ObjectKind::BinaryData] {
            describe(&mut builder, kind, false);
        }
        for kind in [ObjectKind::MachO, ObjectKind::MachOUniversal] {
            describe(&mut builder, kind, true);
        }
        builder
            .add_pattern_signature(&PatternSignature {
                group: GENERIC,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(b"BODY"),
                outcome: PatternOutcome::Detection {
                    name: "Test.Body",
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
        builder.finish().unwrap()
    })
}

fn wrapped(contents: &[u8]) -> Vec<u8> {
    let size = u32::try_from(contents.len()).unwrap_or(u32::MAX);
    let mut header = UNIVERSAL_MAGIC.to_vec();
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&[0; 8]);
    header.extend_from_slice(&FIRST_SLICE_AT.to_be_bytes());
    header.extend_from_slice(&size.to_be_bytes());
    header.extend_from_slice(&[0; 4]);
    [header.as_slice(), contents].concat()
}

struct Bounds {
    deepest_level: u32,
    most_files: u64,
    finished: u64,
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        self.finished = self.finished.saturating_add(1);
        assert!(
            self.finished <= self.most_files,
            "{} objects finished where {} files are allowed",
            self.finished,
            self.most_files
        );
    }
}

struct SlicesReached {
    at_depth_one: u64,
}

impl ObjectObserver for SlicesReached {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth == 1 {
            self.at_depth_one = self.at_depth_one.saturating_add(1);
        }
    }
}

fn no_part_outside_its_object(report: &ScanReport) {
    assert!(
        !matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::PartOutsideItsObject { .. })
        ),
        "a slice was given outside the universal binary: {:?}",
        report.completion
    );
}

fn both_admitted(limits: &Limits, wrapper_length: u64, slice_length: u64) -> bool {
    let within = |most: Option<u64>, length: u64| most.is_none_or(|most| length <= most);
    within(limits.largest_file, wrapper_length)
        && within(
            limits.largest_scan,
            wrapper_length.saturating_add(slice_length),
        )
}

fn an_admitted_slice_is_scanned(image: &Image<'_>, object: &[u8], slice_length: usize) {
    let settings = ScanSettings::default();
    let slice_length = u64::try_from(slice_length).unwrap_or(u64::MAX);
    let wrapper_length = u64::try_from(object.len()).unwrap_or(u64::MAX);
    if slice_length <= LARGEST_OBJECT_LEFT_UNSCANNED
        || !both_admitted(&settings.limits, wrapper_length, slice_length)
    {
        return;
    }
    let mut reached = SlicesReached { at_depth_one: 0 };
    let report = scan_with_modules(
        image,
        &object,
        &settings,
        FormatModules::built_in(),
        &mut reached,
    );
    no_part_outside_its_object(&report);
    assert!(
        reached.at_depth_one >= 1,
        "the one slice of {slice_length} bytes was never scanned"
    );
}

#[expect(clippy::unwrap_used)]
fn deepest_level(level: u32) -> DeepestLevel {
    DeepestLevel::new(level).unwrap()
}

#[expect(clippy::unwrap_used)]
fn opened_image() -> Image<'static> {
    Image::open(compiled_image()).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, object)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [flags, file_steps, scan_steps, files] = *chosen;
    let slice_length = (flags & 1 == 1).then_some(object.len());
    let object = if flags & 1 == 1 {
        wrapped(object)
    } else {
        object.to_vec()
    };
    let most_files = u64::from(files % 64).saturating_add(1);
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(
            u64::from(files).saturating_add(1),
        )),
        largest_file: Some(FILE_SIZE_STEP.saturating_mul(u64::from(file_steps) + 1)),
        largest_scan: Some(SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps) + 1)),
        most_files: Some(most_files),
        deepest_level: deepest_level(u32::from(flags >> 3) % 8),
        ..Limits::default()
    };
    let settings = ScanSettings {
        matching: if flags & 2 == 2 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        alert_on_limits: flags & 4 == 4,
        facts: Facts::Gathered,
        limits,
        ..ScanSettings::default()
    };
    let image = opened_image();
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
        most_files,
        finished: 0,
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &object.as_slice(),
        &settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    no_part_outside_its_object(&report);
    drop(report);
    if let Some(slice_length) = slice_length {
        an_admitted_slice_is_scanned(&image, &object, slice_length);
    }
    seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
        scan_with_modules(
            &image,
            &object.as_slice(),
            settings,
            FormatModules::built_in(),
            observer,
        )
    });
    set_memory_limit(usize::MAX);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
