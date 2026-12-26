#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::io::Write;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, EngineFeature, FoundBy, Image, ImageBuilder, Indicator, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    DeepestLevel, ExtraContentLimits, Facts, FinishedObject, FormatModules, Limits, Matching,
    ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const FLASH_MAGICS: [&[u8]; 3] = [b"FWS", b"CWS", b"ZWS"];
const ZLIB_HEADER: &[u8] = b"CWS\x0a";
const LZMA_HEADER: &[u8] = b"ZWS\x0a";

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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind) {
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
            executable: false,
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
        builder.set_engine_features(&[EngineFeature::DocumentSwf]);
        for magic in FLASH_MAGICS {
            builder.add_type_magic(MagicTable::Files, 0, magic, ObjectKind::Flash);
        }
        for kind in [ObjectKind::Text, ObjectKind::BinaryData, ObjectKind::Flash] {
            describe(&mut builder, kind);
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

#[expect(clippy::unwrap_used)]
fn zlib_compressed(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn declared_length(contents: &[u8]) -> [u8; 4] {
    u32::try_from(contents.len())
        .unwrap_or(u32::MAX)
        .saturating_add(8)
        .to_le_bytes()
}

fn wrapped(flags: u8, contents: &[u8]) -> Vec<u8> {
    match flags & 3 {
        1 => [
            ZLIB_HEADER,
            &declared_length(contents),
            &zlib_compressed(contents),
        ]
        .concat(),
        2 => [LZMA_HEADER, &declared_length(contents), contents].concat(),
        _ => contents.to_vec(),
    }
}

struct Bounds {
    deepest_level: u32,
    most_files_of_each: u64,
    finished_by_the_reference: u64,
    finished_by_debar_alone: u64,
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        let finished = match object.found_by {
            FoundBy::TheReference => &mut self.finished_by_the_reference,
            FoundBy::DebarAlone => &mut self.finished_by_debar_alone,
        };
        *finished = finished.saturating_add(1);
        assert!(
            *finished <= self.most_files_of_each,
            "{finished} objects finished where {} files are allowed",
            self.most_files_of_each
        );
    }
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
    let object = wrapped(flags, object);
    let most_files = u64::from(files % 64).saturating_add(1);
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(
            u64::from(files).saturating_add(1),
        )),
        largest_file: Some(FILE_SIZE_STEP.saturating_mul(u64::from(file_steps) + 1)),
        largest_scan: Some(SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps) + 1)),
        most_files: Some(most_files),
        deepest_level: deepest_level(u32::from(flags >> 4) % 8),
        extra_content: ExtraContentLimits {
            most_bytes_held: SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps)),
            most_files,
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    };
    let settings = ScanSettings {
        matching: if flags & 4 == 4 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        alert_on_limits: flags & 8 == 8,
        facts: Facts::Gathered,
        limits,
        ..ScanSettings::default()
    };
    let image = opened_image();
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
        most_files_of_each: most_files,
        finished_by_the_reference: 0,
        finished_by_debar_alone: 0,
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &object.as_slice(),
        &settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    drop(report);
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
