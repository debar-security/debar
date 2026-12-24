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
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, ObjectObserver,
    ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const RTF_MAGIC: &[u8] = b"{\\rt";
const OLE2_MAGIC: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const OLE1_MAGIC: &[u8] = b"\x01\x05\x00\x00\x02\x00\x00\x00";
const PACKAGE_CLASS: &[u8] = b"Package\0";
const OBJECT_DATA_START: &[u8] = b"{\\rtf1{\\object\\objemb{\\*\\objdata ";
const OBJECT_DATA_END: &[u8] = b"}}}";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const AMPLIFIED_BYTES: usize = 2 * 1024 * 1024;
const AMPLIFIED_DATA_BYTE: &[u8] = b"41";
const COMPOUND_FILE_START: &[u8] = b"d0cf";
const COMPOUND_FILE_START_BYTES: usize = 2;
const AMPLIFIED_ROOM: u64 = 16 * 1024 * 1024;
const AMPLIFIED_SCAN_TIME_MILLISECONDS: u64 = 20_000;
const AMPLIFIED_MOST_FILES: u64 = 64;
const AMPLIFIED_DEEPEST_LEVEL: u32 = 2;
const ROOT_AND_ITS_EMBEDDED_OBJECT: u64 = 2;
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);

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
        builder.add_type_magic(MagicTable::Files, 0, RTF_MAGIC, ObjectKind::RichText);
        builder.add_type_magic(MagicTable::Files, 0, OLE2_MAGIC, ObjectKind::Ole2);
        builder.set_engine_features(&[EngineFeature::DocumentRtf, EngineFeature::ArchiveOle2]);
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::RichText,
            ObjectKind::Ole2,
        ] {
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

fn embedded(native: &[u8]) -> Vec<u8> {
    let class_length = u32::try_from(PACKAGE_CLASS.len()).unwrap_or(u32::MAX);
    let native_length = u32::try_from(native.len()).unwrap_or(u32::MAX);
    let object = [
        OLE1_MAGIC,
        &class_length.to_le_bytes(),
        PACKAGE_CLASS,
        &[0; 8],
        &native_length.to_le_bytes(),
        native,
    ]
    .concat();
    let hex: Vec<u8> = object
        .iter()
        .flat_map(|byte| [byte.wrapping_shr(4), byte & 0x0f])
        .filter_map(|digit| HEX_DIGITS.get(usize::from(digit)).copied())
        .collect();
    [OBJECT_DATA_START, &hex, OBJECT_DATA_END].concat()
}

fn interrupting_every_byte(interruption: &[u8]) -> Vec<u8> {
    let step = interruption.len().saturating_add(AMPLIFIED_DATA_BYTE.len());
    let repeats = AMPLIFIED_BYTES.checked_div(step).unwrap_or(0);
    let native_length =
        u32::try_from(repeats.saturating_add(COMPOUND_FILE_START_BYTES)).unwrap_or(u32::MAX);
    let header = [
        OLE1_MAGIC,
        &u32::try_from(PACKAGE_CLASS.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
        PACKAGE_CLASS,
        &[0; 8],
        &native_length.to_le_bytes(),
    ]
    .concat();
    let header_hex: Vec<u8> = header
        .iter()
        .flat_map(|byte| [byte.wrapping_shr(4), byte & 0x0f])
        .filter_map(|digit| HEX_DIGITS.get(usize::from(digit)).copied())
        .collect();
    let mut rtf = [OBJECT_DATA_START, &header_hex, COMPOUND_FILE_START].concat();
    for _ in 0..repeats {
        rtf.extend_from_slice(AMPLIFIED_DATA_BYTE);
        rtf.extend_from_slice(interruption);
    }
    rtf.extend_from_slice(OBJECT_DATA_END);
    rtf
}

fn opened_as_rtf(contents: &[u8]) -> Vec<u8> {
    [RTF_MAGIC, contents].concat()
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
    let amplified = flags & 0x40 == 0x40;
    let interruption = object;
    let object = if amplified {
        interrupting_every_byte(interruption)
    } else if flags & 1 == 1 {
        embedded(interruption)
    } else {
        opened_as_rtf(interruption)
    };
    let (most_files, limits) = if amplified {
        (
            AMPLIFIED_MOST_FILES,
            Limits {
                longest_scan: Some(ScanTime::from_milliseconds(
                    AMPLIFIED_SCAN_TIME_MILLISECONDS,
                )),
                largest_file: Some(AMPLIFIED_ROOM),
                largest_scan: Some(AMPLIFIED_ROOM),
                most_files: Some(AMPLIFIED_MOST_FILES),
                deepest_level: deepest_level(AMPLIFIED_DEEPEST_LEVEL),
                ..Limits::default()
            },
        )
    } else {
        let most_files = u64::from(files % 64).saturating_add(1);
        (
            most_files,
            Limits {
                longest_scan: Some(ScanTime::from_milliseconds(
                    u64::from(files).saturating_add(1),
                )),
                largest_file: Some(FILE_SIZE_STEP.saturating_mul(u64::from(file_steps) + 1)),
                largest_scan: Some(SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps) + 1)),
                most_files: Some(most_files),
                deepest_level: deepest_level(u32::from(flags >> 3) % 8),
                ..Limits::default()
            },
        )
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
    drop(report);
    if amplified
        && !interruption
            .iter()
            .any(|byte| matches!(byte, b'{' | b'}' | b'\\'))
    {
        assert!(
            bounds.finished >= ROOT_AND_ITS_EMBEDDED_OBJECT,
            "amplified object data reached the RTF parser yet only {} objects finished",
            bounds.finished
        );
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
