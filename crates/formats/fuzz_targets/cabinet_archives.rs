#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, HeldStarts, Hosts, Image, ImageBuilder,
    Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TypeFinding, TypingRules,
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
const CABINET_MAGIC: &[u8] = b"MSCF\0\0\0\0";
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const WRAPPED_FILE_NAME: &[u8] = b"member\0";
const LARGEST_BLOCK_BYTES: usize = 0xffff;
const WRAPPED_FILE_LENGTH: u32 = 0x0002_0000;
const SELF_EXTRACTING_STUB: &[u8] = b"MZ a host before its cabinet ";
const STUB_FLAG: u8 = 0x40;
const HEADER_BYTES: usize = 36;
const FOLDER_BYTES: usize = 8;
const FILE_FIXED_BYTES: usize = 16;
const BLOCK_HEADER_BYTES: usize = 8;
const STORED: u16 = 0;
const MSZIP: u16 = 1;
const QUANTUM: u16 = 2;
const LZX: u16 = 3;
const WINDOW_SHIFT: u16 = 8;
const QUANTUM_SMALLEST_WINDOW: u16 = 10;
const QUANTUM_WINDOWS: u16 = 12;
const LZX_SMALLEST_WINDOW: u16 = 15;
const LZX_WINDOWS: u16 = 7;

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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, found: Option<FoundAtAnOffset>) {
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
            found_at_an_offset: found,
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
        builder.add_type_magic(
            MagicTable::Files,
            0,
            CABINET_MAGIC,
            ObjectKind::MicrosoftCabinet,
        );
        builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::MicrosoftCabinet,
            ObjectKind::Gzip,
        ] {
            describe(&mut builder, kind, None);
        }
        describe(
            &mut builder,
            ObjectKind::CabinetSelfExtracting,
            Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::MicrosoftCabinet,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ObjectKind::MicrosoftCabinet]),
            }),
        );
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(CABINET_MAGIC),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::CabinetSelfExtracting,
                    required: None,
                }),
            })
            .unwrap();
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
fn wrapped(contents: &[u8], compression: u16) -> Vec<u8> {
    let data = contents.get(..LARGEST_BLOCK_BYTES).unwrap_or(contents);
    let files_at = HEADER_BYTES.saturating_add(FOLDER_BYTES);
    let data_at = files_at
        .saturating_add(FILE_FIXED_BYTES)
        .saturating_add(WRAPPED_FILE_NAME.len());
    let length = data_at
        .saturating_add(BLOCK_HEADER_BYTES)
        .saturating_add(data.len());
    let mut cabinet = Vec::with_capacity(length);
    cabinet.extend_from_slice(CABINET_MAGIC);
    cabinet.extend_from_slice(&u32::try_from(length).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0; 4]);
    cabinet.extend_from_slice(&u32::try_from(files_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0; 4]);
    cabinet.extend_from_slice(&[3, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    cabinet.extend_from_slice(&u32::try_from(data_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&1u16.to_le_bytes());
    cabinet.extend_from_slice(&compression.to_le_bytes());
    cabinet.extend_from_slice(&WRAPPED_FILE_LENGTH.to_le_bytes());
    cabinet.extend_from_slice(&[0; 12]);
    cabinet.extend_from_slice(WRAPPED_FILE_NAME);
    cabinet.extend_from_slice(&[0; 4]);
    cabinet.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&0x8000u16.to_le_bytes());
    cabinet.extend_from_slice(data);
    cabinet
}

fn compression_of(chosen: u8) -> u16 {
    let window = u16::from(chosen >> 2);
    match chosen & 3 {
        0 => STORED,
        1 => MSZIP,
        2 => QUANTUM | windowed(QUANTUM_SMALLEST_WINDOW, window, QUANTUM_WINDOWS),
        _ => LZX | windowed(LZX_SMALLEST_WINDOW, window, LZX_WINDOWS),
    }
}

fn windowed(smallest: u16, chosen: u16, windows: u16) -> u16 {
    smallest
        .wrapping_add(chosen.checked_rem(windows).unwrap_or(0))
        .wrapping_shl(u32::from(WINDOW_SHIFT))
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
    let cabinet = if flags & 1 == 1 {
        wrapped(object, compression_of(file_steps))
    } else {
        object.to_vec()
    };
    let object = if flags & STUB_FLAG == STUB_FLAG {
        [SELF_EXTRACTING_STUB, cabinet.as_slice()].concat()
    } else {
        cabinet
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
