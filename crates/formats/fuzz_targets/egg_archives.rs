#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, FoundBy, Image, ImageBuilder, Indicator, KindDescription, MagicTable,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, ObjectObserver,
    ScanSettings, ScanTime, scan_with_modules,
};
use flate2::Crc;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";
const BZIP2_MAGIC: &[u8] = b"BZh";
const EGG_MAGIC: &[u8] = b"EGGA";
const END_MARK: u32 = 0x08e2_8222;
const FILE: u32 = 0x0a85_90e3;
const FILE_NAME: u32 = 0x0a85_91ac;
const BLOCK: u32 = 0x02b5_0c13;
const SOLID: u32 = 0x24e5_a060;
const REST_OF_THE_ARCHIVE_HEADER: [u8; 10] = [0, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DECLARED_SIZE_STEP: u32 = 7_919;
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
        builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
        builder.add_type_magic(MagicTable::Files, 0, BZIP2_MAGIC, ObjectKind::Bzip2);
        builder.add_type_magic(MagicTable::Files, 0, EGG_MAGIC, ObjectKind::Egg);
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::Gzip,
            ObjectKind::Bzip2,
            ObjectKind::Egg,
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

fn mark(into: &mut Vec<u8>, magic: u32) {
    into.extend_from_slice(&magic.to_le_bytes());
}

fn file(into: &mut Vec<u8>, size: u32) {
    mark(into, FILE);
    into.extend_from_slice(&[0; 4]);
    into.extend_from_slice(&u64::from(size).to_le_bytes());
    mark(into, FILE_NAME);
    into.extend_from_slice(&[0, 4, 0]);
    into.extend_from_slice(b"file");
    mark(into, END_MARK);
}

fn block(into: &mut Vec<u8>, method: u8, size: u32, packed: &[u8]) {
    let mut crc = Crc::new();
    crc.update(packed);
    mark(into, BLOCK);
    into.extend_from_slice(&[method, 0]);
    into.extend_from_slice(&size.to_le_bytes());
    let packed_size = u32::try_from(packed.len()).unwrap_or(u32::MAX);
    into.extend_from_slice(&packed_size.to_le_bytes());
    into.extend_from_slice(&crc.sum().to_le_bytes());
    mark(into, END_MARK);
    into.extend_from_slice(packed);
}

fn wrapped(contents: &[u8], variant: u8) -> Vec<u8> {
    let mut archive = EGG_MAGIC.to_vec();
    archive.extend_from_slice(&REST_OF_THE_ARCHIVE_HEADER);
    let is_solid = variant > 4;
    if is_solid {
        mark(&mut archive, SOLID);
        archive.extend_from_slice(&[0; 3]);
    }
    mark(&mut archive, END_MARK);
    let size = DECLARED_SIZE_STEP.saturating_mul(u32::from(variant) + 1);
    file(&mut archive, size);
    if is_solid {
        file(&mut archive, 4);
    }
    block(&mut archive, variant % 5, size, contents);
    if !is_solid {
        file(&mut archive, 4);
    }
    block(&mut archive, 0, 4, b"last");
    mark(&mut archive, END_MARK);
    archive
}

struct Bounds {
    deepest_level: u32,
    most_files: u64,
    finished: u64,
    most_extra_files: u64,
    extra_finished: u64,
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        if object.found_by == FoundBy::DebarAlone {
            self.extra_finished = self.extra_finished.saturating_add(1);
            assert!(
                self.extra_finished <= self.most_extra_files,
                "{} extra objects finished where {} are allowed",
                self.extra_finished,
                self.most_extra_files
            );
            return;
        }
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
    let object = if flags & 1 == 1 {
        wrapped(object, flags >> 5)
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
        most_extra_files: limits.extra_content.most_files,
        extra_finished: 0,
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
