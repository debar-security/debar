#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    DeepestLevel, ExtraContentLimits, Facts, FinishedObject, FormatModules, Limits, Matching,
    ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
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
const ARJ_MAGIC: &[u8] = b"\x60\xea";
const FIXED_FIELDS: usize = 30;
const ARCHIVE_HEADER: u8 = 2;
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
        builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
        builder.add_type_magic(MagicTable::Files, 0, BZIP2_MAGIC, ObjectKind::Bzip2);
        builder.add_type_magic(MagicTable::Files, 0, ARJ_MAGIC, ObjectKind::Arj);
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::Gzip,
            ObjectKind::Bzip2,
            ObjectKind::Arj,
        ] {
            describe(&mut builder, kind, None);
        }
        describe(
            &mut builder,
            ObjectKind::ArjSelfExtracting,
            Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::Arj,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ObjectKind::Arj]),
            }),
        );
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(ARJ_MAGIC),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::ArjSelfExtracting,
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

fn header(method: u8, kind: u8, packed_size: u32, size: u32) -> Vec<u8> {
    let mut basic = vec![30, 11, 1, 0, 0, method, kind, 0, 0, 0, 0, 0];
    basic.extend_from_slice(&packed_size.to_le_bytes());
    basic.extend_from_slice(&size.to_le_bytes());
    basic.resize(FIXED_FIELDS, 0);
    basic.extend_from_slice(b"file\0\0");
    let mut crc = Crc::new();
    crc.update(&basic);
    let mut whole = ARJ_MAGIC.to_vec();
    whole.extend_from_slice(&u16::try_from(basic.len()).unwrap_or(0).to_le_bytes());
    whole.extend_from_slice(&basic);
    whole.extend_from_slice(&crc.sum().to_le_bytes());
    whole.extend_from_slice(&[0, 0]);
    whole
}

fn wrapped(contents: &[u8], variant: u8) -> Vec<u8> {
    let packed_size = u32::try_from(contents.len()).unwrap_or(u32::MAX);
    let mut archive = header(0, ARCHIVE_HEADER, 0, 0);
    let size = DECLARED_SIZE_STEP.saturating_mul(u32::from(variant) + 1);
    archive.extend_from_slice(&header(variant % 5, 0, packed_size, size));
    archive.extend_from_slice(contents);
    archive.extend_from_slice(&header(0, 0, 4, 4));
    archive.extend_from_slice(b"last");
    archive.extend_from_slice(ARJ_MAGIC);
    archive.extend_from_slice(&[0, 0]);
    archive
}

struct Bounds {
    deepest_level: u32,
    most_files: u64,
    finished: u64,
    most_extra_files_waiting: u64,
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

    fn extra_content_waiting(&mut self, waiting: usize) {
        assert!(
            u64::try_from(waiting).is_ok_and(|waiting| waiting <= self.most_extra_files_waiting),
            "{waiting} objects of extra content wait where {} may",
            self.most_extra_files_waiting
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
    let most_extra_files_waiting = u64::from(files >> 6);
    let limits = Limits {
        extra_content: ExtraContentLimits {
            most_files: most_extra_files_waiting,
            ..ExtraContentLimits::default()
        },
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
        most_extra_files_waiting,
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
