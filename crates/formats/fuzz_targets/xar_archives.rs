#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::io::Write as _;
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

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const VERSION_AND_CHECKSUM: (u16, u32) = (1, 1);
const HEADER_BYTES: u16 = 28;
const KINDS: [(&[u8], ObjectKind); 3] = [
    (b"xar!", ObjectKind::Xar),
    (b"BZh", ObjectKind::Bzip2),
    (b"\xfd7zXZ\0", ObjectKind::Xz),
];
const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const HEAP_FOLLOWS: &[u8] = b"</xar>";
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
        builder.set_engine_features(&[EngineFeature::ArchiveXar]);
        builder.set_typing(TypingRules {
            prefix_length: 1024,
            recognition_group: Some(RECOGNITION),
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        for (mark, kind) in KINDS {
            builder.add_type_magic(MagicTable::Files, 0, mark, kind);
            describe(&mut builder, kind);
        }
        for kind in [ObjectKind::Text, ObjectKind::BinaryData] {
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

fn archive_with_the_table(table: &[u8], heap: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
    let packed = encoder
        .write_all(table)
        .and_then(|()| encoder.finish())
        .unwrap_or_default();
    let (version, checksum) = VERSION_AND_CHECKSUM;
    let long = |length: usize| u64::try_from(length).unwrap_or(u64::MAX).to_be_bytes();
    [
        b"xar!".as_slice(),
        &HEADER_BYTES.to_be_bytes(),
        &version.to_be_bytes(),
        &long(packed.len()),
        &long(table.len()),
        &checksum.to_be_bytes(),
        &packed,
        heap,
    ]
    .concat()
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
    let object = if flags & 1 == 1 {
        let heap_from = object
            .windows(HEAP_FOLLOWS.len())
            .position(|window| window == HEAP_FOLLOWS)
            .map_or(object.len(), |at| at.saturating_add(HEAP_FOLLOWS.len()));
        let (table, heap) = object.split_at(heap_from);
        archive_with_the_table(table, heap)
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
        deepest_level: deepest_level(u32::from(flags >> 5)),
        extra_content: ExtraContentLimits {
            most_bytes_held: SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps)),
            most_files,
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    };
    let settings = ScanSettings {
        matching: if flags & 8 == 8 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        alert_on_limits: flags & 16 == 16,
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
