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

const MEMORY_BOUND_BYTES: usize = 48 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 64 * 1024;
const SCAN_SIZE_STEP: u64 = 256 * 1024;
const SETTINGS_BYTES: usize = 5;
const WINDOWS_MAGIC: &[u8] = b"MZ";
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const IMAGE_BASE: u32 = 0x0040_0000;
const VMA: u32 = IMAGE_BASE + 0x1000;
const ENTRY_AT: usize = 0x260;
const STUB_AT: usize = 0x280;
const HEAD_AT: usize = 0x2e0;
const BLOCK_AT: usize = 0x500;
const TABLE_AT: usize = 0x520;
const TABLE_WORDS: usize = 0x27;
const MARKER_AT: usize = 0x400;
const FIRST_SECTION_BYTES: usize = 0x800;
const FIRST_ROOM: u32 = 0x4000;
const LONGEST_STREAM: usize = 0x1_0000;
const TWO_SECTIONS_ENTRY: u32 = 0x3400;
const TWO_SECTIONS_SECOND_AT: u32 = 0x3000;
const TWO_SECTIONS_RAW_AT: u32 = 0x200;
const TWO_SECTIONS_WORDS_AT: u32 = 0x7000;
const TWO_SECTIONS_INPUT_AT: u32 = 0x3800;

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
        builder.set_engine_features(&[EngineFeature::UnpackUpx, EngineFeature::UnpackUpack]);
        builder.add_type_magic(
            MagicTable::Files,
            0,
            WINDOWS_MAGIC,
            ObjectKind::WindowsExecutable,
        );
        for kind in [ObjectKind::Text, ObjectKind::BinaryData] {
            describe(&mut builder, kind, false);
        }
        describe(&mut builder, ObjectKind::WindowsExecutable, true);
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

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    if let Some(place) = bytes.get_mut(at..at.saturating_add(field.len())) {
        place.copy_from_slice(field);
    }
}

fn headers(optional_header_bytes: u16, entry_point: u32, sections: &[[u32; 4]]) -> Vec<u8> {
    let mut file = vec![0u8; 0x800];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &0x80u32.to_le_bytes());
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x14cu16.to_le_bytes());
    put(
        &mut file,
        0x86,
        &u16::try_from(sections.len()).unwrap_or(0).to_le_bytes(),
    );
    put(&mut file, 0x94, &optional_header_bytes.to_le_bytes());
    let optional: usize = 0x98;
    put(&mut file, optional, &0x10bu16.to_le_bytes());
    for (at, value) in [
        (16usize, entry_point),
        (28, IMAGE_BASE),
        (32, 0x1000),
        (36, 0x200u32),
        (60, 0x200),
        (92, 2),
    ] {
        put(&mut file, optional.saturating_add(at), &value.to_le_bytes());
    }
    let table = optional.saturating_add(usize::from(optional_header_bytes));
    for (index, [address, room, raw_at, raw_size]) in sections.iter().enumerate() {
        let at = table.saturating_add(index.saturating_mul(40));
        put(&mut file, at.saturating_add(8), &room.to_le_bytes());
        put(&mut file, at.saturating_add(12), &address.to_le_bytes());
        put(&mut file, at.saturating_add(16), &raw_size.to_le_bytes());
        put(&mut file, at.saturating_add(20), &raw_at.to_le_bytes());
    }
    file
}

fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn three_sections(stream: &[u8], literal_bits: u8, shape: u8, count: u8) -> Vec<u8> {
    let stream_room = u32::try_from(stream.len().saturating_add(0x10).next_multiple_of(0x1000))
        .unwrap_or(u32::MAX);
    let second_room = stream_room
        .saturating_add(0x1200)
        .saturating_add(u32::from(count.max(1)).saturating_mul(0x400))
        .next_multiple_of(0x1000);
    let raw = u32::try_from(stream.len().next_multiple_of(0x200)).unwrap_or(u32::MAX);
    let third_at = FIRST_ROOM.saturating_add(second_room);
    let mut file = headers(
        0x148,
        0x1000 + 0x260,
        &[
            [0x1000, FIRST_ROOM, 0, 0x800],
            [0x1000 + FIRST_ROOM, second_room, 0x800, raw],
            [0x1000u32.saturating_add(third_at), 0x1000, 0, 0x800],
        ],
    );
    let table_to = FIRST_ROOM.saturating_add(stream_room);
    let at = |offset: usize| u32::try_from(offset).unwrap_or(u32::MAX);
    put(&mut file, ENTRY_AT, &[0xbe]);
    put(
        &mut file,
        ENTRY_AT + 1,
        &word(VMA.saturating_add(at(BLOCK_AT))),
    );
    put(&mut file, ENTRY_AT + 5, &[0xad, 0x50]);
    put(&mut file, ENTRY_AT + 0xa, &[0xeb, 0x14]);
    put(&mut file, STUB_AT + 7, &[0xbe]);
    put(
        &mut file,
        STUB_AT + 8,
        &word(VMA.saturating_add(at(TABLE_AT))),
    );
    put(&mut file, STUB_AT + 0x1a, &[0xeb, 0]);
    put(&mut file, STUB_AT + 0x26, &[0xb5, count]);
    put(&mut file, STUB_AT + 0x2f, &[0xe9]);
    put(
        &mut file,
        STUB_AT + 0x30,
        &word(at(HEAD_AT - (STUB_AT + 0x34))),
    );
    put(
        &mut file,
        HEAD_AT + 24,
        &[0xc1, 0xed, 8u8.wrapping_sub(literal_bits)],
    );
    put(&mut file, HEAD_AT + 42, &[0xe3, 0]);
    let near_at = HEAD_AT + 44 + 8;
    let marker_at = third_at.saturating_add(at(MARKER_AT));
    put(&mut file, near_at, &[0xe9]);
    put(
        &mut file,
        near_at + 1,
        &word(marker_at.wrapping_sub(at(HEAD_AT + 44 + 40))),
    );
    put(&mut file, MARKER_AT, &[0x11]);
    put(&mut file, BLOCK_AT, &word(VMA.saturating_add(0x20)));
    put(&mut file, BLOCK_AT + 8, &word(VMA.saturating_add(table_to)));
    let tail = TABLE_AT + 4 * TABLE_WORDS;
    put(&mut file, tail - 4, &word(VMA.saturating_add(FIRST_ROOM)));
    let out = u32::from(shape & 0x0f).saturating_mul(0x100);
    let length = u32::from(shape >> 4)
        .saturating_mul(0x400)
        .saturating_add(1);
    put(&mut file, tail + 4, &word(u32::from(shape % 3)));
    put(&mut file, tail + 0xc, &word(VMA.saturating_add(out)));
    put(
        &mut file,
        tail + 0x34,
        &word(VMA.saturating_add(out).saturating_add(length)),
    );
    file.truncate(FIRST_SECTION_BYTES);
    file.extend_from_slice(stream);
    file.resize(
        FIRST_SECTION_BYTES.saturating_add(usize::try_from(raw).unwrap_or(0)),
        0,
    );
    file
}

fn two_sections(stream: &[u8], literal_bits: u8, shape: u8, count: u8) -> Vec<u8> {
    let raw = u32::try_from(stream.len().next_multiple_of(0x200).saturating_add(0x800))
        .unwrap_or(u32::MAX);
    let mut file = headers(
        0xe0,
        TWO_SECTIONS_ENTRY,
        &[
            [0x1000, 0x2000, 0, 0],
            [TWO_SECTIONS_SECOND_AT, 0x1_0000, TWO_SECTIONS_RAW_AT, raw],
        ],
    );
    file.truncate(usize::try_from(TWO_SECTIONS_RAW_AT).unwrap_or(0));
    file.resize(
        usize::try_from(TWO_SECTIONS_RAW_AT.saturating_add(raw)).unwrap_or(0),
        0,
    );
    let in_the_file = |address: u32| {
        usize::try_from(
            address
                .wrapping_sub(TWO_SECTIONS_SECOND_AT)
                .wrapping_add(TWO_SECTIONS_RAW_AT),
        )
        .unwrap_or(0)
    };
    let out = u32::from(shape & 0x0f)
        .saturating_mul(0x10)
        .saturating_add(0x1000);
    let length = u32::from(shape >> 4)
        .saturating_mul(0x100)
        .saturating_add(1);
    put(
        &mut file,
        0x130,
        &word(IMAGE_BASE.saturating_add(out).saturating_add(length)),
    );
    put(&mut file, 0x148, &word(IMAGE_BASE + TWO_SECTIONS_WORDS_AT));
    put(&mut file, 0x14c, &word(IMAGE_BASE + TWO_SECTIONS_INPUT_AT));
    put(&mut file, 0x150, &word(IMAGE_BASE.saturating_add(out)));
    put(&mut file, in_the_file(TWO_SECTIONS_INPUT_AT), stream);
    let entry = in_the_file(TWO_SECTIONS_ENTRY);
    put(&mut file, entry, &[0xbe]);
    put(
        &mut file,
        entry.saturating_add(1),
        &word(IMAGE_BASE + 0x148),
    );
    put(&mut file, entry.saturating_add(5), &[0xad, 0x8b, 0xf8]);
    put(&mut file, entry.saturating_add(0x1b), &[count]);
    put(&mut file, entry.saturating_add(0x41), &[literal_bits]);
    put(
        &mut file,
        entry.saturating_add(0x174),
        &word(u32::from(shape % 3)),
    );
    put(&mut file, entry.saturating_add(0x184), &[0x11]);
    put(
        &mut file,
        entry.saturating_add(0x1a4),
        &word(0x1000u32.wrapping_sub(TWO_SECTIONS_ENTRY + 0x1a8)),
    );
    file
}

fn wrapped(stream: &[u8], form: u8, shape: u8, count: u8) -> Vec<u8> {
    let stream = stream
        .get(..LONGEST_STREAM.min(stream.len()))
        .unwrap_or(stream);
    let literal_bits = count % 8;
    if form & 1 == 0 {
        three_sections(stream, literal_bits, shape, count)
    } else {
        two_sections(stream, literal_bits, shape, count)
    }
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
    let [flags, file_steps, scan_steps, shape, count] = *chosen;
    let object = if flags & 1 == 1 {
        wrapped(object, flags >> 6, shape, count)
    } else {
        object.to_vec()
    };
    let most_files = u64::from(file_steps % 64).saturating_add(1);
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(
            u64::from(scan_steps).saturating_add(1),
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
