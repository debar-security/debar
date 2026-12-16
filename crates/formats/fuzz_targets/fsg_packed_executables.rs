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
const LONGEST_STREAM: usize = 0x1_0000;
const SECOND_AT: u32 = 0x5000;
const SECOND_RAW_AT: u32 = 0x400;
const SUPPORT_AT: u32 = 0x200;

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
        builder.set_engine_features(&[
            EngineFeature::UnpackUpx,
            EngineFeature::UnpackUpack,
            EngineFeature::UnpackFsg,
        ]);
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

fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn headers(entry_point: u32, sections: &[[u32; 4]], length: usize) -> Vec<u8> {
    let mut file = vec![0u8; length];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &word(0x80));
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x14cu16.to_le_bytes());
    put(
        &mut file,
        0x86,
        &u16::try_from(sections.len()).unwrap_or(0).to_le_bytes(),
    );
    put(&mut file, 0x94, &0xe0u16.to_le_bytes());
    let optional: usize = 0x98;
    put(&mut file, optional, &0x10bu16.to_le_bytes());
    for (at, value) in [
        (16usize, entry_point),
        (28, IMAGE_BASE),
        (32, 0x1000),
        (36, 0x200u32),
        (60, 0x400),
        (92, 16),
    ] {
        put(&mut file, optional.saturating_add(at), &word(value));
    }
    let table = optional.saturating_add(0xe0);
    for (index, [address, room, raw_at, raw_size]) in sections.iter().enumerate() {
        let at = table.saturating_add(index.saturating_mul(40));
        put(&mut file, at.saturating_add(8), &word(*room));
        put(&mut file, at.saturating_add(12), &word(*address));
        put(&mut file, at.saturating_add(16), &word(*raw_size));
        put(&mut file, at.saturating_add(20), &word(*raw_at));
    }
    file
}

fn raw_length(stream: &[u8]) -> u32 {
    u32::try_from(stream.len().saturating_add(0x140).next_multiple_of(0x200)).unwrap_or(u32::MAX)
}

fn room_of(shape: u8) -> u32 {
    u32::from(shape & 0x0f)
        .saturating_add(1)
        .saturating_mul(0x1000)
}

fn exchanging_the_stack(stream: &[u8], shape: u8) -> Vec<u8> {
    let raw = raw_length(stream);
    let room = room_of(shape);
    let second = 0x1000u32.saturating_add(room);
    let mut file = headers(
        second.saturating_add(0x60),
        &[
            [0x1000, room, 0, 0],
            [second, raw.next_multiple_of(0x1000), SECOND_RAW_AT, raw],
        ],
        usize::try_from(SECOND_RAW_AT.saturating_add(raw)).unwrap_or(0),
    );
    let start = usize::try_from(SECOND_RAW_AT).unwrap_or(0);
    let va = |offset: u32| word(IMAGE_BASE.saturating_add(second).saturating_add(offset));
    put(&mut file, start, &va(0x10));
    put(
        &mut file,
        start.saturating_add(0x10),
        &word(IMAGE_BASE.saturating_add(0x1000)),
    );
    put(&mut file, start.saturating_add(0x14), &va(0x100));
    put(&mut file, start.saturating_add(0x20), &va(0x40));
    put(
        &mut file,
        start.saturating_add(0x4c),
        &word(IMAGE_BASE.saturating_add(0x1234)),
    );
    put(&mut file, start.saturating_add(0x60), &[0x87, 0x25]);
    put(&mut file, start.saturating_add(0x62), &va(0));
    put(&mut file, start.saturating_add(0x100), stream);
    file
}

fn split_streams(count: u8) -> Vec<u32> {
    (1..=u32::from(count % 8))
        .map(|index| 0x1000u32.saturating_add(index.saturating_mul(0x40)))
        .collect()
}

fn loading_from_the_headers(stream: &[u8], shape: u8, count: u8) -> Vec<u8> {
    let raw = raw_length(stream);
    let room = room_of(shape);
    let second = 0x1000u32.saturating_add(room);
    let entry = second.saturating_add(0x20);
    let mut file = headers(
        entry,
        &[
            [0x1000, room, 0, 0],
            [second, raw.next_multiple_of(0x1000), SECOND_RAW_AT, raw],
        ],
        usize::try_from(SECOND_RAW_AT.saturating_add(raw)).unwrap_or(0),
    );
    let support = usize::try_from(SUPPORT_AT).unwrap_or(0);
    put(
        &mut file,
        support.saturating_add(4),
        &word(IMAGE_BASE.saturating_add(0x1000)),
    );
    put(
        &mut file,
        support.saturating_add(8),
        &word(IMAGE_BASE.saturating_add(second).saturating_add(0x100)),
    );
    for (index, address) in split_streams(count).into_iter().enumerate() {
        put(
            &mut file,
            support
                .saturating_add(12)
                .saturating_add(index.saturating_mul(4)),
            &word(IMAGE_BASE.saturating_add(address).saturating_add(1)),
        );
    }
    let code = usize::try_from(SECOND_RAW_AT)
        .unwrap_or(0)
        .saturating_add(0x20);
    put(&mut file, code, &[0xbe]);
    put(
        &mut file,
        code.saturating_add(1),
        &word(IMAGE_BASE.saturating_add(SUPPORT_AT)),
    );
    put(&mut file, code.saturating_add(162), &[0xe9]);
    put(&mut file, code.saturating_add(100), &[0x90; 4]);
    put(
        &mut file,
        usize::try_from(SECOND_RAW_AT)
            .unwrap_or(0)
            .saturating_add(0x100),
        stream,
    );
    file
}

fn loading_three_registers(stream: &[u8], shape: u8, count: u8) -> Vec<u8> {
    let raw = 0x600u32.max(raw_length(stream));
    let second = SECOND_AT.saturating_sub(0x1000);
    let entry = second.saturating_add(0x4000);
    let third_raw = SECOND_RAW_AT.saturating_add(0x4000);
    let mut file = headers(
        entry,
        &[
            [0x1000, 0x3000, 0, 0],
            [second, 0x4000, SECOND_RAW_AT, raw],
            [entry, 0x1000, third_raw, 0x200],
        ],
        usize::try_from(
            third_raw
                .saturating_add(0x200)
                .max(SECOND_RAW_AT.saturating_add(raw)),
        )
        .unwrap_or(0),
    );
    let support = usize::try_from(SUPPORT_AT).unwrap_or(0);
    let addresses = split_streams(count);
    for (index, address) in addresses.iter().enumerate() {
        let page = u16::try_from((IMAGE_BASE.saturating_add(*address) >> 12).saturating_add(2))
            .unwrap_or(0);
        put(
            &mut file,
            support.saturating_add(index.saturating_mul(2)),
            &page.to_le_bytes(),
        );
    }
    let end = support.saturating_add(addresses.len().saturating_mul(2));
    put(&mut file, end, &[1, 0]);
    put(
        &mut file,
        end.saturating_add(6),
        &word(u32::from(shape % 4)),
    );
    let code = usize::try_from(third_raw).unwrap_or(0);
    put(&mut file, code, &[0xbb]);
    put(
        &mut file,
        code.saturating_add(1),
        &word(IMAGE_BASE.saturating_add(SUPPORT_AT)),
    );
    put(&mut file, code.saturating_add(5), &[0xbf]);
    put(
        &mut file,
        code.saturating_add(6),
        &word(IMAGE_BASE.saturating_add(0x1000)),
    );
    put(&mut file, code.saturating_add(10), &[0xbe]);
    put(
        &mut file,
        code.saturating_add(11),
        &word(IMAGE_BASE.saturating_add(second).saturating_add(0x10)),
    );
    put(&mut file, code.saturating_add(0xdb), &[0xe9]);
    put(
        &mut file,
        usize::try_from(SECOND_RAW_AT)
            .unwrap_or(0)
            .saturating_add(0x10),
        stream,
    );
    file
}

fn wrapped(stream: &[u8], form: u8, shape: u8, count: u8) -> Vec<u8> {
    let stream = stream
        .get(..LONGEST_STREAM.min(stream.len()))
        .unwrap_or(stream);
    match form % 3 {
        0 => exchanging_the_stack(stream, shape),
        1 => loading_from_the_headers(stream, shape, count),
        _ => loading_three_registers(stream, shape, count),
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
