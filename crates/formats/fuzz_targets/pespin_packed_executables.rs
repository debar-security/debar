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
const SETTINGS_BYTES: usize = 6;
const WINDOWS_MAGIC: &[u8] = b"MZ";
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const IMAGE_BASE: u32 = 0x0040_0000;
const HEADERS_BYTES: usize = 0x400;
const FIRST_ADDRESS: u32 = 0x1000;
const LARGEST_SECTION_BYTES: usize = 0x800;
const SECTION_MEMORY: u32 = 0x1000;
const ENTRY_OFFSET: usize = 0x87;
const LOADER_BYTES: usize = 0x3400;
const ENTRY_BYTES: [u8; 14] = [
    0x90, 0x90, 0x90, 0x90, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x1c, 0x24, 0x83, 0xc3,
];
const PROGRAM_BYTES: usize = 0x25;
const NO_OPERATIONS: [u8; PROGRAM_BYTES] = [
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x90, 0x90, 0x90, 0xaa,
];
const FIRST_KEY: u8 = 0x91;
const SECOND_KEY: u32 = 0x47b3_f061;
const FOURTH_KEY: u32 = 0x43a8_06db;
const FIRST_LAYER_AT: usize = 0x1fe5;
const FIRST_LENGTH: usize = 0x11fe;
const SECOND_LAYER_AT: usize = 0x2d5;
const SECOND_LENGTH: usize = 0x5a0;
const FOURTH_LAYER_AT: usize = 0x28d3;
const FOURTH_LENGTH: usize = 0x180;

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
            EngineFeature::UnpackPespin,
            EngineFeature::UnpackNspack,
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

fn as_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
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
        (60, as_u32(HEADERS_BYTES)),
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

fn key_stream(mut key: u32, length: usize, mixed_in: u32) -> Vec<u8> {
    (0..length)
        .map(|_| {
            let odd = key & 1 == 1;
            key >>= 1;
            if odd {
                key ^= mixed_in;
            }
            key.to_le_bytes()[0]
        })
        .collect()
}

fn xored(bytes: &mut [u8], at: usize, stream: &[u8]) {
    if let Some(place) = bytes.get_mut(at..at.saturating_add(stream.len())) {
        for (byte, key) in place.iter_mut().zip(stream) {
            *byte ^= key;
        }
    }
}

fn first_layer_put_on(loader: &mut [u8]) {
    let top = ENTRY_OFFSET
        .saturating_add(FIRST_LAYER_AT)
        .saturating_add(FIRST_LENGTH)
        .saturating_sub(1);
    let mut key = FIRST_KEY;
    for below in 0..FIRST_LENGTH {
        if let Some(byte) = loader.get_mut(top.saturating_sub(below)) {
            *byte ^= key;
        }
        key = key.wrapping_sub(1);
    }
}

struct Shape {
    sections: usize,
    keyed: u32,
    programmed: u32,
    compressed: u32,
    resources: bool,
    checksum_complement: u8,
}

fn program_from(data: &[u8], chosen: bool) -> (&[u8], &[u8]) {
    if chosen && let Some((program, rest)) = data.split_at_checked(PROGRAM_BYTES) {
        return (program, rest);
    }
    (&NO_OPERATIONS, data)
}

fn loader_in_clear(
    shape: &Shape,
    length: usize,
    loader_program: &[u8],
    section_program: &[u8],
) -> Vec<u8> {
    let mut loader = vec![0u8; LOADER_BYTES];
    let at = |field: usize| ENTRY_OFFSET.saturating_add(field);
    put(&mut loader, ENTRY_OFFSET, &ENTRY_BYTES);
    put(&mut loader, at(0xdb), &[0xbb, FIRST_KEY]);
    put(&mut loader, at(0xe0), &[0xb9]);
    put(&mut loader, at(0xe1), &word(as_u32(FIRST_LENGTH)));
    put(&mut loader, at(0x26eb), &word(SECOND_KEY));
    put(&mut loader, at(0x26f0), &word(as_u32(SECOND_LENGTH)));
    let complement = match shape.checksum_complement {
        0 => as_u32(length),
        steps => u32::from(steps).saturating_mul(0x40),
    };
    put(&mut loader, at(0x429), &word(complement));
    put(&mut loader, at(0x3207), &word(shape.keyed));
    put(&mut loader, at(0x644), &word(as_u32(FOURTH_LENGTH)));
    put(&mut loader, at(0x650), &word(FOURTH_KEY));
    put(&mut loader, at(0x28dd), &word(0x1a1));
    put(&mut loader, at(0x28ec), loader_program);
    put(&mut loader, at(0x6f1), &word(shape.programmed));
    put(&mut loader, at(0x755), section_program);
    put(&mut loader, at(0x3061), &word(shape.compressed));
    let resources = if shape.resources {
        FIRST_ADDRESS.saturating_add(0x100)
    } else {
        0
    };
    put(&mut loader, at(0x2fee), &word(resources));
    loader
}

fn spinned(shape: &Shape, data: &[u8], loader_chosen: bool, section_chosen: bool) -> Vec<u8> {
    let (loader_program, data) = program_from(data, loader_chosen);
    let (section_program, data) = program_from(data, section_chosen);
    let part = data
        .len()
        .div_ceil(shape.sections)
        .clamp(1, LARGEST_SECTION_BYTES);
    let mut table = Vec::new();
    let mut raw_at = HEADERS_BYTES;
    let mut address = FIRST_ADDRESS;
    let mut parts = data.chunks(part);
    let mut stored = Vec::new();
    for _ in 0..shape.sections {
        let bytes = parts.next().unwrap_or_default();
        let raw = bytes.len().next_multiple_of(0x200);
        table.push([address, SECTION_MEMORY, as_u32(raw_at), as_u32(raw)]);
        stored.push((raw_at, bytes));
        raw_at = raw_at.saturating_add(raw);
        address = address.saturating_add(SECTION_MEMORY);
    }
    let length = raw_at.saturating_add(LOADER_BYTES);
    table.push([address, 0x4000, as_u32(raw_at), as_u32(LOADER_BYTES)]);
    let mut file = headers(address.saturating_add(as_u32(ENTRY_OFFSET)), &table, length);
    for (at, bytes) in stored {
        put(&mut file, at, bytes);
    }
    let mut loader = loader_in_clear(shape, length, loader_program, section_program);
    xored(
        &mut loader,
        ENTRY_OFFSET.saturating_add(FOURTH_LAYER_AT),
        &key_stream(FOURTH_KEY, FOURTH_LENGTH, 0xed43_af32),
    );
    xored(
        &mut loader,
        ENTRY_OFFSET.saturating_add(SECOND_LAYER_AT),
        &key_stream(SECOND_KEY, SECOND_LENGTH, 0x8c32_8834),
    );
    first_layer_put_on(&mut loader);
    put(&mut file, raw_at, &loader);
    file
}

fn wrapped(object: &[u8], shape_byte: u8, bitmaps: u8, compressed: u8) -> Vec<u8> {
    let shape = Shape {
        sections: usize::from(shape_byte & 3).saturating_add(1),
        keyed: u32::from(bitmaps & 0x0f),
        programmed: u32::from(bitmaps >> 4),
        compressed: u32::from(compressed & 0x0f),
        resources: shape_byte & 0x10 == 0x10,
        checksum_complement: shape_byte >> 5,
    };
    spinned(&shape, object, shape_byte & 4 == 4, shape_byte & 8 == 8)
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
    let [
        flags,
        file_steps,
        scan_steps,
        shape_byte,
        bitmaps,
        compressed,
    ] = *chosen;
    let object = if flags & 1 == 1 {
        wrapped(object, shape_byte, bitmaps, compressed)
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
