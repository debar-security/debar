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
const FIRST_AT: u32 = 0x1000;
const HEADERS_BYTES: u32 = 0x400;
const SECOND_MEMORY: u32 = 0x1_0000;
const DISTANCE_WORD_AT: u32 = 0x80;
const JUMP_FROM: u32 = 0x40;
const STUB_AT: u32 = 0x100;
const PACKER_DATA_AT: u32 = 0x400;
const ORIGINAL_ENTRY_JUMP_AT: u32 = STUB_AT + 0x27a;
const ORIGINAL_ENTRY_POINT: u32 = 0x1234;
const STUB: [u8; 17] = [
    0x9c, 0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xb8, 0x07, 0x00, 0x00, 0x00, 0x2b, 0xe8, 0x8d,
    0xb5,
];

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

fn jump(from: u32, to: u32) -> [u8; 5] {
    let [a, b, c, d] = word(to.wrapping_sub(from.saturating_add(5)));
    [0xe9, a, b, c, d]
}

fn nspack_packed(stream: &[u8], properties: u8, shape: u8) -> Vec<u8> {
    let unpacked_length = u32::from(shape >> 4)
        .saturating_add(1)
        .saturating_mul(0x1000);
    let through_a_jump = shape & 1 == 1;
    let zero_word = shape & 2 == 2;
    let first_has_bytes = shape & 4 == 4;
    let cut = u32::from((shape >> 3) & 1);
    let stream_length = u32::try_from(stream.len()).unwrap_or(u32::MAX);
    let skipped = if zero_word { 4 } else { 0 };
    let source_end = stream_length.saturating_add(13).saturating_sub(cut);
    let second_raw = PACKER_DATA_AT
        .saturating_add(skipped)
        .saturating_add(source_end | 0xff)
        .saturating_add(1)
        .next_multiple_of(0x200);
    let second_raw_at = if first_has_bytes {
        HEADERS_BYTES.saturating_add(0x200)
    } else {
        HEADERS_BYTES
    };
    let second_at = FIRST_AT.saturating_add(unpacked_length);
    let entry_from = if through_a_jump { JUMP_FROM } else { STUB_AT };
    let first = if first_has_bytes {
        [FIRST_AT, unpacked_length, HEADERS_BYTES, 0x200]
    } else {
        [FIRST_AT, unpacked_length, 0, 0]
    };
    let length = usize::try_from(second_raw_at.saturating_add(second_raw)).unwrap_or(0);
    let mut file = headers(
        second_at.saturating_add(entry_from),
        &[first, [second_at, SECOND_MEMORY, second_raw_at, second_raw]],
        length,
    );
    let section = usize::try_from(second_raw_at).unwrap_or(0);
    let at = |offset: u32| section.saturating_add(usize::try_from(offset).unwrap_or(0));
    let stub_address = second_at.saturating_add(STUB_AT);
    put(&mut file, at(STUB_AT), &STUB);
    put(
        &mut file,
        at(STUB_AT).saturating_add(STUB.len()),
        &word(0x54u32.wrapping_sub(STUB_AT.saturating_sub(DISTANCE_WORD_AT))),
    );
    put(
        &mut file,
        at(ORIGINAL_ENTRY_JUMP_AT),
        &jump(
            second_at.saturating_add(ORIGINAL_ENTRY_JUMP_AT),
            ORIGINAL_ENTRY_POINT,
        ),
    );
    put(
        &mut file,
        at(DISTANCE_WORD_AT),
        &word(PACKER_DATA_AT.saturating_sub(STUB_AT)),
    );
    let data_at = at(PACKER_DATA_AT).saturating_add(usize::try_from(skipped).unwrap_or(0));
    put(&mut file, data_at, &[properties]);
    put(&mut file, data_at.saturating_add(5), &word(source_end));
    put(&mut file, data_at.saturating_add(9), &word(unpacked_length));
    put(&mut file, data_at.saturating_add(13), stream);
    if through_a_jump {
        put(
            &mut file,
            at(JUMP_FROM),
            &jump(second_at.saturating_add(JUMP_FROM), stub_address),
        );
    }
    file
}

fn wrapped(stream: &[u8], properties: u8, shape: u8) -> Vec<u8> {
    let stream = stream
        .get(..LONGEST_STREAM.min(stream.len()))
        .unwrap_or(stream);
    nspack_packed(stream, properties, shape)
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
    let [flags, file_steps, scan_steps, properties, shape] = *chosen;
    let object = if flags & 1 == 1 {
        wrapped(object, properties, shape)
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
