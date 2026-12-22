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
    ScanSettings, ScanTime, UnprovedExtraContent, scan_for_a_comparison_report, scan_with_modules,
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
const HEADERS_BYTES: usize = 0x400;
const ENTRY_CODE_BYTES: usize = 0x200;
const ROOM_STEP: u32 = 0x1000;
const UNPACKED_AT: u32 = 0x1000;
const IMAGE_BASE: u32 = 0x0040_0000;
const DECOMPRESSOR_NAMED_AT: usize = 0x69;
const NAMED_DECOMPRESSORS: [[u8; 13]; 4] = [
    [0; 13],
    [
        0x11, 0xdb, 0x11, 0xc9, 0x01, 0xdb, 0x75, 0x07, 0x8b, 0x1e, 0x83, 0xee, 0xfc,
    ],
    [
        0x83, 0xf0, 0xff, 0x74, 0x78, 0xd1, 0xf8, 0x89, 0xc5, 0xeb, 0x0b, 0x01, 0xdb,
    ],
    [
        0xeb, 0x52, 0x31, 0xc9, 0x83, 0xe8, 0x03, 0x72, 0x11, 0xc1, 0xe0, 0x08, 0x8a,
    ],
];

const LZMA_STUB_CHOSEN: u8 = 0x80;
const LOADS_FROM_THE_ONE_SKEW: u8 = 0x02;
const THE_ONE_SKEW: u32 = 0x15;
const PACKED_DATA_ADDRESS_AT: usize = 2;
const LZMA_OUTPUT_LENGTH_AT: usize = 0x21;
const LZMA_FIXED_PROPERTIES_AT: usize = 0x2f;
const LZMA_FIXED_PROPERTIES_STUB: [u8; 20] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x55, 0x57, 0x56,
];
const LZMA_LATER_STUB: [u8; 19] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x55, 0x57, 0x56, 0x53,
    0x83, 0xec, 0x7c,
];
const LZMA_READ_OUTPUT_LENGTH_AT: usize = 0x2b;
const LZMA_READ_PROPERTIES_AT: usize = 0x41;
const LZMA_READ_STUB_START_AT: usize = 0x39;
const LZMA_READ_STUB_START: [u8; 8] = [0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03];
const LZMA_READ_STUB_END_AT: usize = 0x45;
const LZMA_READ_STUB_END: [u8; 8] = [0x90, 0x90, 0x90, 0x55, 0x57, 0x56, 0x53, 0x83];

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
        builder.set_engine_features(&[EngineFeature::UnpackUpx]);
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

fn wrapped(packed: &[u8], named: u8, room_steps: u8, lzma_choices: u8) -> Vec<u8> {
    let entry_at_in_data = packed.len().next_multiple_of(16);
    let mut data = packed.to_vec();
    data.resize(entry_at_in_data, 0);
    let room = ROOM_STEP.saturating_mul(u32::from(room_steps % LZMA_STUB_CHOSEN).saturating_add(1));
    let packed_at = UNPACKED_AT.saturating_add(room);
    let mut entry_code = vec![0u8; ENTRY_CODE_BYTES];
    put(&mut entry_code, 0, &[0x60, 0xbe]);
    if lzma_choices & LOADS_FROM_THE_ONE_SKEW == LOADS_FROM_THE_ONE_SKEW {
        let address = IMAGE_BASE
            .saturating_add(packed_at)
            .saturating_add(THE_ONE_SKEW);
        put(
            &mut entry_code,
            PACKED_DATA_ADDRESS_AT,
            &address.to_le_bytes(),
        );
    }
    if room_steps >= LZMA_STUB_CHOSEN {
        let shortfall = ROOM_STEP.saturating_mul(u32::from((lzma_choices >> 2) % 8));
        let stub = LzmaStubChoice {
            form: lzma_choices % 3,
            output_length: room.saturating_sub(shortfall),
            properties: u32::from(room_steps % 16)
                | (u32::from((lzma_choices >> 5) % 6) << 8)
                | (u32::from(named % 6) << 16),
        };
        put_lzma_stub(&mut entry_code, &stub);
    } else if let Some(decompressor) = NAMED_DECOMPRESSORS.get(usize::from(named % 4)) {
        put(&mut entry_code, DECOMPRESSOR_NAMED_AT, decompressor);
    }
    data.extend(entry_code);
    let raw = data.len().next_multiple_of(0x200);
    data.resize(raw, 0);
    let raw = u32::try_from(raw).unwrap_or(u32::MAX);
    let packed_room = raw.next_multiple_of(ROOM_STEP);
    let entry_point = packed_at.saturating_add(u32::try_from(entry_at_in_data).unwrap_or(u32::MAX));
    let mut file = vec![0u8; HEADERS_BYTES];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &0x80u32.to_le_bytes());
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x14cu16.to_le_bytes());
    put(&mut file, 0x86, &2u16.to_le_bytes());
    put(&mut file, 0x94, &0xe0u16.to_le_bytes());
    let optional: usize = 0x98;
    put(&mut file, optional, &0x10bu16.to_le_bytes());
    for (at, value) in [
        (16usize, entry_point),
        (28, IMAGE_BASE),
        (32, ROOM_STEP),
        (36, 0x200u32),
        (56, packed_at.saturating_add(packed_room)),
        (60, 0x400),
        (92, 16),
    ] {
        put(&mut file, optional.saturating_add(at), &value.to_le_bytes());
    }
    for (index, (virtual_size, address, raw_size, raw_at)) in [
        (room, UNPACKED_AT, 0u32, 0u32),
        (packed_room, packed_at, raw, 0x400),
    ]
    .into_iter()
    .enumerate()
    {
        let at = optional
            .saturating_add(0xe0)
            .saturating_add(index.saturating_mul(40));
        put(&mut file, at.saturating_add(8), &virtual_size.to_le_bytes());
        put(&mut file, at.saturating_add(12), &address.to_le_bytes());
        put(&mut file, at.saturating_add(16), &raw_size.to_le_bytes());
        put(&mut file, at.saturating_add(20), &raw_at.to_le_bytes());
    }
    file.extend(data);
    file
}

const WIDE_METHODS: [u8; 5] = [2, 5, 8, 14, 3];
const WIDE_FILTERS: [u8; 4] = [0, 0x49, 0x46, 0x26];

fn wide_wrapped(packed_with_a_tail: &[u8], wide_choices: u8, room_steps: u8) -> Vec<u8> {
    let split = packed_with_a_tail.len().saturating_sub(0x40);
    let (packed, tail) = packed_with_a_tail.split_at(split);
    let decoded_length = tail
        .first_chunk::<4>()
        .map_or(0, |bytes| u32::from_le_bytes(*bytes));
    let mut pack_header = [0u8; 32];
    put(&mut pack_header, 0, b"UPX!");
    put(&mut pack_header, 4, &[13, 36]);
    let method = WIDE_METHODS
        .get(
            usize::from(wide_choices >> 1)
                .checked_rem(WIDE_METHODS.len())
                .unwrap_or(0),
        )
        .copied()
        .unwrap_or(2);
    put(&mut pack_header, 6, &[method]);
    put(&mut pack_header, 16, &decoded_length.to_le_bytes());
    let packed_length = u32::try_from(packed.len()).unwrap_or(u32::MAX);
    put(&mut pack_header, 20, &packed_length.to_le_bytes());
    let filter = WIDE_FILTERS
        .get(
            usize::from(wide_choices >> 4)
                .checked_rem(WIDE_FILTERS.len())
                .unwrap_or(0),
        )
        .copied()
        .unwrap_or(0);
    put(
        &mut pack_header,
        28,
        &[filter, tail.get(4).copied().unwrap_or(5)],
    );
    let summed: u32 = pack_header
        .get(4..31)
        .unwrap_or_default()
        .iter()
        .map(|byte| u32::from(*byte))
        .sum();
    put(
        &mut pack_header,
        31,
        &[u8::try_from(summed.checked_rem(251).unwrap_or(0)).unwrap_or(0)],
    );
    let mut data = b"4.24\0".to_vec();
    data.extend(pack_header);
    data.extend_from_slice(packed);
    let entry_at = data.len();
    data.extend([0x53, 0x56, 0x57, 0x55]);
    data.resize(data.len().next_multiple_of(0x200), 0);
    let raw = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let room = ROOM_STEP.saturating_mul(u32::from(room_steps).saturating_add(1));
    let packed_at = UNPACKED_AT.saturating_add(room);
    let packed_room = raw.next_multiple_of(ROOM_STEP);
    let mut file = vec![0u8; HEADERS_BYTES];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &0x80u32.to_le_bytes());
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x8664u16.to_le_bytes());
    put(&mut file, 0x86, &2u16.to_le_bytes());
    put(&mut file, 0x94, &0xf0u16.to_le_bytes());
    let optional: usize = 0x98;
    put(&mut file, optional, &0x20bu16.to_le_bytes());
    let entry_point = packed_at.saturating_add(u32::try_from(entry_at).unwrap_or(u32::MAX));
    for (at, value) in [
        (16usize, entry_point),
        (32, ROOM_STEP),
        (36, 0x200u32),
        (56, packed_at.saturating_add(packed_room)),
        (60, 0x400),
        (108, 16),
    ] {
        put(&mut file, optional.saturating_add(at), &value.to_le_bytes());
    }
    for (index, (virtual_size, address, raw_size, raw_at)) in [
        (room, UNPACKED_AT, 0u32, 0u32),
        (packed_room, packed_at, raw, 0x400),
    ]
    .into_iter()
    .enumerate()
    {
        let at = optional
            .saturating_add(0xf0)
            .saturating_add(index.saturating_mul(40));
        put(&mut file, at.saturating_add(8), &virtual_size.to_le_bytes());
        put(&mut file, at.saturating_add(12), &address.to_le_bytes());
        put(&mut file, at.saturating_add(16), &raw_size.to_le_bytes());
        put(&mut file, at.saturating_add(20), &raw_at.to_le_bytes());
    }
    file.extend(data);
    file
}

struct LzmaStubChoice {
    form: u8,
    output_length: u32,
    properties: u32,
}

fn put_lzma_stub(entry_code: &mut [u8], stub: &LzmaStubChoice) {
    let output_length = stub.output_length.to_le_bytes();
    match stub.form {
        0 => {
            put(entry_code, LZMA_OUTPUT_LENGTH_AT, &output_length);
            put(
                entry_code,
                LZMA_FIXED_PROPERTIES_AT,
                &LZMA_FIXED_PROPERTIES_STUB,
            );
        }
        1 => {
            put(entry_code, LZMA_READ_OUTPUT_LENGTH_AT, &output_length);
            put(
                entry_code,
                LZMA_READ_PROPERTIES_AT,
                &stub.properties.to_le_bytes(),
            );
            put(entry_code, LZMA_READ_STUB_START_AT, &LZMA_READ_STUB_START);
            put(entry_code, LZMA_READ_STUB_END_AT, &LZMA_READ_STUB_END);
        }
        _ => {
            put(entry_code, LZMA_OUTPUT_LENGTH_AT, &output_length);
            put(entry_code, LZMA_FIXED_PROPERTIES_AT, &LZMA_LATER_STUB);
        }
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
    let [
        flags,
        file_steps,
        scan_steps,
        room_steps,
        lzma_choices,
        wide_choices,
    ] = *chosen;
    let object = if wide_choices & 1 == 1 {
        wide_wrapped(object, wide_choices, room_steps)
    } else if flags & 1 == 1 {
        wrapped(object, flags >> 6, room_steps, lzma_choices)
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
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
        most_files: most_files
            .saturating_add(u64::from(limits.deepest_level.level()))
            .saturating_add(1),
        finished: 0,
    };
    let unproved = scan_for_a_comparison_report(
        &image,
        &object.as_slice(),
        &settings,
        UnprovedExtraContent::Scanned,
        &mut bounds,
    );
    drop(unproved);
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
