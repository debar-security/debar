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
const TEXT_ADDRESS: u32 = 0x1000;
const TEXT_AT: u32 = 0x400;
const TEXT_BYTES: u32 = 0x200;
const DATA_ADDRESS: u32 = 0x2000;
const DATA_ROOM: u32 = 0x1_0000;
const LONGEST_STREAM: usize = 0x4000;
const PACKER_ADDRESS: u32 = 0x1_2000;
const PACKER_ROOM: u32 = 0x1000;
const PACKER_BYTES: u32 = 0x400;
const ENTRY_HEAD: [u8; 7] = [0x53, 0x55, 0x8b, 0xe8, 0x33, 0xdb, 0xeb];
const ENTRY_TAIL_AT: usize = 0x68;
const ENTRY_TAIL: [u8; 19] = [
    0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x2d, 0x6d, 0x00, 0x00, 0x00, 0x50, 0x60, 0x33, 0xc9, 0x50,
    0x58, 0x50, 0x50,
];
const STORED_ENTRY_POINT_AT: usize = 0x295;
const FIRST_RECORD_AT: usize = 0x2a1;
const RECORD_BYTES: usize = 17;
const ORIGINAL_ENTRY_POINT: u32 = 0x1010;
const DECODER_STEP: u64 = 1024;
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
            EngineFeature::UnpackMew,
            EngineFeature::UnpackPetite,
            EngineFeature::UnpackPespin,
            EngineFeature::UnpackYc,
            EngineFeature::UnpackAspack,
            EngineFeature::UnpackWwpack,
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
                pattern: &exact(b"DEBARWWPACKMARKER"),
                outcome: PatternOutcome::Detection {
                    name: "Test.Marker",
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

fn file_offset(offset: u32) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

fn headers(entry_point: u32, sections: &[[u32; 4]], length: usize) -> Vec<u8> {
    let mut file = vec![0u8; length];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x0c, b"PE\0\0");
    put(&mut file, 0x10, &0x14cu16.to_le_bytes());
    put(
        &mut file,
        0x12,
        &u16::try_from(sections.len()).unwrap_or(0).to_le_bytes(),
    );
    put(&mut file, 0x20, &0xe0u16.to_le_bytes());
    let optional: usize = 0x24;
    put(&mut file, optional, &0x10bu16.to_le_bytes());
    for (offset, value) in [
        (16usize, entry_point),
        (24, 0x0c),
        (28, IMAGE_BASE),
        (32, 0x1000),
        (36, 0x200u32),
        (60, 0x200),
        (92, 16),
    ] {
        put(&mut file, optional.saturating_add(offset), &word(value));
    }
    for (index, [address, room, raw_at, raw_size]) in sections.iter().enumerate() {
        let entry = 0x104usize.saturating_add(index.saturating_mul(40));
        put(&mut file, entry.saturating_add(8), &word(*room));
        put(&mut file, entry.saturating_add(12), &word(*address));
        put(&mut file, entry.saturating_add(16), &word(*raw_size));
        put(&mut file, entry.saturating_add(20), &word(*raw_at));
    }
    file
}

fn packer(stream_bytes: u32, shape: u8) -> Vec<u8> {
    let records = usize::from(shape & 3).saturating_add(1);
    let mut packer_bytes = vec![0u8; file_offset(PACKER_BYTES)];
    put(&mut packer_bytes, 0, &ENTRY_HEAD);
    put(&mut packer_bytes, ENTRY_TAIL_AT, &ENTRY_TAIL);
    put(
        &mut packer_bytes,
        STORED_ENTRY_POINT_AT,
        &word(
            ORIGINAL_ENTRY_POINT
                .wrapping_sub(PACKER_ADDRESS)
                .wrapping_sub(0x299),
        ),
    );
    for index in 0..records {
        let mut record = Vec::with_capacity(RECORD_BYTES);
        record.extend_from_slice(&word(PACKER_ADDRESS.wrapping_sub(DATA_ADDRESS)));
        record.extend_from_slice(&word(0));
        record.extend_from_slice(&word(stream_bytes / 4));
        record.extend_from_slice(&word(stream_bytes.wrapping_sub(4)));
        record.push(u8::from(index.saturating_add(1) < records));
        put(
            &mut packer_bytes,
            FIRST_RECORD_AT.saturating_add(index.saturating_mul(RECORD_BYTES)),
            &record,
        );
    }
    packer_bytes
}

fn wwpack_packed(stream: &[u8], shape: u8) -> Vec<u8> {
    let stream = stream
        .get(..LONGEST_STREAM.min(stream.len()))
        .unwrap_or_default();
    let stream_bytes = u32::try_from(stream.len().next_multiple_of(4))
        .unwrap_or(u32::MAX)
        .max(4);
    let data_at = TEXT_AT.saturating_add(TEXT_BYTES);
    let data_bytes = stream_bytes.next_multiple_of(0x200);
    let packer_at = data_at.saturating_add(data_bytes);
    let mut file = headers(
        PACKER_ADDRESS,
        &[
            [TEXT_ADDRESS, 0x1000, TEXT_AT, TEXT_BYTES],
            [DATA_ADDRESS, DATA_ROOM, data_at, data_bytes],
            [PACKER_ADDRESS, PACKER_ROOM, packer_at, PACKER_BYTES],
        ],
        file_offset(packer_at.saturating_add(PACKER_BYTES)),
    );
    put(&mut file, file_offset(TEXT_AT), &[0xcc; 0x200]);
    put(&mut file, file_offset(data_at), stream);
    put(
        &mut file,
        file_offset(packer_at),
        &packer(stream_bytes, shape),
    );
    file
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
    let [flags, file_steps, scan_steps, shape, decoder_steps] = *chosen;
    let object = if flags & 1 == 1 {
        wwpack_packed(object, shape)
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
        largest_decoder_history: DECODER_STEP
            .saturating_mul(u64::from(decoder_steps).saturating_add(1)),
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
