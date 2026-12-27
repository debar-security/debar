#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::{ObjectsWithinTheLimits, seen_alike_however_many_produced_bytes_are_held};
use debar_image::{
    ByteSet, Category, EngineAlert, EngineFeature, Image, ImageBuilder, Indicator, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    DeepestLevel, ExtraContentLimits, Facts, FormatModules, Limits, Matching, ScanSettings,
    ScanTime, Verdict, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 48 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 64 * 1024;
const SCAN_SIZE_STEP: u64 = 256 * 1024;
const SETTINGS_BYTES: usize = 5;
const WINDOWS_MAGIC: &[u8] = b"MZ";
const MARKER: &[u8] = b"DEBARYCMARKER";
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const IMAGE_BASE: u32 = 0x0040_0000;
const TEXT_ADDRESS: u32 = 0x1000;
const TEXT_AT: u32 = 0x400;
const TEXT_BYTES: u32 = 0x200;
const PACKER_ADDRESS: u32 = 0x3000;
const PACKER_AT: u32 = 0x600;
const PACKER_ROOM: u32 = 0x2000;
const ENTRY_OFFSET: u32 = 0x60;
const WINDOW_BYTES: usize = 0x30;
const LEAST_FIRST_LAYER: u32 = 0x801;
const FIRST_LAYER_STEP: u32 = 8;
const STUB_ADDRESS: u32 = 0x0040_218c;
const LONGEST_BODY: usize = 0x4000;
const DECODER_STEP: u64 = 1024;
const FAR_PLACED: u8 = 0x40;
const FAR_TEXT_BYTES: u32 = 0x3000;
const FAR_PLACES: u32 = 24;
const FIRST_LAYER_AT: u32 = 0xc6;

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
                pattern: &exact(MARKER),
                outcome: PatternOutcome::Detection {
                    name: "Test.Marker",
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
        builder
            .name_engine_alert(
                EngineAlert::UnpackingReadsPastTheFile,
                "Test.PastTheFile",
                Indicator::PotentiallyUnwanted,
            )
            .unwrap();
        builder.finish().unwrap()
    })
}

fn holds_the_marker(bytes: &[u8]) -> bool {
    bytes.windows(MARKER.len()).any(|window| window == MARKER)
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

type Fields = &'static [(usize, &'static [u8])];

fn stub(form: u8, first_layer: u32, first: &[u8]) -> (Vec<u8>, usize) {
    let mut entry = vec![0x90u8; 0x76];
    let first_layer_word = word(first_layer);
    let (fields, first_at, marker_at, region_at): (Fields, usize, usize, usize) = match form % 3 {
        0 => (
            &[
                (
                    0,
                    &[
                        0x55, 0x8b, 0xec, 0x53, 0x56, 0x57, 0x60, 0xe8, 0, 0, 0, 0, 0x5d, 0x81,
                        0xed,
                    ],
                ),
                (
                    0x26,
                    &[
                        0x8d, 0x3a, 0x8b, 0xf7, 0x33, 0xc0, 0xeb, 0x04, 0x90, 0xeb, 0x01, 0xc2,
                        0xac,
                    ],
                ),
                (0x13, &[0xb9]),
                (0x18, &[0x81, 0xe9]),
                (0x1a, &[0, 0, 0, 0]),
                (0x1e, &[0x8b, 0xd5, 0x81, 0xc2]),
            ],
            0x33,
            0x63,
            0xc6,
        ),
        1 => (
            &[
                (0, &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x40, 0x53, 0x56, 0x57]),
                (0x17, &[0xe8, 0, 0, 0, 0, 0x5d, 0x81, 0xed]),
                (0x23, &[0xb9]),
                (0x28, &[0x81, 0xe9]),
                (0x2a, &[0, 0, 0, 0]),
            ],
            0x43,
            0x73,
            0xd6,
        ),
        _ => (
            &[
                (0, &[0x60, 0xe8, 0, 0, 0, 0, 0x5d, 0x81, 0xed]),
                (0x0d, &[0xb9]),
                (0x12, &[0x8d, 0xbd]),
                (0x18, &[0x8b, 0xf7, 0xac]),
            ],
            0x1b,
            0x4b,
            0xae,
        ),
    };
    for (at, bytes) in fields {
        put(&mut entry, *at, bytes);
    }
    let (subtracted_at, added_at, count_at, added) = match form % 3 {
        0 => (0x0f, 0x22, 0x14, 0x5a),
        1 => (0x1f, 0x32, 0x24, 0x5a),
        _ => (0x09, 0x14, 0x0e, 0x48),
    };
    put(&mut entry, subtracted_at, &word(STUB_ADDRESS));
    put(
        &mut entry,
        added_at,
        &word(STUB_ADDRESS.wrapping_add(added)),
    );
    put(&mut entry, count_at, &first_layer_word);
    put(&mut entry, first_at, first);
    put(&mut entry, marker_at, &[0xaa, 0xe2, 0xcc]);
    (entry, region_at)
}

fn yc_packed(body: &[u8], shape: u8) -> Vec<u8> {
    let first_layer =
        LEAST_FIRST_LAYER.saturating_add(u32::from(shape >> 2).saturating_mul(FIRST_LAYER_STEP));
    let first = body.get(..WINDOW_BYTES.min(body.len())).unwrap_or_default();
    let rest = body.get(first.len()..).unwrap_or_default();
    let (entry, region_at) = stub(shape & 3, first_layer, first);
    let first_layer_bytes = usize::try_from(first_layer).unwrap_or(usize::MAX);
    let region = rest
        .get(..first_layer_bytes.min(rest.len()))
        .unwrap_or_default();
    let text = rest.get(region.len()..).unwrap_or_default();
    let packer_bytes = u32::try_from(
        region_at
            .saturating_add(first_layer_bytes)
            .max(0xa13)
            .next_multiple_of(0x200),
    )
    .unwrap_or(u32::MAX);
    let mut file = headers(
        PACKER_ADDRESS.saturating_add(ENTRY_OFFSET),
        &[
            [TEXT_ADDRESS, 0x1000, TEXT_AT, TEXT_BYTES],
            [PACKER_ADDRESS, PACKER_ROOM, PACKER_AT, packer_bytes],
        ],
        file_offset(PACKER_AT.saturating_add(packer_bytes)),
    );
    put(
        &mut file,
        file_offset(TEXT_AT),
        text.get(..text.len().min(0x200)).unwrap_or_default(),
    );
    let packer_at = file_offset(PACKER_AT);
    put(
        &mut file,
        packer_at.saturating_add(file_offset(ENTRY_OFFSET)),
        &entry,
    );
    put(&mut file, packer_at.saturating_add(region_at), region);
    file
}

struct FarPlaced {
    file: Vec<u8>,
    runs_past_the_last_position: bool,
}

fn far_placed(body: &[u8], shape: u8) -> FarPlaced {
    let first_layer =
        LEAST_FIRST_LAYER.saturating_add(u32::from(shape >> 2).saturating_mul(FIRST_LAYER_STEP));
    let sectors = body.first().map_or(0, |byte| u32::from(*byte) % FAR_PLACES);
    let place = 0u32.wrapping_sub(sectors.saturating_add(1).saturating_mul(0x200));
    let first = body
        .get(1..body.len().min(WINDOW_BYTES))
        .unwrap_or_default();
    let (entry, _) = stub(shape & 3, first_layer, first);
    let mut file = headers(
        TEXT_ADDRESS.saturating_add(ENTRY_OFFSET),
        &[
            [TEXT_ADDRESS, FAR_TEXT_BYTES, TEXT_AT, FAR_TEXT_BYTES],
            [TEXT_ADDRESS, 0x1000, place, 0],
        ],
        file_offset(TEXT_AT.saturating_add(FAR_TEXT_BYTES)),
    );
    put(
        &mut file,
        file_offset(TEXT_AT.saturating_add(ENTRY_OFFSET)),
        &entry,
    );
    let packer_at = match shape % 4 % 3 {
        0 => place,
        1 => place.wrapping_add(0x10),
        _ => place.wrapping_sub(0x18),
    };
    FarPlaced {
        file,
        runs_past_the_last_position: packer_at
            .checked_add(FIRST_LAYER_AT)
            .is_some_and(|starts_at| starts_at.checked_add(first_layer).is_none()),
    }
}

fn reported_as_running_past(image: &Image<'_>, file: &[u8]) -> bool {
    let limits = Limits::default();
    let report = scan_with_modules(
        image,
        &file,
        &ScanSettings {
            limits,
            ..ScanSettings::default()
        },
        FormatModules::built_in(),
        &mut ObjectsWithinTheLimits::of(&limits),
    );
    report.verdict == Verdict::PotentiallyUnwanted
}

fn wrapped(body: &[u8], shape: u8) -> Vec<u8> {
    let body = body.get(..LONGEST_BODY.min(body.len())).unwrap_or(body);
    yc_packed(body, shape)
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
    let far = (flags & FAR_PLACED != 0).then(|| far_placed(object, shape));
    let object = if let Some(far) = &far {
        far.file.clone()
    } else if flags & 1 == 1 {
        wrapped(object, shape)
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
        extra_content: ExtraContentLimits {
            most_files,
            ..ExtraContentLimits::default()
        },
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
    if let Some(far) = &far
        && !holds_the_marker(&far.file)
    {
        assert_eq!(
            reported_as_running_past(&image, &far.file),
            far.runs_past_the_last_position
        );
    }
    let mut bounds = ObjectsWithinTheLimits::of(&limits);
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
