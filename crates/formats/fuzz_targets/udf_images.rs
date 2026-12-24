#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, FoundAtAnOffset, FoundBy, Hosts, Image, ImageBuilder, Indicator,
    KindDescription, MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding,
    TypingRules,
};
use debar_scan::{
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, ObjectObserver,
    ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";
const BZIP2_MAGIC: &[u8] = b"BZh";
const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MARK: &[u8] = b"\0BEA01";
const MARK_AT: usize = 32_768;
const RECOGNITION_BYTES: usize = 2048;
const SECTOR: usize = 512;
const SEQUENCE_SECTOR: usize = 76;
const PARTITION_SECTOR: usize = 80;
const TAG_BYTES: usize = 16;
const LAST_DESCRIPTOR_OF_A_FILE: u16 = 266;
const FIRST_DESCRIPTOR_OF_A_FILE: u16 = 256;
const LAST_DESCRIPTOR_OF_A_VOLUME: u16 = 9;
const PRIMARY_VOLUME: u16 = 1;
const ANCHOR: u16 = 2;
const PARTITION: u16 = 5;
const LOGICAL_VOLUME: u16 = 6;
const TERMINATING: u16 = 8;
const FILE_SET: u16 = 256;
const POLYNOMIAL: u16 = 0x1021;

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
                always_replaces: kind == ObjectKind::Udf,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: (kind == ObjectKind::Udf)
                .then_some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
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
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::Gzip,
            ObjectKind::Bzip2,
            ObjectKind::Udf,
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
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(MARK),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::Udf,
                    required: None,
                }),
            })
            .unwrap();
        builder.finish().unwrap()
    })
}

fn wrapped(blocks: &[u8], partition_kind: u8) -> Vec<u8> {
    let mut image = vec![0; SEQUENCE_SECTOR.saturating_mul(SECTOR)];
    for (nth, name) in [b"\0BEA01\x01", b"\0NSR02\x01", b"\0TEA01\x01"]
        .iter()
        .enumerate()
    {
        put(
            &mut image,
            MARK_AT.saturating_add(nth.saturating_mul(RECOGNITION_BYTES)),
            *name,
        );
    }
    let (map, reference) = partition_maps(partition_kind);
    let partition_blocks = blocks.len().div_ceil(SECTOR).saturating_add(1);
    image.extend(descriptor(PRIMARY_VOLUME, &[]));
    image.extend(descriptor(
        LOGICAL_VOLUME,
        &[
            (212, &low_32(SECTOR)),
            (248, &long(SECTOR, 0, reference)),
            (264, &low_32(map.len())),
            (268, &low_32(usize::from(reference).saturating_add(1))),
            (440, &map),
        ],
    ));
    image.extend(descriptor(
        PARTITION,
        &[
            (20, &[1]),
            (24, b"\0+NSR02"),
            (184, &low_32(1)),
            (188, &low_32(PARTITION_SECTOR)),
            (192, &low_32(partition_blocks)),
        ],
    ));
    image.extend(descriptor(TERMINATING, &[]));
    image.extend(descriptor(FILE_SET, &[(400, &long(SECTOR, 1, reference))]));
    image.extend_from_slice(blocks);
    image.resize(image.len().next_multiple_of(SECTOR), 0);
    let sequence = [low_32(SECTOR.saturating_mul(4)), low_32(SEQUENCE_SECTOR)].concat();
    let lies_at = low_32(image.len().div_ceil(SECTOR));
    image.extend(descriptor(
        ANCHOR,
        &[(12, &lies_at), (16, &sequence), (24, &sequence)],
    ));
    image
}

fn partition_maps(kind: u8) -> (Vec<u8>, u16) {
    let physical = [1, 6, 1, 0, 0, 0];
    let named = |name: &[u8], rest: &[u8]| {
        let mut map = vec![0; 64];
        put(&mut map, 0, &[2, 64]);
        put(&mut map, 5, name);
        put(&mut map, 36, &[1]);
        put(&mut map, 40, rest);
        map
    };
    match kind % 4 {
        0 => (physical.to_vec(), 0),
        1 => (
            [&physical, named(b"*UDF Virtual Partition", &[]).as_slice()].concat(),
            1,
        ),
        2 => (
            named(
                b"*UDF Sparable Partition",
                &[
                    &[8, 0, 1, 0],
                    low_32(SECTOR).as_slice(),
                    &low_32(PARTITION_SECTOR.saturating_add(2)),
                ]
                .concat(),
            ),
            0,
        ),
        _ => (
            [
                &physical,
                named(
                    b"*UDF Metadata Partition",
                    &[low_32(1), low_32(2), [0xff; 4]].concat(),
                )
                .as_slice(),
            ]
            .concat(),
            1,
        ),
    }
}

fn low_32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes()
}

fn long(length: usize, block: usize, partition: u16) -> Vec<u8> {
    [
        low_32(length).as_slice(),
        &low_32(block),
        &partition.to_le_bytes(),
        &[0; 6],
    ]
    .concat()
}

fn descriptor(identifier: u16, fields: &[(usize, &[u8])]) -> Vec<u8> {
    let mut stored = vec![0; SECTOR];
    put(&mut stored, 0, &identifier.to_le_bytes());
    put(&mut stored, 10, &[0xf0, 1]);
    for (at, field) in fields {
        put(&mut stored, *at, field);
    }
    stored
}

fn field_16(stored: &[u8], at: usize) -> u16 {
    stored
        .get(at..at.saturating_add(2))
        .and_then(|field| field.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

fn seal_the_descriptors(image: &mut [u8]) {
    for sector in image.chunks_mut(SECTOR) {
        let mut rest = sector;
        loop {
            let identifier = field_16(rest, 0);
            let is_one = matches!(
                identifier,
                1..=LAST_DESCRIPTOR_OF_A_VOLUME
                    | FIRST_DESCRIPTOR_OF_A_FILE..=LAST_DESCRIPTOR_OF_A_FILE
            );
            let end = TAG_BYTES.saturating_add(usize::from(field_16(rest, 10)));
            if !is_one || rest.len() < end {
                break;
            }
            let (stored, after) = rest.split_at_mut(end);
            seal(stored);
            let padding = end.next_multiple_of(4).saturating_sub(end);
            rest = after.get_mut(padding..).unwrap_or_default();
        }
    }
}

fn seal(stored: &mut [u8]) {
    let content = stored.get(TAG_BYTES..).unwrap_or_default();
    let check = content.iter().fold(0u16, |check, byte| {
        (0..8).fold(check ^ (u16::from(*byte) << 8), |check, _| {
            let shifted = check << 1;
            if check & 0x8000 == 0 {
                shifted
            } else {
                shifted ^ POLYNOMIAL
            }
        })
    });
    put(stored, 8, &check.to_le_bytes());
    put(stored, 4, &[0]);
    let sum = stored
        .iter()
        .take(TAG_BYTES)
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    put(stored, 4, &[sum]);
}

#[expect(clippy::expect_used)]
fn put(stored: &mut [u8], at: usize, field: &[u8]) {
    stored
        .get_mut(at..at.saturating_add(field.len()))
        .expect("the field lies within the bytes")
        .copy_from_slice(field);
}

struct Bounds {
    deepest_level: u32,
    required: Count,
    extra: Count,
}

struct Count {
    most: u64,
    finished: u64,
}

impl Count {
    const fn allowing(most: u64) -> Self {
        Self { most, finished: 0 }
    }

    fn one_more_finished(&mut self, content: &str) {
        self.finished = self.finished.saturating_add(1);
        assert!(
            self.finished <= self.most,
            "{} {content} objects finished where {} are allowed",
            self.finished,
            self.most
        );
    }
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        match object.found_by {
            FoundBy::TheReference => self.required.one_more_finished("required"),
            FoundBy::DebarAlone => self.extra.one_more_finished("extra"),
        }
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
    let mut object = if flags & 1 == 1 {
        wrapped(object, files >> 6)
    } else {
        object.to_vec()
    };
    if flags & 0x40 == 0 {
        seal_the_descriptors(&mut object);
    }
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
        required: Count::allowing(most_files),
        extra: Count::allowing(limits.extra_content.most_files),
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
