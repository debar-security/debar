#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::partition_tables::{
    AppleRange, GuidDisk, SECTOR, STATUS_AT, apple_disk, boot_record, disk_holding, slot, write_at,
};
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, FoundAtAnOffset, Hosts, Image, ImageBuilder, Indicator, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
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
const SETTINGS_BYTES: usize = 5;
const BODY: &[u8] = b"BODY of a partition\n";
const BOOT_RECORD_MARK: &[u8] = b"\x55\xaa";
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";
const BZIP2_MAGIC: &[u8] = b"BZh";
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
            found_at_an_offset: (kind == ObjectKind::MasterBootRecord)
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
            prefix_length: 1028,
            recognition_group: Some(RECOGNITION),
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(MagicTable::Files, 0, GZIP_MAGIC, ObjectKind::Gzip);
        builder.add_type_magic(MagicTable::Files, 0, BZIP2_MAGIC, ObjectKind::Bzip2);
        for (offset, mark, kind) in [
            (510, BOOT_RECORD_MARK, ObjectKind::MasterBootRecord),
            (512, b"EFI PART", ObjectKind::GuidPartitionTable),
            (512, b"PM\0\0", ObjectKind::ApplePartitionMap),
            (1024, b"H+\0\x04", ObjectKind::HfsPlusPartition),
        ] {
            builder.add_type_magic(MagicTable::Files, offset, mark, kind);
        }
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::Gzip,
            ObjectKind::Bzip2,
            ObjectKind::HfsPlusPartition,
            ObjectKind::AnyPartition,
            ObjectKind::MasterBootRecord,
            ObjectKind::GuidPartitionTable,
            ObjectKind::ApplePartitionMap,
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
                placement: Placement::FromStart {
                    distance: 510,
                    shift: 0,
                },
                report_rank: 0,
                pattern: &exact(BOOT_RECORD_MARK),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::MasterBootRecord,
                    required: None,
                }),
            })
            .unwrap();
        builder.finish().unwrap()
    })
}

fn guid_disk(sector_size: usize) -> Vec<u8> {
    let first: u64 = if sector_size == SECTOR { 34 } else { 6 };
    let last = first.saturating_add(1);
    let at = |sector: u64| usize::try_from(sector).unwrap_or(usize::MAX);
    GuidDisk::of(
        sector_size,
        at(first).saturating_mul(2).saturating_add(8),
        &[
            (first, last),
            (last.saturating_add(2), last.saturating_add(3)),
        ],
    )
    .written(&[(at(first), BODY), (at(last).saturating_add(2), BODY)])
}

fn one_disk_of_every_table() -> Vec<u8> {
    let mut disk = guid_disk(4096);
    let map = apple_disk(
        512,
        8,
        &[AppleRange {
            name: b"one",
            holds: b"Apple_HFS",
            first: 40,
            blocks: 2,
        }],
        &[],
    );
    let map = map.get(..3 * SECTOR).unwrap_or_default();
    write_at(&mut disk, 0, map);
    let record = boot_record(b"", &[slot(0x83, 24, 2), slot(0x05, 32, 4)]);
    write_at(
        &mut disk,
        STATUS_AT,
        record.get(STATUS_AT..).unwrap_or_default(),
    );
    disk
}

fn disks() -> &'static [Vec<u8>] {
    static DISKS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    DISKS.get_or_init(|| {
        let first_link = boot_record(b"", &[slot(0x83, 1, 2), slot(0x05, 5, 4)]);
        let second_link = boot_record(b"", &[slot(0x83, 1, 2)]);
        let listing = |extended_as| {
            boot_record(
                b"boot code",
                &[
                    slot(0x07, 2, 2),
                    slot(extended_as, 6, 12),
                    slot(0x83, 20, 3),
                ],
            )
        };
        let chained = |extended_as| {
            disk_holding(
                24,
                &[
                    (0, &listing(extended_as)),
                    (2, BODY),
                    (6, &first_link),
                    (7, BODY),
                    (11, &second_link),
                    (12, BODY),
                    (20, BODY),
                ],
            )
        };
        let apple = |block_size, first| {
            let range = |first, blocks| AppleRange {
                name: b"one",
                holds: b"Apple_HFS",
                first,
                blocks,
            };
            apple_disk(
                block_size,
                32,
                &[range(first, 2), range(first.saturating_add(2), 1)],
                &[(16, BODY), (24, BODY)],
            )
        };
        vec![
            chained(0x05),
            chained(0x0f),
            guid_disk(SECTOR),
            guid_disk(4096),
            one_disk_of_every_table(),
            apple(512, 16),
            apple(2048, 4),
        ]
    })
}

fn written_over(chosen: u8, mut patches: &[u8]) -> Vec<u8> {
    let whole = disks();
    let mut disk = usize::from(chosen)
        .checked_rem(whole.len())
        .and_then(|index| whole.get(index))
        .cloned()
        .unwrap_or_default();
    while let Some(([first, second, length], rest)) = patches.split_first_chunk() {
        let at = usize::from(u16::from_be_bytes([*first, *second]));
        let (patch, rest) = rest.split_at(rest.len().min(usize::from(*length)));
        for (byte, written) in disk.iter_mut().skip(at).zip(patch) {
            *byte = *written;
        }
        patches = rest;
    }
    disk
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
    let [flags, file_steps, scan_steps, files, disk] = *chosen;
    let object = if flags & 1 == 1 {
        written_over(disk, object)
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
