#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, NotScannedRecords,
    ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
};
#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const HELP_FILE_MAGIC: &[u8] = b"ITSF";
const GENERIC: SignatureGroup = SignatureGroup(0);
const ENTRY_BYTES: usize = 5;
const MOST_ENTRIES: usize = 24;
const TABLE_ENTRY_BYTES: usize = 2;
const CHUNK_BYTES: usize = 4096;
const FILE_HEADER_BYTES: usize = 96;
const DIRECTORY_HEADER_BYTES: usize = 84;
const CONTROL_DATA: &[u8] = b"::DataSpace/Storage/MSCompressed/ControlData";
const SECTION_LENGTH: &[u8] = b"::DataSpace/Storage/MSCompressed/SpanInfo";
const RESET_TABLE: &[u8] = b"::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
const CONTENT: &[u8] = b"::DataSpace/Storage/MSCompressed/Content";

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
        builder.set_typing(TypingRules {
            prefix_length: 1024,
            recognition_group: None,
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(
            MagicTable::Files,
            0,
            HELP_FILE_MAGIC,
            ObjectKind::MicrosoftHelp,
        );
        for kind in [
            ObjectKind::Text,
            ObjectKind::BinaryData,
            ObjectKind::MicrosoftHelp,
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
        builder.finish().unwrap()
    })
}

fn numbers(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|number| number.to_le_bytes())
        .collect()
}

#[expect(clippy::unwrap_used)]
fn long(number: usize) -> [u8; 8] {
    u64::try_from(number).unwrap().to_le_bytes()
}

fn in_sevens(number: u32) -> [u8; 3] {
    let [seven, ..] = number.to_le_bytes();
    let [fourteen, ..] = (number >> 7).to_le_bytes();
    let [twenty_one, ..] = (number >> 14).to_le_bytes();
    [twenty_one | 0x80, fourteen | 0x80, seven & 0x7f]
}

#[expect(clippy::unwrap_used)]
fn listed(name: &[u8], section: u8, offset: usize, length: usize) -> Vec<u8> {
    let mut entry = vec![u8::try_from(name.len()).unwrap()];
    entry.extend_from_slice(name);
    entry.push(section & 3);
    entry.extend(in_sevens(u32::try_from(offset).unwrap_or(u32::MAX)));
    entry.extend(in_sevens(u32::try_from(length).unwrap_or(u32::MAX)));
    entry
}

struct Stored {
    bytes: Vec<u8>,
    length_at: usize,
    table_at: usize,
    content_at: usize,
}

#[expect(clippy::unwrap_used)]
fn the_stored_section(interval: u8, window: u8, table: &[u8], content: &[u8]) -> Stored {
    let (table, _) = table.as_chunks::<TABLE_ENTRY_BYTES>();
    let decoded = table.len().saturating_mul(32_768);
    let mut bytes = numbers(&[6]);
    bytes.extend_from_slice(b"LZXC");
    bytes.extend(numbers(&[
        2,
        u32::from(interval % 5),
        1u32.wrapping_shl(u32::from(window % 8)),
        1,
        0,
    ]));
    let length_at = bytes.len();
    bytes.extend_from_slice(&long(decoded));
    let table_at = bytes.len();
    bytes.extend(numbers(&[2, u32::try_from(table.len()).unwrap(), 8, 40]));
    bytes.extend_from_slice(&long(decoded));
    bytes.extend_from_slice(&long(content.len()));
    bytes.extend_from_slice(&long(32_768));
    for start in table {
        bytes.extend_from_slice(&long(usize::from(u16::from_be_bytes(*start))));
    }
    let content_at = bytes.len();
    bytes.extend_from_slice(content);
    Stored {
        bytes,
        length_at,
        table_at,
        content_at,
    }
}

#[expect(clippy::unwrap_used)]
fn listing(entries: &[u8], stored: &Stored) -> Vec<u8> {
    let (entries, _) = entries.as_chunks::<ENTRY_BYTES>();
    let mut directory: Vec<Vec<u8>> = entries
        .iter()
        .zip(b'a'..)
        .map(|([section, high, low, more, less], name)| {
            listed(
                &[b'/', name],
                *section,
                usize::from(u16::from_be_bytes([*high, *low])).saturating_mul(16),
                usize::from(u16::from_be_bytes([*more, *less])).saturating_mul(4),
            )
        })
        .collect();
    directory.extend(
        [
            (CONTROL_DATA, 0, stored.length_at),
            (SECTION_LENGTH, stored.length_at, stored.table_at),
            (RESET_TABLE, stored.table_at, stored.content_at),
            (CONTENT, stored.content_at, stored.bytes.len()),
        ]
        .map(|(name, start, end)| listed(name, 0, start, end.saturating_sub(start))),
    );
    let count = u16::try_from(directory.len()).unwrap();
    let directory = directory.concat();
    let free = CHUNK_BYTES.saturating_sub(directory.len().saturating_add(20));
    let mut chunk = b"PMGL".to_vec();
    chunk.extend(numbers(&[
        u32::try_from(free).unwrap(),
        0,
        u32::MAX,
        u32::MAX,
    ]));
    chunk.extend(directory);
    chunk.resize(CHUNK_BYTES.saturating_sub(2), 0);
    chunk.extend_from_slice(&count.to_le_bytes());
    chunk
}

fn wrapped(contents: &[u8]) -> Vec<u8> {
    let Some(([entries, frames, interval, window], rest)) = contents.split_first_chunk::<4>()
    else {
        return HELP_FILE_MAGIC.to_vec();
    };
    let entries = usize::from(*entries).checked_rem(MOST_ENTRIES).unwrap_or(0);
    let (entries, rest) = rest.split_at(entries.saturating_mul(ENTRY_BYTES).min(rest.len()));
    let frames = usize::from(*frames % 32);
    let (table, content) = rest.split_at(frames.saturating_mul(TABLE_ENTRY_BYTES).min(rest.len()));
    let stored = the_stored_section(*interval, *window, table, content);
    let chunk = listing(entries, &stored);

    let whole_directory = DIRECTORY_HEADER_BYTES.saturating_add(CHUNK_BYTES);
    let directory_at = FILE_HEADER_BYTES.saturating_add(24);
    let mut file = HELP_FILE_MAGIC.to_vec();
    file.extend(numbers(&[3, 96, 1, 0, 0x409]));
    file.extend_from_slice(&[0; 32]);
    for number in [
        FILE_HEADER_BYTES,
        24,
        directory_at,
        whole_directory,
        directory_at.saturating_add(whole_directory),
    ] {
        file.extend_from_slice(&long(number));
    }
    file.extend(numbers(&[0x1fe, 0, 0, 0, 0, 0]));
    file.extend_from_slice(b"ITSP");
    file.extend(numbers(&[
        1,
        84,
        10,
        4096,
        2,
        1,
        u32::MAX,
        0,
        0,
        u32::MAX,
        1,
        0x409,
    ]));
    file.extend(numbers(&[0, 0, 0, 0, 84, u32::MAX, u32::MAX, u32::MAX]));
    file.extend(chunk);
    file.extend(stored.bytes);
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
    let [flags, file_steps, scan_steps, files] = *chosen;
    let object = if flags & 1 == 1 {
        wrapped(object)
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
        not_scanned: if flags & 64 == 64 {
            NotScannedRecords::Kept
        } else {
            NotScannedRecords::Dropped
        },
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
