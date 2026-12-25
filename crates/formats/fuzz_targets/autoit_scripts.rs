#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::collections::VecDeque;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, FoundBy, Image, ImageBuilder, Indicator, KindDescription, MagicTable,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypingRules,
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
const AUTOIT_MARK: &[u8] =
    b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA0";
const SCRIPT_KIND: &[u8] = b">>>AUTOIT SCRIPT<<<";
const DATA_SEED_EA05: u32 = 0x22af;
const DATA_SEED_EA06: u32 = 0x2477;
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
            recognition_group: Some(RECOGNITION),
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(MagicTable::Files, 0, AUTOIT_MARK, ObjectKind::AutoIt);
        for kind in [ObjectKind::Text, ObjectKind::BinaryData, ObjectKind::AutoIt] {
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

fn mersenne_twister(seed: u32, bytes: &[u8]) -> Vec<u8> {
    let mut state = vec![seed];
    let mut last = seed;
    for index in 1..624u32 {
        last = (last ^ (last >> 30))
            .wrapping_mul(0x6c07_8965)
            .wrapping_add(index);
        state.push(last);
    }
    let word = |state: &[u32], at: usize| state.get(at % 624).copied().unwrap_or(0);
    (0usize..)
        .zip(bytes)
        .map(|(at, byte)| {
            let joined = (word(&state, at) & 0x8000_0000)
                | (word(&state, at.saturating_add(1)) & 0x7fff_ffff);
            let made = word(&state, at.saturating_add(397))
                ^ (joined >> 1)
                ^ (joined & 1).wrapping_mul(0x9908_b0df);
            if let Some(kept) = state.get_mut(at % 624) {
                *kept = made;
            }
            let made = made ^ (made >> 11);
            let made = made ^ ((made << 7) & 0x9d2c_5680);
            let made = made ^ ((made << 15) & 0xefc6_0000);
            let [key, ..] = ((made ^ (made >> 18)) >> 1).to_le_bytes();
            byte ^ key
        })
        .collect()
}

fn lagged_generator(seed: u32, bytes: &[u8]) -> Vec<u8> {
    let mut words = VecDeque::new();
    let mut last = seed;
    for _ in 0..17 {
        last = 1u32.wrapping_sub(last.wrapping_mul(0x53a9_b4fb));
        words.push_back(last);
    }
    let mut step = || {
        let second = words.get(10).copied().unwrap_or(0);
        let first = words.pop_front().unwrap_or(0);
        let made = first.rotate_left(9).wrapping_add(second.rotate_left(13));
        words.push_front(made);
        words.rotate_right(1);
        made
    };
    for _ in 0..9 {
        step();
    }
    bytes
        .iter()
        .map(|byte| {
            step();
            let [key, ..] = step().to_be_bytes();
            byte ^ key
        })
        .collect()
}

fn wrapped(contents: &[u8], variant: u8) -> Vec<u8> {
    let unicode = variant & 1 == 1;
    let mut archive = AUTOIT_MARK.to_vec();
    archive.push(if unicode { b'6' } else { b'5' });
    archive.extend_from_slice(&[0; 16]);
    let mut rest = contents;
    while let Some(([shape, low, high], after)) = rest.split_first_chunk() {
        let length = usize::from(u16::from_le_bytes([*low, *high])).min(after.len());
        let (data, next) = after.split_at(length);
        push_member(&mut archive, unicode, *shape, data);
        rest = next;
    }
    archive
}

fn push_member(archive: &mut Vec<u8>, unicode: bool, shape: u8, data: &[u8]) {
    let packed = shape & 1 == 1;
    let mut stored = Vec::new();
    if packed {
        stored.extend_from_slice(if unicode { b"EA06" } else { b"EA05" });
        stored.extend_from_slice(&(u32::from(shape >> 2) << 10).to_be_bytes());
    }
    stored.extend_from_slice(data);
    let size = u32::try_from(stored.len()).unwrap_or(u32::MAX);
    let kind = if shape & 2 == 2 { SCRIPT_KIND } else { b"FILE" };
    let characters = u32::try_from(kind.len()).unwrap_or(0);
    if unicode {
        let wide: Vec<u8> = kind.iter().flat_map(|byte| [*byte, 0]).collect();
        archive.extend_from_slice(&0x52ca_436b_u32.to_le_bytes());
        archive.extend_from_slice(&(characters ^ 0xadbc).to_le_bytes());
        archive.extend(lagged_generator(characters.wrapping_add(0xb33f), &wide));
        archive.extend_from_slice(&0xf820_u32.to_le_bytes());
    } else {
        archive.extend_from_slice(&0xceb0_6dff_u32.to_le_bytes());
        archive.extend_from_slice(&(characters ^ 0x29bc).to_le_bytes());
        archive.extend(mersenne_twister(characters.wrapping_add(0xa25e), kind));
        archive.extend_from_slice(&0x29ac_u32.to_le_bytes());
    }
    archive.push(u8::from(packed));
    let size_key = if unicode { 0x87bc } else { 0x45aa };
    archive.extend_from_slice(&(size ^ size_key).to_le_bytes());
    archive.extend_from_slice(&[0; 24]);
    archive.extend(if unicode {
        lagged_generator(DATA_SEED_EA06, &stored)
    } else {
        mersenne_twister(DATA_SEED_EA05, &stored)
    });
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
    let object = if flags & 1 == 1 {
        wrapped(object, flags >> 5)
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
