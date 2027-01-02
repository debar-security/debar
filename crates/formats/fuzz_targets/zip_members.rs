#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules, ZipCipher,
};
use debar_scan::{
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, NotScannedRecords,
    ObjectObserver, ScanReport, ScanSettings, ScanTime, WhatWasNotScanned, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const BYTES_BEFORE_AN_ARCHIVE: &[u8] = b"JM\x01\x00";
const CODED_METHOD_COUNT: usize = 4;
const CODED_METHODS: [(u16, u16); CODED_METHOD_COUNT] = [(9, 0), (12, 0), (6, 0x0006), (6, 0)];
const ENCRYPTED: u16 = 0x0001;
const LISTED_PASSWORDS: u16 = 600;
const ENCRYPTED_MEMBER: &str = "encrypted-archive-member";
const MOST_READINGS: u64 = 2;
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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, found: Option<FoundAtAnOffset>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                always_replaces: found.is_some(),
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: kind != ObjectKind::Zip,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: found,
            executable: false,
        },
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Passwords {
    Listed,
    NotListed,
}

fn compiled_image(passwords: Passwords) -> &'static [u8] {
    static LISTED: OnceLock<Vec<u8>> = OnceLock::new();
    static NOT_LISTED: OnceLock<Vec<u8>> = OnceLock::new();
    match passwords {
        Passwords::Listed => &LISTED,
        Passwords::NotListed => &NOT_LISTED,
    }
    .get_or_init(|| image_built(passwords))
}

#[expect(clippy::unwrap_used)]
fn image_built(listing: Passwords) -> Vec<u8> {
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
    if listing == Passwords::Listed {
    builder.set_archive_passwords_in_the_order_tried(
        (0..LISTED_PASSWORDS)
            .map(|password| ZipCipher::keyed_by(&password.to_le_bytes()))
            .collect(),
    );
    }
    builder.add_type_magic(MagicTable::Files, 0, LOCAL_HEADER, ObjectKind::Zip);
    for kind in [
        ObjectKind::Text,
        ObjectKind::BinaryData,
        ObjectKind::Zip,
        ObjectKind::OfficeOpenWord,
        ObjectKind::OfficeOpenSpreadsheet,
        ObjectKind::OfficeOpenPresentation,
    ] {
        describe(&mut builder, kind, None);
    }
    describe(
        &mut builder,
        ObjectKind::ZipSelfExtracting,
        Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: ObjectKind::Zip,
                starts_before_the_match: 0,
                recorded: OffsetsRecorded::UpToTheFileCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: Hosts::NotIn(vec![ObjectKind::Zip]),
        }),
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(LOCAL_HEADER),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::ZipSelfExtracting,
                required: None,
            }),
        })
        .unwrap();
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
}

fn one_coded_member(data: &[u8], method: u16, flags: u16, real_size: u32, version: u16) -> Vec<u8> {
    let compressed = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let name = b"m";
    let mut archive = Vec::new();
    archive.extend_from_slice(LOCAL_HEADER);
    for value in [version, flags, method, 0, 0] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0u32, compressed, real_size] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [1u16, 0] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    archive.extend_from_slice(name);
    archive.extend_from_slice(data);
    let central_offset = u32::try_from(archive.len()).unwrap_or(u32::MAX);
    archive.extend_from_slice(b"PK\x01\x02");
    for value in [20u16, version, flags, method, 0, 0] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0u32, compressed, real_size] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [1u16, 0, 0, 0, 0] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0u32, 0] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    archive.extend_from_slice(name);
    archive.extend_from_slice(b"PK\x05\x06");
    for value in [0u16, 0, 1, 1] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    for value in [47u32, central_offset] {
        archive.extend_from_slice(&value.to_le_bytes());
    }
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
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
fn opened_image(passwords: Passwords) -> Image<'static> {
    Image::open(compiled_image(passwords)).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

struct Unobserved;

impl ObjectObserver for Unobserved {
    fn object_finished(&mut self, _: &FinishedObject<'_>) {}
}

fn takes_nothing_away(without: &ScanReport, with: &ScanReport) {
    let named = |report: &ScanReport| -> Vec<_> {
        report
            .reported
            .iter()
            .map(|reported| (reported.name.clone(), reported.layer))
            .collect()
    };
    let (without_passwords, with_passwords) = (named(without), named(with));
    assert_eq!(
        with_passwords.get(..without_passwords.len()),
        Some(without_passwords.as_slice()),
        "a password list takes no detection away"
    );
    for left in &without.not_scanned {
        assert!(
            left.what == WhatWasNotScanned::Content(ENCRYPTED_MEMBER)
                || with.not_scanned.iter().any(|named| named.what == left.what),
            "a password list leaves every other name"
        );
    }
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, object)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [flags, file_steps, scan_steps, files] = *chosen;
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
            NotScannedRecords::Dropped
        } else {
            NotScannedRecords::Kept
        },
        limits,
        ..ScanSettings::default()
    };
    let coded;
    let object = if flags & 1 == 1 {
        let mut methods = CODED_METHODS;
        methods.rotate_left(usize::from(files >> 6) % CODED_METHOD_COUNT);
        let [(method, method_flags), ..] = methods;
        let real_size = u32::from(file_steps).saturating_add(1).saturating_mul(4096);
        let encrypted = if scan_steps & 1 == 1 { ENCRYPTED } else { 0 };
        let version = if scan_steps & 2 == 2 { 45 } else { 20 };
        coded = one_coded_member(object, method, method_flags | encrypted, real_size, version);
        coded.as_slice()
    } else {
        object
    };
    let behind_other_bytes;
    let object = if flags & 128 == 128 {
        behind_other_bytes = [BYTES_BEFORE_AN_ARCHIVE, object].concat();
        behind_other_bytes.as_slice()
    } else {
        object
    };
    let image = opened_image(Passwords::Listed);
    let without_passwords = opened_image(Passwords::NotListed);
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
        required: Count::allowing(most_files.saturating_mul(MOST_READINGS)),
        extra: Count::allowing(
            limits
                .extra_content
                .most_files
                .saturating_mul(MOST_READINGS),
        ),
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &object,
        &settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    let reported_without = scan_with_modules(
        &without_passwords,
        &object,
        &settings,
        FormatModules::built_in(),
        &mut Unobserved,
    );
    takes_nothing_away(&reported_without, &report);
    drop((report, reported_without));
    seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
        scan_with_modules(
            &image,
            &object,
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
