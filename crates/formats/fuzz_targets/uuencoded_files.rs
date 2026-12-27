#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, FoundAtAnOffset, FoundBy, Image, ImageBuilder, Indicator, KindDescription,
    MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    DeepestLevel, ExtraContentLimits, Facts, FinishedObject, FormatModules, Limits, Matching,
    ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const FILE_SIZE_STEP: u64 = 4 * 1024;
const SCAN_SIZE_STEP: u64 = 16 * 1024;
const SETTINGS_BYTES: usize = 4;
const BEGIN: &[u8] = b"begin ";
const STARTS: [&[u8]; 4] = [
    b"begin 644 a\n",
    b"begin-base64 644 a\n",
    b"words\nbegin 644 a\nM",
    b"words\n> begin 644 a\n> M",
];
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
            entries_beyond_the_reference: 1,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x09..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(MagicTable::Files, 0, BEGIN, ObjectKind::Uuencoded);
        for kind in [
            ObjectKind::Text,
            ObjectKind::TextUtf16LittleEndian,
            ObjectKind::TextUtf16BigEndian,
            ObjectKind::BinaryData,
            ObjectKind::Uuencoded,
        ] {
            describe(&mut builder, kind);
        }
        builder.describe_object_kind(
            ObjectKind::UuencodedDataInAText,
            KindDescription {
                format_name: "FOUND".to_owned(),
                groups: vec![RECOGNITION],
                recognition: RecognitionRank {
                    priority: 1_000,
                    left_for_the_full_scan: true,
                    found_by: FoundBy::DebarAlone,
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: Some(FoundAtAnOffset::Recorded),
                executable: false,
            },
        );
        for start in [b"begin ".as_slice(), b"begin-base64", b"b\0e\0g\0i\0n\0"] {
            builder
                .add_pattern_signature(&PatternSignature {
                    group: RECOGNITION,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern: &exact(start),
                    outcome: PatternOutcome::TypeFound(TypeFinding {
                        found: ObjectKind::UuencodedDataInAText,
                        required: None,
                    }),
                })
                .unwrap();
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

fn starting_as_chosen(choice: u8, contents: &[u8]) -> Vec<u8> {
    let start = STARTS
        .get(
            usize::from(choice)
                .checked_rem(STARTS.len().saturating_add(1))
                .unwrap_or_default(),
        )
        .copied()
        .unwrap_or_default();
    [start, contents].concat()
}

struct Bounds {
    deepest_level: u32,
    most_files_of_each: u64,
    finished_by_the_reference: u64,
    finished_by_debar_alone: u64,
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        let finished = match object.found_by {
            FoundBy::TheReference => &mut self.finished_by_the_reference,
            FoundBy::DebarAlone => &mut self.finished_by_debar_alone,
        };
        *finished = finished.saturating_add(1);
        assert!(
            *finished <= self.most_files_of_each,
            "{finished} objects finished where {} files are allowed",
            self.most_files_of_each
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
    let object = starting_as_chosen(file_steps, object);
    let most_files = u64::from(files % 64).saturating_add(1);
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(
            u64::from(files).saturating_add(1),
        )),
        largest_file: Some(FILE_SIZE_STEP.saturating_mul(u64::from(file_steps) + 1)),
        largest_scan: Some(SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps) + 1)),
        most_files: Some(most_files),
        deepest_level: deepest_level(u32::from(flags >> 3) % 8),
        extra_content: ExtraContentLimits {
            most_bytes_held: SCAN_SIZE_STEP.saturating_mul(u64::from(scan_steps)),
            most_files,
            ..ExtraContentLimits::default()
        },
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
        most_files_of_each: most_files,
        finished_by_the_reference: 0,
        finished_by_debar_alone: 0,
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
