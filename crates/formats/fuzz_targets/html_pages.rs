#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules, WideTextRetry,
};
use debar_scan::{
    DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, ObjectObserver,
    ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const SETTINGS_BYTES: usize = 2;
const PAGE_START: &[u8] = b"<html>";
const LITTLE_ENDIAN_PAGE_START: &[u8] = b"<\0h\0t\0m\0l\0>\0";
const MARKED_BIG_ENDIAN_PAGE_START: &[u8] = b"\xfe\xff\0<\0h\0t\0m\0l\0>";
const MARKED_FOUR_BYTE_START: &[u8] = b"\xff\xfe\0\0";
const DATA_URI_MESSAGE_START: &[u8] = b"From ";
const GENERIC: SignatureGroup = SignatureGroup(0);
const WEB_PAGES: SignatureGroup = SignatureGroup(3);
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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, groups: Vec<SignatureGroup>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups,
            recognition: RecognitionRank::default(),
            own_bytes: if kind == ObjectKind::Html {
                OwnBytes::NotMatched
            } else {
                OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                }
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
            text_bytes: ByteSet::of(0x09..=0xff),
            wide_text_retry: Some(WideTextRetry {
                found: ObjectKind::Html,
                becomes: ObjectKind::HtmlUtf16,
                in_a_marked_encoding_becomes: Some(ObjectKind::Html),
            }),
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(MagicTable::Files, 0, PAGE_START, ObjectKind::Html);
        builder.add_type_magic(
            MagicTable::Files,
            0,
            DATA_URI_MESSAGE_START,
            ObjectKind::Mail,
        );
        describe(&mut builder, ObjectKind::Html, vec![GENERIC, WEB_PAGES]);
        describe(&mut builder, ObjectKind::HtmlUtf16, vec![GENERIC]);
        describe(&mut builder, ObjectKind::Mail, vec![GENERIC]);
        describe(&mut builder, ObjectKind::Untyped, vec![GENERIC]);
        describe(&mut builder, ObjectKind::BinaryData, vec![GENERIC]);
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(PAGE_START),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::Html,
                    required: None,
                }),
            })
            .unwrap();
        for (group, body, name) in [
            (WEB_PAGES, b"<b>x</b>".as_slice(), "Test.WithoutComments"),
            (GENERIC, b" a b ".as_slice(), "Test.WithoutTags"),
        ] {
            builder
                .add_pattern_signature(&PatternSignature {
                    group,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern: &exact(body),
                    outcome: PatternOutcome::Detection {
                        name,
                        indicator: Indicator::Strong,
                    },
                })
                .unwrap();
        }
        builder.finish().unwrap()
    })
}

struct Bounds {
    deepest_level: u32,
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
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
    let Some((chosen, rest)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [flags, scan_kilobytes] = *chosen;
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(1_000)),
        largest_scan: Some(1024u64.saturating_mul(u64::from(scan_kilobytes).saturating_add(1))),
        deepest_level: deepest_level(u32::from(flags >> 4) % 4),
        most_decoded_script_bytes: Some(u64::from((flags >> 1) & 0x07) * 256),
        largest_vba_module: Limits::default().largest_vba_module,
        ..Limits::default()
    };
    let settings = ScanSettings {
        matching: if flags & 1 == 1 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        facts: Facts::Gathered,
        limits,
        ..ScanSettings::default()
    };
    let start = match flags >> 6 {
        0 => PAGE_START,
        1 => LITTLE_ENDIAN_PAGE_START,
        2 => MARKED_BIG_ENDIAN_PAGE_START,
        _ => MARKED_FOUR_BYTE_START,
    };
    let page = [start, rest].concat();
    let image = opened_image();
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &page.as_slice(),
        &settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    drop(report);
    seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
        scan_with_modules(
            &image,
            &page.as_slice(),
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
