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
    DEFAULT_MOST_PRODUCED_BYTES_HELD, DeepestLevel, Facts, FinishedObject, FormatModules, Limits,
    Matching, ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const SETTINGS_BYTES: usize = 2;
const SMALLEST_ROOM_CHOSEN: u64 = 512;
const DEFAULT_ROOM_CHOSEN: u8 = 7;
const DOCUMENT_START: &[u8] = b"%PDF-1.4\n";
const GENERIC: SignatureGroup = SignatureGroup(0);
const DOCUMENTS: SignatureGroup = SignatureGroup(10);
const TEXT: SignatureGroup = SignatureGroup(7);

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
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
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
            text_bytes: ByteSet::of(0x09..=0xff),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(MagicTable::Files, 0, DOCUMENT_START, ObjectKind::Pdf);
        describe(&mut builder, ObjectKind::Pdf, vec![GENERIC, DOCUMENTS]);
        describe(&mut builder, ObjectKind::Untyped, vec![GENERIC]);
        describe(&mut builder, ObjectKind::BinaryData, vec![GENERIC]);
        describe(&mut builder, ObjectKind::Text, vec![GENERIC, TEXT]);
        for (group, body, name) in [
            (DOCUMENTS, b"/JavaScript".as_slice(), "Test.InTheDocument"),
            (GENERIC, b"decoded".as_slice(), "Test.Decoded"),
            (TEXT, b"page text".as_slice(), "Test.PageText"),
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
        most_produced_bytes_held: Some(match (flags >> 1) & 7 {
            DEFAULT_ROOM_CHOSEN => DEFAULT_MOST_PRODUCED_BYTES_HELD,
            smaller => SMALLEST_ROOM_CHOSEN << smaller,
        }),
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
    let document = [DOCUMENT_START, rest].concat();
    let image = opened_image();
    let mut bounds = Bounds {
        deepest_level: limits.deepest_level.level(),
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        &image,
        &document.as_slice(),
        &settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    drop(report);
    seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
        scan_with_modules(
            &image,
            &document.as_slice(),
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
