#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    Facts, FormatModules, Limit, Limits, Matching, ScanReport, ScanSettings, ScanTime, Unobserved,
    scan_with_modules,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const BZIP2_MAGIC: &[u8] = b"BZh";
const A_BODY: &[u8] = b"BODY";
const A_FIRST_BLOCK: &[u8] = b"BZh9\x31\x41\x59\x26\x53\x59\x00\x00\x49\x00\x00\x00\x00\x40\x00";
const A_RUN_OF_SYMBOLS: [u8; 79] = [0x40; 79];
const THE_BLOCK_END: &[u8] = b"\xc2\xc2\xc2\x40\x21\x40\x40\x09\x00\x00\x00\x04\xff\x00\x00\x00\x0d\x00\x00\x00\x00\x00\x40\x40\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";

fn a_bzip2_file_decoding_to_152_kib() -> Vec<u8> {
    [A_FIRST_BLOCK, &A_RUN_OF_SYMBOLS, THE_BLOCK_END].concat()
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, BZIP2_MAGIC, ObjectKind::Bzip2);
    for kind in [ObjectKind::Text, ObjectKind::BinaryData, ObjectKind::Bzip2] {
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
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: A_BODY
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::Detection {
                name: "Test.Body",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

fn scanned_holding(most_produced_bytes_held: Option<u64>, limits: &Limits) -> ScanReport {
    let image = image();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &a_bzip2_file_decoding_to_152_kib().as_slice(),
        &ScanSettings {
            matching: Matching::EveryMatch,
            facts: Facts::Gathered,
            limits: Limits {
                most_produced_bytes_held,
                ..*limits
            },
            ..ScanSettings::default()
        },
        FormatModules::built_in(),
        &mut Unobserved,
    )
}

fn limits_named(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|event| event.limit).collect()
}

struct Spent {
    held: u64,
    regenerated: u64,
}

fn spent_without_a_scan_time() -> Spent {
    let unlimited = Limits {
        longest_scan: None,
        ..Limits::default()
    };
    Spent {
        held: scanned_holding(None, &unlimited).work_spent,
        regenerated: scanned_holding(Some(0), &unlimited).work_spent,
    }
}

fn the_shortest_scan_time_allowing(work: u64) -> ScanTime {
    let work_per_millisecond = ScanTime::from_milliseconds(1).work_allowed();
    ScanTime::from_milliseconds(work.div_ceil(work_per_millisecond))
}

fn scanned_within(longest_scan: ScanTime) -> (ScanReport, ScanReport) {
    let limits = Limits {
        longest_scan: Some(longest_scan),
        ..Limits::default()
    };
    (
        scanned_holding(None, &limits),
        scanned_holding(Some(0), &limits),
    )
}

#[test]
fn decoding_an_object_again_because_its_bytes_are_not_held_is_charged_to_the_scan_time() {
    let spent = spent_without_a_scan_time();

    assert!(
        spent.regenerated > spent.held,
        "regenerated {} against held {}",
        spent.regenerated,
        spent.held
    );
}

#[test]
fn a_scan_time_limit_with_room_to_decode_again_is_reached_neither_held_nor_regenerated() {
    let spent = spent_without_a_scan_time();
    let (held, regenerated) = scanned_within(the_shortest_scan_time_allowing(spent.regenerated));

    assert_eq!(
        (limits_named(&held), limits_named(&regenerated)),
        (Vec::new(), Vec::new())
    );
}

#[test]
fn holding_fewer_produced_bytes_can_make_the_scan_time_limit_arrive_sooner() {
    let spent = spent_without_a_scan_time();
    let longest_scan = the_shortest_scan_time_allowing(spent.held);
    let allowed = longest_scan.work_allowed();
    assert!(
        spent.held <= allowed && spent.regenerated > allowed,
        "held {} and regenerated {} against {allowed} allowed",
        spent.held,
        spent.regenerated
    );

    let (held, regenerated) = scanned_within(longest_scan);

    assert_eq!(
        (limits_named(&held), limits_named(&regenerated)),
        (Vec::new(), vec![Limit::ScanTime])
    );
}
