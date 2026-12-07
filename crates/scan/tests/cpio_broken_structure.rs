#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_formats::Fact;
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    Facts, FinishedObject, FormatModules, ObjectObserver, ScanSettings, Verdict, scan_with_modules,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const NEWC_MAGIC: &[u8] = b"070701";
const NEWC_HEADER_BYTES: usize = 110;

struct Quiet;

impl ObjectObserver for Quiet {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}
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

fn compiled_image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, NEWC_MAGIC, ObjectKind::CpioNewc);
    for kind in [
        ObjectKind::Text,
        ObjectKind::BinaryData,
        ObjectKind::CpioNewc,
    ] {
        describe(&mut builder, kind);
    }
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: b"BODY"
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

fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn entry(name: &str, data: &[u8], declared_size: usize) -> Vec<u8> {
    let mut name_bytes = name.as_bytes().to_vec();
    name_bytes.push(0);
    let mut header = NEWC_MAGIC.to_vec();
    for value in [
        0,
        0o100_644,
        0,
        0,
        1,
        0,
        declared_size,
        0,
        0,
        0,
        0,
        name_bytes.len(),
        0,
    ] {
        header.extend_from_slice(format!("{value:08x}").as_bytes());
    }
    assert_eq!(header.len(), NEWC_HEADER_BYTES);
    header.extend_from_slice(&name_bytes);
    [padded(header), padded(data.to_vec())].concat()
}

fn scanned(archive: &[u8]) -> (Vec<u64>, Verdict) {
    let compiled = compiled_image();
    let image = Image::open(&compiled).unwrap();
    let settings = ScanSettings {
        facts: Facts::Gathered,
        ..ScanSettings::default()
    };
    let report = scan_with_modules(
        &image,
        &archive,
        &settings,
        FormatModules::built_in(),
        &mut Quiet,
    );
    let broken = report
        .facts
        .iter()
        .filter_map(|found| match found.fact {
            Fact::BrokenStructure { at } => Some(at),
            _ => None,
        })
        .collect();
    (broken, report.verdict)
}

fn whole(entries: &[Vec<u8>]) -> Vec<u8> {
    [entries.concat(), entry("TRAILER!!!", b"", 0)].concat()
}

#[test]
fn an_archive_that_ends_cleanly_records_no_broken_structure() {
    let clean = whole(&[entry("a.txt", b"words and words", 15)]);
    assert_eq!(scanned(&clean), (vec![], Verdict::NothingFound));
    let mut with_block_padding = clean;
    with_block_padding.resize(with_block_padding.len() + 50, 0);
    assert_eq!(
        scanned(&with_block_padding),
        (vec![], Verdict::NothingFound)
    );
    let without_trailer = entry("a.txt", b"words and words", 15);
    assert_eq!(scanned(&without_trailer), (vec![], Verdict::NothingFound));
}

#[test]
fn a_header_cut_short_by_the_end_of_an_archive_without_a_trailer_is_a_broken_structure() {
    let mut archive = entry("a.txt", b"words and words", 15);
    let cut_at = archive.len();
    archive.extend_from_slice(&entry("b.txt", b"words and words", 15)[..50]);
    assert_eq!(
        scanned(&archive),
        (
            vec![u64::try_from(cut_at).unwrap()],
            Verdict::NotWhollyScanned
        )
    );
}

#[test]
fn an_entry_whose_size_runs_past_the_end_of_the_archive_is_a_broken_structure() {
    let archive = entry("a.txt", b"words and words!", 5000);
    assert_eq!(
        scanned(&archive),
        (
            vec![u64::try_from(archive.len()).unwrap()],
            Verdict::NotWhollyScanned
        )
    );
}

#[test]
fn a_header_with_the_wrong_magic_is_a_broken_structure() {
    let mut archive = entry("a.txt", b"words and words", 15);
    let bad_at = archive.len();
    archive.extend_from_slice(&[b'x'; 200]);
    assert_eq!(
        scanned(&archive),
        (
            vec![u64::try_from(bad_at).unwrap()],
            Verdict::NotWhollyScanned
        )
    );
}

#[test]
fn a_complete_long_name_is_read_and_a_name_longer_than_the_bytes_left_is_a_broken_structure() {
    let complete = whole(&[entry(&"n".repeat(599), b"words and words", 15)]);
    assert_eq!(scanned(&complete), (vec![], Verdict::NothingFound));
    let mut cut = entry(&"n".repeat(699), b"words and words", 15);
    cut.truncate(NEWC_HEADER_BYTES + 600);
    assert_eq!(
        scanned(&cut),
        (
            vec![u64::try_from(cut.len()).unwrap()],
            Verdict::NotWhollyScanned
        )
    );
}
