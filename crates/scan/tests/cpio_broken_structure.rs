#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_formats::{Fact, Limit};
use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    Facts, FinishedObject, FormatModules, Matching, ObjectObserver, ScanReport, ScanSettings,
    Verdict, scan_with_modules,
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
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, NEWC_MAGIC, ObjectKind::CpioNewc);
    builder.add_type_magic(MagicTable::Files, 0, b"070707", ObjectKind::CpioOdc);
    builder.add_type_magic(MagicTable::Files, 0, b"\xc7\x71", ObjectKind::CpioOld);
    for kind in [
        ObjectKind::Text,
        ObjectKind::BinaryData,
        ObjectKind::CpioNewc,
        ObjectKind::CpioOdc,
        ObjectKind::CpioOld,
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

fn report_of(archive: &[u8]) -> ScanReport {
    let compiled = compiled_image();
    let image = Image::open(&compiled).unwrap();
    let settings = ScanSettings {
        facts: Facts::Gathered,
        ..ScanSettings::default()
    };
    scan_with_modules(
        &image,
        &archive,
        &settings,
        FormatModules::built_in(),
        &mut Quiet,
    )
}

fn limits_of(archive: &[u8]) -> Vec<Limit> {
    report_of(archive)
        .limits
        .iter()
        .map(|event| event.limit)
        .collect()
}

fn scanned(archive: &[u8]) -> (Vec<u64>, Verdict) {
    let report = report_of(archive);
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

fn old_binary_entry(name: &str, data: &[u8], declared_size: u32) -> Vec<u8> {
    let mut name_bytes = name.as_bytes().to_vec();
    name_bytes.push(0);
    let words = [
        0o070_707,
        0,
        0,
        0o100_644,
        0,
        0,
        1,
        0,
        0,
        0,
        u16::try_from(name_bytes.len()).unwrap(),
        u16::try_from(declared_size >> 16).unwrap(),
        u16::try_from(declared_size & 0xffff).unwrap(),
    ];
    let mut record: Vec<u8> = words
        .iter()
        .flat_map(|word: &u16| word.to_le_bytes())
        .collect();
    record.extend_from_slice(&name_bytes);
    if record.len() % 2 == 1 {
        record.push(0);
    }
    record.extend_from_slice(data);
    record
}

fn odc_entry(name: &str, data: &[u8], declared_size: u32) -> Vec<u8> {
    let mut name_bytes = name.as_bytes().to_vec();
    name_bytes.push(0);
    let mut record = format!(
        "070707{:042}{:011}{:06o}{declared_size:011o}",
        0,
        0,
        name_bytes.len()
    )
    .into_bytes();
    record.extend_from_slice(&name_bytes);
    record.extend_from_slice(data);
    record
}

#[test]
fn a_size_that_runs_past_the_end_is_a_broken_structure_however_its_padding_wraps() {
    let data = b"words and words!";
    for declared in [u32::MAX - 2, u32::MAX - 1, u32::MAX] {
        for kept in [0, data.len()] {
            let hostile = entry("a.txt", &data[..kept], usize::try_from(declared).unwrap());
            let (broken, verdict) = scanned(&hostile);
            assert!(
                broken.contains(&u64::try_from(hostile.len()).unwrap()),
                "newc {declared:#x} with {kept} bytes: {broken:?}"
            );
            assert_eq!(verdict, Verdict::NotWhollyScanned);
            assert!(
                limits_of(&hostile).contains(&Limit::DamagedStructure),
                "newc {declared:#x} with {kept} bytes"
            );
        }
        let old = old_binary_entry("a.txt", &[], declared);
        let (broken, verdict) = scanned(&old);
        assert!(
            broken.contains(&u64::try_from(old.len()).unwrap()),
            "old {declared:#x}: {broken:?}"
        );
        assert!(
            limits_of(&old).contains(&Limit::DamagedStructure),
            "old {declared:#x}"
        );
        assert_eq!(verdict, Verdict::NotWhollyScanned);
    }
    let odc = odc_entry("a.txt", &[], 0o37_777_777_777);
    assert!(limits_of(&odc).contains(&Limit::DamagedStructure));
    assert_eq!(
        scanned(&odc),
        (
            vec![u64::try_from(odc.len()).unwrap()],
            Verdict::NotWhollyScanned
        )
    );
}

#[test]
fn an_entry_that_ends_the_archive_exactly_is_clean_with_or_without_its_padding() {
    let data = b"words and words";
    let mut padded = entry("a.txt", data, 15);
    assert_eq!(limits_of(&padded), []);
    assert_eq!(scanned(&padded), (vec![], Verdict::NothingFound));
    padded.pop();
    assert_eq!(scanned(&padded), (vec![], Verdict::NothingFound));
    let whole_old = old_binary_entry("a.txt", b"words and words!", 16);
    assert_eq!(scanned(&whole_old), (vec![], Verdict::NothingFound));
    let whole_odc = odc_entry("a.txt", data, 15);
    assert_eq!(scanned(&whole_odc), (vec![], Verdict::NothingFound));
}

#[test]
fn damage_in_a_truncated_entry_is_recorded_though_its_detection_ends_the_scan_at_the_first_match() {
    let archive = entry("a.txt", b"words and BODY!!", 5000);
    let compiled = compiled_image();
    let image = Image::open(&compiled).unwrap();
    for matching in [Matching::FirstMatch, Matching::EveryMatch] {
        let settings = ScanSettings {
            matching,
            facts: Facts::Gathered,
            ..ScanSettings::default()
        };
        let report = scan_with_modules(
            &image,
            &archive.as_slice(),
            &settings,
            FormatModules::built_in(),
            &mut Quiet,
        );
        assert_eq!(report.verdict, Verdict::StrongIndicator, "{matching:?}");
        assert!(
            report
                .limits
                .iter()
                .any(|event| event.limit == Limit::DamagedStructure),
            "{matching:?}"
        );
        assert!(
            report
                .facts
                .iter()
                .any(|found| found.fact == Fact::BrokenStructure { at: 132 }),
            "{matching:?}"
        );
    }
}

#[test]
fn bytes_after_a_trailer_shorter_than_a_header_are_clean_as_zeros_and_damage_as_a_partial_magic() {
    let clean = whole(&[entry("a.txt", b"words and words", 15)]);
    let mut padded = clean.clone();
    padded.resize(padded.len() + 100, 0);
    assert_eq!(scanned(&padded), (vec![], Verdict::NothingFound));
    assert_eq!(limits_of(&padded), []);

    let mut truncated_next = clean.clone();
    let cut_at = truncated_next.len();
    truncated_next.extend_from_slice(&entry("b.txt", b"words and words", 15)[..60]);
    assert_eq!(
        scanned(&truncated_next),
        (
            vec![u64::try_from(cut_at).unwrap()],
            Verdict::NotWhollyScanned
        )
    );
    assert!(limits_of(&truncated_next).contains(&Limit::DamagedStructure));

    let mut odd_padding = clean;
    odd_padding.extend_from_slice(&[0, 0, 0, 7, 0]);
    assert!(limits_of(&odd_padding).contains(&Limit::DamagedStructure));
}
