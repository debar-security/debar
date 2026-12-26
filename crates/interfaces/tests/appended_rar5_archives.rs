#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;

use std::collections::BTreeSet;

use debar::{EffectiveSettings, GivenSettings};
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    Limit, ScanReport, Unobserved, UnprovedExtraContent, scan_for_a_comparison_report,
};
use flate2::Crc;
use rar_archive::{Entry, Format, rar_archive};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const RAR5_MARK: &[u8] = b"Rar!\x1a\x07\x01\x00";
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const RAR_MAGIC: &[u8] = b"Rar!\x1a\x07";
const PDF_MAGIC: &[u8] = b"%PDF-";
const BODY: &[u8] = b"INNERBODYTEXT";
const DETECTED: &str = "Test.Inner";

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn exactly(bytes: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: bytes
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn matched(recognising_types: bool) -> KindDescription {
    KindDescription {
        format_name: "kind".to_owned(),
        groups: vec![GENERIC],
        recognition: RecognitionRank::default(),
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types,
        },
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable: false,
    }
}

fn image_finding_rar5_archives_in_zips() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 1,
        recognition_beyond_the_reference: Some(GENERIC),
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, ZIP_MAGIC, ObjectKind::Zip);
    builder.add_type_magic(MagicTable::Files, 0, RAR_MAGIC, ObjectKind::Rar);
    builder.add_type_magic(MagicTable::Files, 0, PDF_MAGIC, ObjectKind::Pdf);
    builder.describe_object_kind(ObjectKind::Zip, matched(false));
    for kind in [
        ObjectKind::Rar,
        ObjectKind::Pdf,
        ObjectKind::Text,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(kind, matched(true));
    }
    builder.describe_object_kind(
        ObjectKind::Rar5SelfExtracting,
        KindDescription {
            recognition: RecognitionRank {
                priority: 1_000,
                left_for_the_full_scan: true,
                found_by: FoundBy::DebarAlone,
                ..RecognitionRank::default()
            },
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::Rar,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ObjectKind::Rar]),
            }),
            ..matched(false)
        },
    );
    for group in [RECOGNITION, GENERIC] {
        builder
            .add_pattern_signature(&PatternSignature {
                group,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exactly(RAR5_MARK),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found: ObjectKind::Rar5SelfExtracting,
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
            pattern: &exactly(BODY),
            outcome: PatternOutcome::Detection {
                name: DETECTED,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

fn stored_zip(name: &str, contents: &[u8]) -> Vec<u8> {
    let crc = crc32(contents).to_le_bytes();
    let size = u32::try_from(contents.len()).unwrap().to_le_bytes();
    let name_length = u16::try_from(name.len()).unwrap().to_le_bytes();
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    zip.extend_from_slice(&crc);
    zip.extend_from_slice(&size);
    zip.extend_from_slice(&size);
    zip.extend_from_slice(&name_length);
    zip.extend_from_slice(&[0, 0]);
    zip.extend_from_slice(name.as_bytes());
    zip.extend_from_slice(contents);
    let central_at = u32::try_from(zip.len()).unwrap().to_le_bytes();
    let mut central = Vec::new();
    central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    central.extend_from_slice(&crc);
    central.extend_from_slice(&size);
    central.extend_from_slice(&size);
    central.extend_from_slice(&name_length);
    central.extend_from_slice(&[0; 12]);
    central.extend_from_slice(&[0; 4]);
    central.extend_from_slice(name.as_bytes());
    let central_length = u32::try_from(central.len()).unwrap().to_le_bytes();
    zip.extend_from_slice(&central);
    zip.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    zip.extend_from_slice(&central_length);
    zip.extend_from_slice(&central_at);
    zip.extend_from_slice(&[0, 0]);
    zip
}

fn scanned(
    image: &Image<'_>,
    file: &[u8],
    unproved: UnprovedExtraContent,
    most_extra_files: &str,
) -> ScanReport {
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            (
                "limits.extra-content-objects".to_owned(),
                most_extra_files.to_owned(),
            ),
        ],
    })
    .unwrap()
    .scan_settings();
    scan_for_a_comparison_report(image, &Held(file), &settings, unproved, &mut Unobserved)
}

fn objects_detected_in(report: &ScanReport) -> usize {
    report
        .reported
        .iter()
        .filter(|reported| reported.name.starts_with(DETECTED))
        .map(|reported| reported.object)
        .collect::<BTreeSet<_>>()
        .len()
}

fn limits_named(report: &ScanReport) -> Vec<Limit> {
    let mut named: Vec<Limit> = Vec::new();
    for event in &report.limits {
        if !named.contains(&event.limit) {
            named.push(event.limit);
        }
    }
    named
}

#[test]
fn a_member_rar5_archive_never_takes_the_place_an_archive_ending_its_zip_needs() {
    let mut inside = b"a file inside an archive ".to_vec();
    inside.extend_from_slice(BODY);
    let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", &inside)]);
    let zip_holding_a_member = stored_zip("member.rar", &rar5);
    let appended = [zip_holding_a_member.as_slice(), &rar5].concat();
    let image = image_finding_rar5_archives_in_zips();
    let image = Image::open(&image).unwrap();

    let only_the_member = scanned(
        &image,
        &zip_holding_a_member,
        UnprovedExtraContent::Scanned,
        "1",
    );
    assert!(
        limits_named(&only_the_member).is_empty(),
        "{only_the_member:?}"
    );
    for unproved in [UnprovedExtraContent::LeftOut, UnprovedExtraContent::Scanned] {
        let one_extra_object = scanned(&image, &appended, unproved, "1");
        let two_extra_objects = scanned(&image, &appended, unproved, "2");

        assert_eq!(
            limits_named(&one_extra_object),
            vec![Limit::ExtraFiles],
            "{one_extra_object:?}"
        );
        assert_eq!(
            objects_detected_in(&one_extra_object),
            objects_detected_in(&only_the_member) + 1,
            "{one_extra_object:?}"
        );
        assert!(
            limits_named(&two_extra_objects).is_empty(),
            "{two_extra_objects:?}"
        );
        assert_eq!(
            objects_detected_in(&two_extra_objects),
            objects_detected_in(&only_the_member) + 2,
            "{two_extra_objects:?}"
        );
    }
}

#[test]
fn a_rar5_archive_a_part_carries_is_not_opened_again_from_the_bytes_around_the_part() {
    let mut inside = b"a file inside an archive ".to_vec();
    inside.extend_from_slice(BODY);
    let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", &inside)]);
    let document = [
        format!("%PDF-1.4\n1 0 obj\n<< /Length {} >>\nstream\n", rar5.len()).as_bytes(),
        &rar5,
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    ]
    .concat();
    let image = image_finding_rar5_archives_in_zips();
    let image = Image::open(&image).unwrap();

    let archive = scanned(&image, &rar5, UnprovedExtraContent::Scanned, "10");
    let carried = scanned(&image, &document, UnprovedExtraContent::Scanned, "10");

    assert_ne!(objects_detected_in(&archive), 0, "{archive:?}");
    let in_the_document_s_own_bytes = 1;
    assert_eq!(
        objects_detected_in(&carried),
        objects_detected_in(&archive) + in_the_document_s_own_bytes,
        "{carried:?}"
    );
}
