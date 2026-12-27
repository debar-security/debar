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
#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;
#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use debar_image::{
    ByteSet, Category, EmbeddedObject, EngineFeature, FoundAtAnOffset, FoundBy, HeldStarts, Hosts,
    Image, ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    FinishedObject, FormatModules, ObjectObserver, ScanReport, ScanSettings, scan_with_modules,
};
use rar_archive::{Entry, Format, rar_archive};
use windows_executable::{WindowsExecutable, WindowsSection};
use zip_archive::{Member, zip_archive};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const RAR5_MARK: &[u8] = b"Rar!\x1a\x07\x01\x00";
const SEVEN_ZIP_MARK: &[u8] = b"7z\xbc\xaf\x27\x1c";
const RTF: &[u8] = b"{\\rtf1 words}";
const MOST_FOUND_AT_OFFSETS: u32 = 10;
const EMPTY_7Z_ARCHIVE: [u8; 32] = [
    b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4, 0x8d, 0x9b, 0xd5, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Default)]
struct Opened(Vec<(Option<ObjectKind>, u64, FoundBy)>);

impl Opened {
    fn times(&self, kind: ObjectKind) -> usize {
        self.0.iter().filter(|(of, ..)| *of == Some(kind)).count()
    }
}

impl ObjectObserver for Opened {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0
            .push((object.kind, object.bytes.length(), object.found_by));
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

fn found_in(priority: u32, scanned_as: ObjectKind, hosts: Hosts) -> KindDescription {
    KindDescription {
        recognition: RecognitionRank {
            priority,
            left_for_the_full_scan: true,
            found_by: FoundBy::DebarAlone,
            ..RecognitionRank::default()
        },
        found_at_an_offset: Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as,
                starts_before_the_match: 0,
                recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts,
        }),
        ..matched(false)
    }
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_engine_features(&EngineFeature::ALL);
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 2,
        recognition_beyond_the_reference: Some(GENERIC),
        text_bytes: ByteSet::of((0x20..=0x7e).chain(*b"\t\n\r")),
        wide_text_retry: None,
        most_found_at_offsets: MOST_FOUND_AT_OFFSETS,
    });
    for (start, kind) in [
        (&b"PK\x03\x04"[..], ObjectKind::Zip),
        (b"Rar!\x1a\x07", ObjectKind::Rar),
        (SEVEN_ZIP_MARK, ObjectKind::SevenZip),
        (b"{\\rtf", ObjectKind::RichText),
        (b"MZ", ObjectKind::WindowsExecutable),
    ] {
        builder.add_type_magic(MagicTable::Files, 0, start, kind);
    }
    builder.describe_object_kind(ObjectKind::Zip, matched(false));
    for kind in [
        ObjectKind::Rar,
        ObjectKind::SevenZip,
        ObjectKind::RichText,
        ObjectKind::WindowsExecutable,
        ObjectKind::Text,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(kind, matched(true));
    }
    let marks = [
        (
            RAR5_MARK,
            ObjectKind::Rar5SelfExtracting,
            found_in(1_000, ObjectKind::Rar, Hosts::NotIn(vec![ObjectKind::Rar])),
        ),
        (
            SEVEN_ZIP_MARK,
            ObjectKind::SevenZipSelfExtracting,
            found_in(
                1_001,
                ObjectKind::SevenZip,
                Hosts::OnlyIn(vec![ObjectKind::WindowsExecutable]),
            ),
        ),
    ];
    for (mark, found, description) in marks {
        builder.describe_object_kind(found, description);
        let pattern = Pattern {
            before: None,
            elements: mark
                .iter()
                .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                .collect(),
            after: None,
        };
        for group in [RECOGNITION, GENERIC] {
            builder
                .add_pattern_signature(&PatternSignature {
                    group,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern: &pattern,
                    outcome: PatternOutcome::TypeFound(TypeFinding {
                        found,
                        required: None,
                    }),
                })
                .unwrap();
        }
    }
    builder.finish().unwrap()
}

fn program() -> Vec<u8> {
    WindowsExecutable {
        entry_point_address: 0x1000,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x200,
        sections: vec![WindowsSection {
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_pointer: 0x200,
            raw_size: 0x200,
        }],
        length: 0x400,
    }
    .bytes()
}

fn scanned(file: &[u8]) -> (Opened, ScanReport) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut opened = Opened::default();
    let report = scan_with_modules(
        &image,
        &file,
        &ScanSettings::default(),
        FormatModules::built_in(),
        &mut opened,
    );
    (opened, report)
}

#[test]
fn what_a_program_behind_an_end_holds_is_opened_once() {
    let zip = zip_archive(&[Member::stored("a", b"words")]);
    let rar = rar_archive(Format::Rar5, &[Entry::file("b", b"other words")]);
    for (first, host) in [("RTF", RTF), ("ZIP", &zip)] {
        for (archive, kind) in [
            (&rar[..], ObjectKind::Rar),
            (&EMPTY_7Z_ARCHIVE, ObjectKind::SevenZip),
        ] {
            let file = [host, &program(), archive].concat();
            let (opened, report) = scanned(&file);
            let case = format!("{kind:?} in a program behind {first}: {:?}", opened.0);
            assert_eq!(opened.times(kind), 1, "{case}");
            assert_eq!(opened.times(ObjectKind::WindowsExecutable), 1, "{case}");
            assert!(report.not_scanned.is_empty(), "{case}: {report:?}");
            assert!(
                opened
                    .0
                    .iter()
                    .filter(
                        |(of, ..)| *of == Some(kind) || *of == Some(ObjectKind::WindowsExecutable)
                    )
                    .all(|(.., by)| *by == FoundBy::DebarAlone),
                "{case}"
            );
        }
    }
}

#[test]
fn a_chain_of_programs_behind_an_end_takes_work_in_step_with_its_length() {
    let work_for = |links: usize| {
        let link = [program(), EMPTY_7Z_ARCHIVE.to_vec()].concat();
        let (_, report) = scanned(&[RTF, &link.repeat(links)].concat());
        (report.work_spent, report)
    };
    let (_, short) = work_for(3);
    assert!(short.not_scanned.is_empty(), "{short:?}");
    let mut before = work_for(64).0;
    for links in [128, 256, 512] {
        let (work, report) = work_for(links);
        assert!(!report.not_scanned.is_empty(), "{links}");
        assert!(
            work < before * 5 / 2,
            "{links} links: {before} units, then {work}"
        );
        before = work;
    }
}
