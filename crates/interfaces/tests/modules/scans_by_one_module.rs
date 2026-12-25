use debar_formats::FormatModule;
use debar_image::{
    ByteSet, Category, EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, Image,
    ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded, OwnBytes,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    Completion, FormatModules, NotScannedRecords, ScanReport, ScanSettings, ScanTime, Unobserved,
    scan_with_modules,
};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const CABINET_MARK: &[u8] = b"ISc(";
const MAGICS: [(u32, &[u8], ObjectKind); 12] = [
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ObjectKind::Ole2),
    (0, b"InstallShield\0", ObjectKind::InstallShieldMsi),
    (0, b"SZDD", ObjectKind::MicrosoftSzdd),
    (
        0,
        b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA0",
        ObjectKind::AutoIt,
    ),
    (2, b"-lh", ObjectKind::Lha),
    (0, b"7z\xbc\xaf\x27\x1c", ObjectKind::SevenZip),
    (0, b"\x78\x9f\x3e\x22", ObjectKind::Tnef),
    (
        0,
        b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05",
        ObjectKind::Hangul3,
    ),
    (0, b"\x60\xea", ObjectKind::Arj),
    (0, b"Rar!", ObjectKind::Rar),
    (0, b"RE~^", ObjectKind::Rar),
    (0, b"PK\x03\x04", ObjectKind::Zip),
];

fn image_knowing_each_format() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    let opened_where_it_starts = FoundAtAnOffset::Embedded {
        object: EmbeddedObject {
            scanned_as: ObjectKind::InstallShieldMsi,
            starts_before_the_match: 0,
            recorded: OffsetsRecorded::UpToTheTypingRulesCount,
            held_starts: HeldStarts::CompletingStartFirst,
        },
        hosts: Hosts::Any,
    };
    for (offset, magic, kind) in MAGICS {
        builder.add_type_magic(MagicTable::Files, offset, magic, kind);
    }
    for kind in [
        ObjectKind::Hangul3,
        ObjectKind::Ole2,
        ObjectKind::InstallShieldMsi,
        ObjectKind::InstallShieldCabinet,
        ObjectKind::MicrosoftSzdd,
        ObjectKind::AutoIt,
        ObjectKind::Lha,
        ObjectKind::SevenZip,
        ObjectKind::Tnef,
        ObjectKind::Arj,
        ObjectKind::Rar,
        ObjectKind::Zip,
        ObjectKind::Text,
        ObjectKind::Script,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ] {
        let only_debar_finds_it = kind == ObjectKind::InstallShieldCabinet;
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank {
                    left_for_the_full_scan: only_debar_finds_it,
                    found_by: if only_debar_finds_it {
                        FoundBy::DebarAlone
                    } else {
                        FoundBy::TheReference
                    },
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: kind == ObjectKind::BinaryData,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: only_debar_finds_it.then(|| opened_where_it_starts.clone()),
                executable: false,
            },
        );
    }
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: CABINET_MARK
                    .iter()
                    .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                    .collect(),
                after: None,
            },
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::InstallShieldCabinet,
                required: None,
            }),
        })
        .unwrap();
    builder.finish().unwrap()
}

pub fn scanned_by(
    module: &dyn FormatModule,
    document: &[u8],
    longest_scan: Option<ScanTime>,
) -> ScanReport {
    scanned_keeping(NotScannedRecords::Kept, module, document, longest_scan)
}

pub fn scanned_keeping(
    not_scanned: NotScannedRecords,
    module: &dyn FormatModule,
    document: &[u8],
    longest_scan: Option<ScanTime>,
) -> ScanReport {
    let image = image_knowing_each_format();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        not_scanned,
        ..ScanSettings::default()
    };
    settings.limits.longest_scan = longest_scan;
    let report = scan_with_modules(
        &image,
        &document,
        &settings,
        FormatModules::new(&[module]),
        &mut Unobserved,
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    report
}
