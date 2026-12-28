use debar_formats::FormatModule;
use debar_image::{
    ByteSet, Category, EmbeddedObject, EngineFeature, FoundAtAnOffset, FoundBy, HeldStarts, Hosts,
    Image, ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_scan::{
    Completion, FinishedObject, FormatModules, NotScannedRecords, ObjectObserver, ScanReport,
    ScanSettings, ScanTime, Unobserved, scan_with_modules,
};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const CABINET_MARK: &[u8] = b"ISc(";
const MAGICS: [(u32, &[u8], ObjectKind); 33] = [
    (
        0,
        b"(This file must be converted with BinHex 4.0)",
        ObjectKind::BinHex,
    ),
    (8, b"\x19\x04\x00\x10", ObjectKind::SymbianInstaller),
    (0, b"\x7a\x1a\x20\x10", ObjectKind::SymbianInstaller),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ObjectKind::Ole2),
    (0, b"InstallShield\0", ObjectKind::InstallShieldMsi),
    (0, b"EGGA", ObjectKind::Egg),
    (0, b"begin ", ObjectKind::Uuencoded),
    (0, b"\xb6\xb9\xac\xae\xfe\xff\xff\xff", ObjectKind::CryptFf),
    (0, b"ALZ\x01", ObjectKind::Alz),
    (
        0,
        b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3",
        ObjectKind::OneNote,
    ),
    (0, b"7z\xbc\xaf\x27\x1c", ObjectKind::SevenZip),
    (0, b"Rar!", ObjectKind::Rar),
    (0, b"RE~^", ObjectKind::Rar),
    (0, b"MSCF\0\0\0\0", ObjectKind::MicrosoftCabinet),
    (257, b"ustar", ObjectKind::PosixTar),
    (0, b"[aliases]", ObjectKind::PosixTar),
    (0, b"\xc7\x71", ObjectKind::CpioOld),
    (0, b"\x71\xc7", ObjectKind::CpioOld),
    (0, b"070707", ObjectKind::CpioOdc),
    (0, b"070701", ObjectKind::CpioNewc),
    (0, b"070702", ObjectKind::CpioCrc),
    (
        0,
        b"<?xml version='1.0'?><w:wordDocument",
        ObjectKind::XmlWord,
    ),
    (0, b"<?xml version='1.0'?><HWPML", ObjectKind::XmlHangul),
    (
        0,
        b"<?xml version='1.0'?><xdp:xdp",
        ObjectKind::XmlDataPackage,
    ),
    (0, b"xar!", ObjectKind::Xar),
    (
        4,
        b"\xef\xbe\xad\xdeNullsoftInst",
        ObjectKind::NullsoftInstaller,
    ),
    (0, b"SZDD", ObjectKind::MicrosoftSzdd),
    (
        0,
        b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA0",
        ObjectKind::AutoIt,
    ),
    (2, b"-lh", ObjectKind::Lha),
    (0, b"\x78\x9f\x3e\x22", ObjectKind::Tnef),
    (
        0,
        b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05",
        ObjectKind::Hangul3,
    ),
    (0, b"\x60\xea", ObjectKind::Arj),
    (0, b"PK\x03\x04", ObjectKind::Zip),
];

const MAGICS_OF_COMPRESSED_STREAMS: [(u32, &[u8], ObjectKind); 4] = [
    (0, b"\x1f\x8b\x08", ObjectKind::Gzip),
    (0, b"BZh", ObjectKind::Bzip2),
    (0, b"%PDF-", ObjectKind::Pdf),
    (0, b"CWS", ObjectKind::Flash),
];

const KINDS_OF_THE_IMAGE: [ObjectKind; 38] = [
    ObjectKind::Uuencoded,
    ObjectKind::CryptFf,
    ObjectKind::BinHex,
    ObjectKind::SymbianInstaller,
    ObjectKind::Hangul3,
    ObjectKind::Ole2,
    ObjectKind::InstallShieldMsi,
    ObjectKind::InstallShieldCabinet,
    ObjectKind::Egg,
    ObjectKind::Alz,
    ObjectKind::OneNote,
    ObjectKind::SevenZip,
    ObjectKind::Rar,
    ObjectKind::MicrosoftCabinet,
    ObjectKind::PosixTar,
    ObjectKind::OldTar,
    ObjectKind::CpioOld,
    ObjectKind::CpioOdc,
    ObjectKind::CpioNewc,
    ObjectKind::CpioCrc,
    ObjectKind::Xar,
    ObjectKind::NullsoftInstaller,
    ObjectKind::Untyped,
    ObjectKind::XmlWord,
    ObjectKind::XmlHangul,
    ObjectKind::XmlDataPackage,
    ObjectKind::MicrosoftSzdd,
    ObjectKind::AutoIt,
    ObjectKind::Lha,
    ObjectKind::Tnef,
    ObjectKind::Arj,
    ObjectKind::Zip,
    ObjectKind::Text,
    ObjectKind::Script,
    ObjectKind::TextUtf8,
    ObjectKind::TextUtf16LittleEndian,
    ObjectKind::TextUtf16BigEndian,
    ObjectKind::BinaryData,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Knowing {
    ArchivesAndDocuments,
    CompressedStreamsToo,
}

fn image_knowing_each_format(knowing: Knowing) -> Vec<u8> {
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
    let compressed_streams: &[(u32, &[u8], ObjectKind)] = match knowing {
        Knowing::ArchivesAndDocuments => &[],
        Knowing::CompressedStreamsToo => &MAGICS_OF_COMPRESSED_STREAMS,
    };
    if knowing == Knowing::CompressedStreamsToo {
        builder.set_engine_features(&EngineFeature::ALL);
    }
    for (offset, magic, kind) in MAGICS.iter().chain(compressed_streams).copied() {
        builder.add_type_magic(MagicTable::Files, offset, magic, kind);
    }
    let kinds = compressed_streams.iter().map(|(_, _, kind)| *kind);
    for kind in KINDS_OF_THE_IMAGE.into_iter().chain(kinds) {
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

#[derive(Default)]
pub struct EveryObject(pub Vec<Vec<u8>>);

impl ObjectObserver for EveryObject {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
        object.bytes.read_at(0, &mut bytes).unwrap();
        self.0.push(bytes);
    }
}

pub fn scanned_keeping(
    not_scanned: NotScannedRecords,
    module: &dyn FormatModule,
    document: &[u8],
    longest_scan: Option<ScanTime>,
) -> ScanReport {
    scanned_before(&mut Unobserved, not_scanned, module, document, longest_scan)
}

pub fn scanned_before(
    observer: &mut dyn ObjectObserver,
    not_scanned: NotScannedRecords,
    module: &dyn FormatModule,
    document: &[u8],
    longest_scan: Option<ScanTime>,
) -> ScanReport {
    let settings = settings(not_scanned, longest_scan);
    scanned_with(
        observer,
        Knowing::ArchivesAndDocuments,
        &settings,
        module,
        document,
    )
}

pub fn objects_found_in_compressed_streams_by(
    module: &dyn FormatModule,
    document: &[u8],
) -> Vec<Vec<u8>> {
    let mut objects = EveryObject::default();
    let settings = settings(NotScannedRecords::Kept, None);
    scanned_with(
        &mut objects,
        Knowing::CompressedStreamsToo,
        &settings,
        module,
        document,
    );
    objects.0
}

fn settings(
    not_scanned: NotScannedRecords,
    longest_scan: Option<ScanTime>,
) -> ScanSettings<'static> {
    let mut settings = ScanSettings {
        not_scanned,
        ..ScanSettings::default()
    };
    settings.limits.longest_scan = longest_scan;
    settings
}

fn scanned_with(
    observer: &mut dyn ObjectObserver,
    knowing: Knowing,
    settings: &ScanSettings<'_>,
    module: &dyn FormatModule,
    document: &[u8],
) -> ScanReport {
    let image = image_knowing_each_format(knowing);
    let image = Image::open(&image).unwrap();
    let report = scan_with_modules(
        &image,
        &document,
        settings,
        FormatModules::new(&[module]),
        observer,
    );
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    report
}
