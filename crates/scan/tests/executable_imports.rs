#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_image::{
    ByteSet, Category, Digest, EngineFeature, HashPurpose, HashSignature, HashedSize, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, ObjectKind, OwnBytes, RecognitionRank,
    SignatureGroup, TypingRules,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_scan::{
    FinishedObject, Limit, Limits, Matching, ObjectObserver, ScanReport, ScanSettings, Sight,
    Sighting, Verdict, scan,
};

const TEXT: &str = "a.f,a.ord7";
const SECTION: u32 = 0x1000;

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

fn importing_program() -> Vec<u8> {
    let mut bytes = vec![0; 0x600];
    put(&mut bytes, 0, b"MZ\x90\0");
    put(&mut bytes, 0x3c, &0x80u32.to_le_bytes());
    put(&mut bytes, 0x80, b"PE\0\0");
    put(&mut bytes, 0x86, &1u16.to_le_bytes());
    put(&mut bytes, 0x94, &0xe0u16.to_le_bytes());
    put(&mut bytes, 0x98, &0x10bu16.to_le_bytes());
    for (at, field) in [
        (0x98 + 16, SECTION),
        (0x98 + 32, 0x1000),
        (0x98 + 36, 0x200),
        (0x98 + 60, 0x200),
        (0x98 + 92, 16),
        (0x98 + 104, SECTION),
        (0x98 + 108, 40),
        (0x178 + 8, 0x400),
        (0x178 + 12, SECTION),
        (0x178 + 16, 0x400),
        (0x178 + 20, 0x200),
        (0x200 + 12, SECTION + 0x40),
        (0x200 + 16, SECTION + 0x50),
        (0x250, SECTION + 0x60),
        (0x254, 0x8000_0007),
    ] {
        put(&mut bytes, at, &field.to_le_bytes());
    }
    put(&mut bytes, 0x240, b"a.dll");
    put(&mut bytes, 0x262, b"f");
    bytes
}

fn digests_of(text: &str) -> ObjectDigests {
    let need = DigestNeed {
        md5: true,
        sha1: true,
        sha256: true,
    };
    ObjectDigests::of(text.as_bytes(), need)
}

fn image_listing(listed: &[(HashedSize, Digest, &str)], features: &[EngineFeature]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    for (kind, executable) in [
        (ObjectKind::BinaryData, false),
        (ObjectKind::WindowsExecutable, true),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable,
            },
        );
    }
    builder.set_engine_features(features);
    let unmatched = (
        HashPurpose::WholeObjectDetection,
        (HashedSize::Exactly(1), Digest::Md5([1; 16]), "Test.File"),
    );
    let imports = listed
        .iter()
        .map(|listed| (HashPurpose::ExecutableImportDetection, *listed));
    for (purpose, (size, digest, name)) in imports.chain([unmatched]) {
        builder
            .add_hash_signature(&HashSignature {
                purpose,
                category: Category::Malware,
                size,
                digest,
                name,
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

#[derive(Default)]
struct ImportsHashed(Vec<u64>);

impl ObjectObserver for ImportsHashed {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        if let Sight::ImportsHashed { text_length, .. } = sighting.sight {
            self.0.push(text_length);
        }
    }
}

fn scanned(image: &[u8], object: &[u8], settings: &ScanSettings<'_>) -> (ScanReport, Vec<u64>) {
    let image = Image::open(image).unwrap();
    let mut hashed = ImportsHashed::default();
    let report = scan(&image, &object, settings, &mut hashed);
    (report, hashed.0)
}

fn every_match() -> ScanSettings<'static> {
    ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    }
}

fn names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect()
}

const ON: [EngineFeature; 1] = [EngineFeature::ExecutableImportHashes];

#[test]
fn a_program_is_detected_by_the_length_and_each_digest_of_its_imports_text() {
    let digests = digests_of(TEXT);
    let of_another = digests_of("a.f");
    let length = HashedSize::Exactly(10);
    let image = image_listing(
        &[
            (length, Digest::Md5(digests.md5.unwrap()), "Test.Md5"),
            (length, Digest::Sha1(digests.sha1.unwrap()), "Test.Sha1"),
            (
                HashedSize::Any,
                Digest::Sha256(digests.sha256.unwrap()),
                "Test.AnyLength",
            ),
            (
                HashedSize::Exactly(11),
                Digest::Sha256(digests.sha256.unwrap()),
                "Test.AnotherLength",
            ),
            (length, Digest::Md5(of_another.md5.unwrap()), "Test.Another"),
        ],
        &ON,
    );
    let program = importing_program();

    let (report, hashed) = scanned(&image, &program, &every_match());
    assert_eq!(names(&report), ["Test.Md5", "Test.Sha1", "Test.AnyLength"]);
    assert_eq!(hashed, [10]);

    let (report, _) = scanned(&image, &program, &ScanSettings::default());
    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert_eq!(names(&report), ["Test.Md5"]);
}

#[test]
fn a_table_naming_nothing_is_detected_only_by_a_hash_of_any_length() {
    let mut program = importing_program();
    put(&mut program, 0x200 + 12, &[0; 4]);
    let image = image_listing(
        &[(
            HashedSize::Any,
            Digest::Md5(digests_of("").md5.unwrap()),
            "Test.Nothing",
        )],
        &ON,
    );

    let (report, _) = scanned(&image, &program, &every_match());

    assert_eq!(names(&report), ["Test.Nothing"]);
}

#[test]
fn no_import_is_read_without_such_a_signature_or_with_the_check_switched_off() {
    let listed = [(
        HashedSize::Any,
        Digest::Md5(digests_of(TEXT).md5.unwrap()),
        "Test.Imports",
    )];
    let program = importing_program();
    let work = |listed: &[(HashedSize, Digest, &str)], features: &[EngineFeature]| {
        let image = image_listing(listed, features);
        let (report, hashed) = scanned(&image, &program, &every_match());
        (report.work_spent, hashed.len())
    };
    let (work_reading_them, times) = work(&listed, &ON);

    assert_eq!(times, 1);
    assert_eq!(work(&[], &ON), work(&[], &[]));
    assert_eq!(work(&listed, &[]), work(&[], &[]));
    assert!(work(&[], &[]).0 < work_reading_them);
}

#[test]
fn a_program_naming_more_functions_than_the_limit_is_not_hashed_and_says_so() {
    let image = image_listing(
        &[(
            HashedSize::Any,
            Digest::Md5(digests_of(TEXT).md5.unwrap()),
            "Test.Imports",
        )],
        &ON,
    );
    let program = importing_program();
    let within = |most_executable_imports: u64| {
        let settings = ScanSettings {
            limits: Limits {
                most_executable_imports,
                ..Limits::default()
            },
            ..every_match()
        };
        let (report, _) = scanned(&image, &program, &settings);
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        (names(&report).len(), limits)
    };

    assert_eq!(within(2), (1, vec![]));
    assert_eq!(within(1), (0, vec![Limit::ExecutableImports]));
}
