#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use debar_image::{
    ByteSet, Category, Digest, EngineFeature, HashPurpose, HashSignature, HashedSize, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, ObjectKind, OwnBytes, RecognitionRank,
    SignatureGroup, TypingRules,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_scan::{Completion, Matching, ScanSettings, Unobserved, Verdict, scan};

const GENERIC: SignatureGroup = SignatureGroup(0);
const EXECUTABLES: SignatureGroup = SignatureGroup(1);
const NEW_HEADER_AT: usize = 0x80;
const PE32: u16 = 0x10b;
const PE32_PLUS: u16 = 0x20b;
const NOTHING: [&str; 0] = [];

#[derive(Clone)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_pointer: u32,
    raw_size: u32,
}

#[derive(Clone)]
struct Pe {
    optional_magic: u16,
    entry_point_address: u32,
    file_alignment: u32,
    sections: Vec<Section>,
    length: usize,
}

impl Pe {
    fn new() -> Self {
        Self {
            optional_magic: PE32,
            entry_point_address: 0x1010,
            file_alignment: 0x200,
            sections: vec![
                Section {
                    virtual_address: 0x1000,
                    virtual_size: 0x200,
                    raw_pointer: 0x200,
                    raw_size: 0x200,
                },
                Section {
                    virtual_address: 0x2000,
                    virtual_size: 0x400,
                    raw_pointer: 0x400,
                    raw_size: 0x400,
                },
            ],
            length: 0x800,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..self.length.max(0x400))
            .map(|at| (at / 0x100) as u8 ^ (at as u8).wrapping_mul(31))
            .collect();
        bytes[..0x200].fill(0);
        let optional_header_bytes: u16 = if self.optional_magic == PE32_PLUS {
            0xf0
        } else {
            0xe0
        };
        let mut put = |at: usize, field: &[u8]| bytes[at..at + field.len()].copy_from_slice(field);
        put(0, b"MZ");
        put(0x3c, &(NEW_HEADER_AT as u32).to_le_bytes());
        put(NEW_HEADER_AT, b"PE\0\0");
        put(
            NEW_HEADER_AT + 6,
            &(self.sections.len() as u16).to_le_bytes(),
        );
        put(NEW_HEADER_AT + 20, &optional_header_bytes.to_le_bytes());
        let optional = NEW_HEADER_AT + 24;
        put(optional, &self.optional_magic.to_le_bytes());
        put(optional + 16, &self.entry_point_address.to_le_bytes());
        put(optional + 32, &0x1000u32.to_le_bytes());
        put(optional + 36, &self.file_alignment.to_le_bytes());
        put(optional + 60, &0x200u32.to_le_bytes());
        let directories_count_at = if self.optional_magic == PE32_PLUS {
            108
        } else {
            92
        };
        put(optional + directories_count_at, &16u32.to_le_bytes());
        let table = optional + usize::from(optional_header_bytes);
        for (index, section) in self.sections.iter().enumerate() {
            let at = table + index * 40;
            put(at + 8, &section.virtual_size.to_le_bytes());
            put(at + 12, &section.virtual_address.to_le_bytes());
            put(at + 16, &section.raw_size.to_le_bytes());
            put(at + 20, &section.raw_pointer.to_le_bytes());
        }
        bytes.truncate(self.length);
        bytes
    }
}

fn md5_of(bytes: &[u8]) -> Digest {
    let need = DigestNeed {
        md5: true,
        ..DigestNeed::default()
    };
    Digest::Md5(ObjectDigests::of(bytes, need).md5.unwrap())
}

fn sha256_of(bytes: &[u8]) -> Digest {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Digest::Sha256(ObjectDigests::of(bytes, need).sha256.unwrap())
}

struct Listed {
    purpose: HashPurpose,
    size: HashedSize,
    digest: Digest,
    name: &'static str,
}

fn section(name: &'static str, bytes: &[u8]) -> Listed {
    Listed {
        purpose: HashPurpose::ExecutableSectionDetection,
        size: HashedSize::Exactly(bytes.len() as u32),
        digest: md5_of(bytes),
        name,
    }
}

fn image(listed: &[Listed], section_hashes_on: bool) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    for (kind, groups, executable) in [
        (ObjectKind::BinaryData, vec![GENERIC], false),
        (
            ObjectKind::WindowsExecutable,
            vec![GENERIC, EXECUTABLES],
            true,
        ),
    ] {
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
                executable,
            },
        );
    }
    if section_hashes_on {
        builder.set_engine_features(&[EngineFeature::ExecutableSectionHashes]);
    }
    for entry in listed {
        builder
            .add_hash_signature(&HashSignature {
                purpose: entry.purpose,
                category: Category::Malware,
                size: entry.size,
                digest: entry.digest,
                name: entry.name,
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

struct Scanned {
    verdict: Verdict,
    names: Vec<String>,
    work_spent: u64,
}

fn scanned(image: &[u8], object: &[u8], matching: Matching) -> Scanned {
    let image = Image::open(image).unwrap();
    let settings = ScanSettings {
        matching,
        ..ScanSettings::default()
    };
    let report = scan(&image, &object, &settings, &mut Unobserved);
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.completion
    );
    Scanned {
        verdict: report.verdict,
        names: report
            .reported
            .into_iter()
            .map(|reported| reported.name)
            .collect(),
        work_spent: report.work_spent,
    }
}

fn every_name(listed: &[Listed], object: &[u8]) -> Vec<String> {
    scanned(&image(listed, true), object, Matching::EveryMatch).names
}

#[test]
fn a_section_whose_size_and_digest_are_listed_is_detected() {
    let object = Pe::new().bytes();
    let image = image(&[section("Test.Section", &object[0x400..0x800])], true);

    let found = scanned(&image, &object, Matching::FirstMatch);

    assert_eq!(found.verdict, Verdict::StrongIndicator);
    assert_eq!(found.names, ["Test.Section"]);
}

#[test]
fn a_listed_digest_at_another_size_is_not_detected() {
    let object = Pe::new().bytes();
    let listed = Listed {
        size: HashedSize::Exactly(0x401),
        ..section("Test.Section", &object[0x400..0x800])
    };

    assert_eq!(every_name(&[listed], &object), NOTHING);
}

#[test]
fn a_section_listed_at_any_size_is_detected() {
    let object = Pe::new().bytes();
    let listed = Listed {
        size: HashedSize::Any,
        ..section("Test.AnySize", &object[0x200..0x400])
    };

    assert_eq!(every_name(&[listed], &object), ["Test.AnySize"]);
}

#[test]
fn a_section_is_looked_up_by_its_sha256_too() {
    let object = Pe::new().bytes();
    let listed = Listed {
        digest: sha256_of(&object[0x200..0x400]),
        ..section("Test.Sha256", &object[0x200..0x400])
    };

    assert_eq!(every_name(&[listed], &object), ["Test.Sha256"]);
}

#[test]
fn sections_are_reported_after_the_whole_object_in_section_order() {
    let object = Pe::new().bytes();
    let listed = [
        section("Test.Second", &object[0x400..0x800]),
        section("Test.First", &object[0x200..0x400]),
        Listed {
            purpose: HashPurpose::WholeObjectDetection,
            ..section("Test.Whole", &object)
        },
    ];

    assert_eq!(
        every_name(&listed, &object),
        ["Test.Whole", "Test.First", "Test.Second"]
    );
    assert_eq!(
        scanned(&image(&listed, true), &object, Matching::FirstMatch).names,
        ["Test.Whole"]
    );
}

#[test]
fn no_section_is_looked_up_when_the_image_switches_section_hashes_off() {
    let object = Pe::new().bytes();
    let image = image(&[section("Test.Section", &object[0x400..0x800])], false);

    assert_eq!(
        scanned(&image, &object, Matching::EveryMatch).names,
        NOTHING
    );
}

#[test]
fn a_section_is_hashed_from_its_aligned_start_over_its_aligned_size() {
    let mut pe = Pe::new();
    pe.sections[1].raw_pointer = 0x410;
    pe.sections[1].raw_size = 0x1f0;
    let object = pe.bytes();

    assert_eq!(
        every_name(
            &[
                section("Test.Aligned", &object[0x400..0x600]),
                section("Test.Declared", &object[0x410..0x600]),
            ],
            &object
        ),
        ["Test.Aligned"]
    );
}

#[test]
fn a_section_running_past_the_end_is_hashed_up_to_the_end() {
    let mut pe = Pe::new();
    pe.length = 0x700;
    let object = pe.bytes();

    assert_eq!(
        every_name(&[section("Test.Cut", &object[0x400..0x700])], &object),
        ["Test.Cut"]
    );
}

#[test]
fn a_section_starting_beyond_the_end_leaves_the_others_hashed() {
    let mut pe = Pe::new();
    pe.sections.insert(
        1,
        Section {
            virtual_address: 0x8000_0000,
            virtual_size: 0x200,
            raw_pointer: 0x4000,
            raw_size: 0x200,
        },
    );
    let object = pe.bytes();

    assert_eq!(
        every_name(
            &[
                section("Test.First", &object[0x200..0x400]),
                section("Test.Last", &object[0x400..0x800]),
            ],
            &object
        ),
        ["Test.First", "Test.Last"]
    );
}

#[test]
fn a_section_with_no_bytes_in_the_file_is_never_looked_up() {
    let mut pe = Pe::new();
    pe.sections.push(Section {
        virtual_address: 0x3000,
        virtual_size: 0x200,
        raw_pointer: 0x400,
        raw_size: 0,
    });
    let object = pe.bytes();
    let empty = Listed {
        size: HashedSize::Exactly(0),
        ..section("Test.Empty", &[])
    };

    assert_eq!(every_name(&[empty], &object), NOTHING);
}

#[test]
fn a_64_bit_executable_has_its_sections_hashed() {
    let mut pe = Pe::new();
    pe.optional_magic = PE32_PLUS;
    let object = pe.bytes();

    assert_eq!(
        every_name(&[section("Test.Wide", &object[0x400..0x800])], &object),
        ["Test.Wide"]
    );
}

#[test]
fn no_section_is_hashed_when_the_entry_point_cannot_be_placed() {
    let mut pe = Pe::new();
    pe.entry_point_address = 0x9000;
    let object = pe.bytes();

    assert_eq!(
        every_name(&[section("Test.Section", &object[0x400..0x800])], &object),
        NOTHING
    );
}

#[test]
fn a_section_is_hashed_only_when_an_entry_of_its_size_is_listed() {
    let object = Pe::new().bytes();
    let unlisted_size = Listed {
        size: HashedSize::Exactly(0x123),
        ..section("Test.Elsewhere", &object[0x400..0x800])
    };
    let listed_size = Listed {
        digest: md5_of(b"another section"),
        ..section("Test.Elsewhere", &object[0x400..0x800])
    };

    let without = scanned(
        &image(&[unlisted_size], true),
        &object,
        Matching::EveryMatch,
    );
    let with = scanned(&image(&[listed_size], true), &object, Matching::EveryMatch);

    assert_eq!(with.names, NOTHING);
    assert_eq!(with.work_spent - without.work_spent, 0x400);
}
