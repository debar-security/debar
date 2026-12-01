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
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, LayerId, Limit, Limits, Matching, ObjectBytes, ObjectObserver,
    ScanSettings, ScanTime, Unobserved, Verdict, scan,
};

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
    category: Category,
    size: HashedSize,
    digest: Digest,
    name: &'static str,
}

fn section(name: &'static str, bytes: &[u8]) -> Listed {
    Listed {
        purpose: HashPurpose::ExecutableSectionDetection,
        category: Category::Malware,
        size: HashedSize::Exactly(bytes.len() as u32),
        digest: md5_of(bytes),
        name,
    }
}

fn image(listed: &[Listed], section_hashes_on: bool) -> Vec<u8> {
    if section_hashes_on {
        image_with(listed, &[EngineFeature::ExecutableSectionHashes])
    } else {
        image_with(listed, &[])
    }
}

fn image_with(listed: &[Listed], features: &[EngineFeature]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    builder.add_type_magic(MagicTable::Files, 257, b"ustar", ObjectKind::PosixTar);
    for (kind, groups, executable) in [
        (ObjectKind::BinaryData, vec![GENERIC], false),
        (ObjectKind::PosixTar, vec![GENERIC], false),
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
    builder.set_engine_features(features);
    for entry in listed {
        builder
            .add_hash_signature(&HashSignature {
                purpose: entry.purpose,
                category: entry.category,
                size: entry.size,
                digest: entry.digest,
                name: entry.name,
                indicator: match entry.category {
                    Category::Malware => Indicator::Strong,
                    Category::PotentiallyUnwanted => Indicator::PotentiallyUnwanted,
                },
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
    let settings = ScanSettings {
        matching,
        ..ScanSettings::default()
    };
    scanned_with(image, object, &settings)
}

fn scanned_within(image: &[u8], object: &[u8], matching: Matching, limits: Limits) -> Scanned {
    let settings = ScanSettings {
        matching,
        limits,
        ..ScanSettings::default()
    };
    scanned_with(image, object, &settings)
}

fn scanned_with(image: &[u8], object: &[u8], settings: &ScanSettings<'_>) -> Scanned {
    let image = Image::open(image).unwrap();
    let report = scan(&image, &object, settings, &mut Unobserved);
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
fn a_section_with_no_bytes_in_the_file_is_never_hashed_even_for_an_any_size_entry() {
    let mut pe = Pe::new();
    pe.sections[1].raw_size = 0;
    let object = pe.bytes();
    let empty_at_any_size = Listed {
        size: HashedSize::Any,
        ..section("Test.EmptyAnySize", &[])
    };

    assert_eq!(
        every_name(
            &[
                section("Test.First", &object[0x200..0x400]),
                empty_at_any_size
            ],
            &object
        ),
        ["Test.First"]
    );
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
fn hashing_a_section_spends_none_of_the_scan_time() {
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
    assert_eq!(with.work_spent, without.work_spent);
}

#[test]
fn a_listed_section_after_many_long_listed_sections_is_detected_past_the_scan_time_limit() {
    const PADDING_SECTIONS: u32 = 3;
    const LENGTH: u32 = 0x4000;
    let mut pe = Pe::new();
    pe.length = LENGTH as usize;
    pe.sections = (1..=PADDING_SECTIONS)
        .map(|index| Section {
            virtual_address: 0x1000 * index,
            virtual_size: LENGTH - 0x200 * index,
            raw_pointer: 0x200 * index,
            raw_size: LENGTH - 0x200 * index,
        })
        .chain([Section {
            virtual_address: 0x10_0000,
            virtual_size: 0x200,
            raw_pointer: LENGTH - 0x200,
            raw_size: 0x200,
        }])
        .collect();
    let object = pe.bytes();
    let mut listed: Vec<Listed> = (1..=PADDING_SECTIONS)
        .map(|index| Listed {
            digest: md5_of(b"no section of this file"),
            ..section("Test.Padding", &object[(0x200 * index) as usize..])
        })
        .collect();
    listed.push(section("Test.Real", &object[(LENGTH - 0x200) as usize..]));
    let one_millisecond = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(1)),
        ..Limits::default()
    };

    let found = scanned_within(
        &image(&listed, true),
        &object,
        Matching::EveryMatch,
        one_millisecond,
    );

    assert_eq!(found.names, ["Test.Real"]);
}

#[test]
fn potentially_unwanted_section_entries_are_looked_up_only_when_asked_for() {
    let object = Pe::new().bytes();
    let listed = [
        Listed {
            category: Category::PotentiallyUnwanted,
            ..section("Test.Unwanted", &object[0x200..0x400])
        },
        Listed {
            category: Category::PotentiallyUnwanted,
            ..section("Test.UnwantedSecond", &object[0x400..0x800])
        },
    ];
    let image = image(&listed, true);
    let asking = |potentially_unwanted| ScanSettings {
        matching: Matching::EveryMatch,
        potentially_unwanted,
        ..ScanSettings::default()
    };

    assert_eq!(scanned_with(&image, &object, &asking(false)).names, NOTHING);
    assert_eq!(
        scanned_with(&image, &object, &asking(true)).names,
        ["Test.Unwanted", "Test.UnwantedSecond"]
    );
}

#[test]
fn every_hashed_window_takes_the_fallback_file_alignment_when_any_section_falls_back() {
    let mut pe = Pe::new();
    pe.file_alignment = 0x1000;
    pe.sections = vec![
        Section {
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            raw_pointer: 0x400,
            raw_size: 0x200,
        },
        Section {
            virtual_address: 0x2000,
            virtual_size: 0x1000,
            raw_pointer: 0x600,
            raw_size: 0x200,
        },
    ];
    let object = pe.bytes();

    assert_eq!(
        every_name(
            &[
                section("Test.Fallback", &object[0x400..0x600]),
                section("Test.NoFallback", &object[0..0x800]),
            ],
            &object
        ),
        ["Test.Fallback"]
    );
}

#[test]
fn sections_sharing_a_start_are_each_hashed_over_their_own_length() {
    const LENGTH: u32 = 0x3_0200;
    let mut pe = Pe::new();
    pe.length = LENGTH as usize;
    let sharing_a_start = |index: u32, raw_size: u32| Section {
        virtual_address: 0x1000 * index,
        virtual_size: raw_size,
        raw_pointer: 0x200,
        raw_size,
    };
    pe.sections = vec![
        sharing_a_start(1, LENGTH - 0x200),
        sharing_a_start(0x40, 0x200),
        sharing_a_start(0x41, 0x2_0000),
        sharing_a_start(0x60, 0x200),
        sharing_a_start(0x61, 0x2_0200),
    ];
    let object = pe.bytes();
    let at = |end: u32| &object[0x200..end as usize];

    assert_eq!(
        every_name(
            &[
                section("Test.Short", at(0x400)),
                section("Test.AtAChunk", at(0x2_0200)),
                section("Test.PastAChunk", at(0x2_0400)),
                section("Test.Whole", at(LENGTH)),
            ],
            &object
        ),
        [
            "Test.Whole",
            "Test.Short",
            "Test.AtAChunk",
            "Test.Short",
            "Test.PastAChunk"
        ]
    );
}

fn named(index: u32) -> &'static str {
    Box::leak(format!("Test.Section{index}").into_boxed_str())
}

fn overlapping_sections(count: u32, length: u32) -> Pe {
    let mut pe = Pe::new();
    pe.length = length as usize;
    pe.sections = (1..=count)
        .map(|index| Section {
            virtual_address: 0x1000 * index,
            virtual_size: length - 0x200 * index,
            raw_pointer: 0x200 * index,
            raw_size: length - 0x200 * index,
        })
        .collect();
    pe
}

#[test]
fn section_hashing_stops_at_its_limit_reports_it_and_keeps_what_it_found() {
    const SECTIONS: u32 = 24;
    const LENGTH: u32 = 0x4000;
    let object = overlapping_sections(SECTIONS, LENGTH).bytes();
    let listed: Vec<Listed> = (1..=SECTIONS)
        .map(|index| section(named(index), &object[(0x200 * index) as usize..]))
        .collect();
    let compiled = image(&listed, true);
    let image = Image::open(&compiled).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };

    let report = scan(&image, &object.as_slice(), &settings, &mut Unobserved);

    assert!(matches!(report.completion, Completion::LimitReached));
    assert!(
        report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::SectionHashBytesPerObjectByte)
    );
    let names: Vec<String> = report
        .reported
        .into_iter()
        .map(|found| found.name)
        .collect();
    assert!(names.contains(&"Test.Section1".to_owned()), "{names:?}");
    assert!(names.len() < SECTIONS as usize, "{names:?}");
}

#[test]
fn section_hashing_without_its_limit_hashes_every_section() {
    const SECTIONS: u32 = 24;
    const LENGTH: u32 = 0x4000;
    let object = overlapping_sections(SECTIONS, LENGTH).bytes();
    let listed: Vec<Listed> = (1..=SECTIONS)
        .map(|index| section(named(index), &object[(0x200 * index) as usize..]))
        .collect();
    let unlimited = Limits {
        section_hash_bytes_per_object_byte: None,
        ..Limits::default()
    };

    let found = scanned_within(
        &image(&listed, true),
        &object,
        Matching::EveryMatch,
        unlimited,
    );

    assert_eq!(found.names.len(), SECTIONS as usize);
}

#[test]
fn a_shorter_window_that_fits_the_section_hash_limit_is_hashed_and_a_longer_one_at_its_start_is_not()
 {
    const LENGTH: u32 = 0x4000;
    let mut pe = Pe::new();
    pe.length = LENGTH as usize;
    let at = |virtual_address: u32, raw_pointer: u32, raw_size: u32| Section {
        virtual_address,
        virtual_size: raw_size,
        raw_pointer,
        raw_size,
    };
    pe.sections = vec![
        at(0x1000, 0x200, 0x3000),
        at(0x10_000, 0x400, 0x200),
        at(0x20_000, 0x400, 0x3c00),
    ];
    let object = pe.bytes();
    let listed = [
        section("Test.Earlier", &object[0x200..0x3200]),
        section("Test.Shorter", &object[0x400..0x600]),
        section("Test.Longer", &object[0x400..0x4000]),
    ];
    let compiled = image(&listed, true);
    let image = Image::open(&compiled).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            section_hash_bytes_per_object_byte: Some(1),
            ..Limits::default()
        },
        ..ScanSettings::default()
    };

    let report = scan(&image, &object.as_slice(), &settings, &mut Unobserved);

    assert!(matches!(report.completion, Completion::LimitReached));
    let names: Vec<String> = report
        .reported
        .into_iter()
        .map(|found| found.name)
        .collect();
    assert_eq!(names, ["Test.Earlier", "Test.Shorter"]);
}

struct UnreadableAgain<'b>(&'b [u8]);

impl ObjectBytes for UnreadableAgain<'_> {
    fn length(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_ref().read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, _into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::Unreadable {
            offset,
            reason: std::io::Error::other("unreadable the second time"),
        })
    }
}

#[derive(Default)]
struct Cacheability(Vec<bool>);

impl ObjectObserver for Cacheability {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0.push(object.cacheable);
    }
}

#[derive(Default)]
struct Finished(Vec<(LayerId, Option<LayerId>, u32, bool)>);

impl ObjectObserver for Finished {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0
            .push((object.layer, object.parent, object.depth, object.cacheable));
    }
}

fn finished_depths_and_cacheability(
    told: &[(LayerId, Option<LayerId>, u32, bool)],
) -> Vec<(u32, bool)> {
    told.iter()
        .map(|(_, _, depth, cacheable)| (*depth, *cacheable))
        .collect()
}

fn tar_image(listed: &[Listed]) -> Vec<u8> {
    image_with(
        listed,
        &[
            EngineFeature::ExecutableSectionHashes,
            EngineFeature::ArchiveTar,
        ],
    )
}

fn tar_holding(member: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..8].copy_from_slice(b"prog.exe");
    header[100..108].copy_from_slice(b"0000644\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", member.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].fill(b' ');
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut tar = header.to_vec();
    tar.extend_from_slice(member);
    tar.resize(tar.len().div_ceil(512) * 512 + 1024, 0);
    tar
}

#[test]
fn a_tar_member_whose_sections_cannot_be_read_again_and_its_tar_are_each_reported_once_not_cacheable()
 {
    let program = Pe::new().bytes();
    let tar = tar_holding(&program);
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    let scanned = |listed: &[Listed]| {
        let compiled = tar_image(listed);
        let image = Image::open(&compiled).unwrap();
        let mut told = Finished::default();
        let report = scan(&image, &UnreadableAgain(&tar), &settings, &mut told);
        (report.completion, told.0)
    };

    let (completion, told) = scanned(&[]);
    assert!(matches!(completion, Completion::Complete), "{completion:?}");
    assert_eq!(
        finished_depths_and_cacheability(&told),
        [(1, true), (0, true)]
    );

    let (completion, told) = scanned(&[section("Test.Section", &program[0x400..0x800])]);
    assert!(
        matches!(completion, Completion::Incomplete(_)),
        "{completion:?}"
    );
    assert_eq!(
        finished_depths_and_cacheability(&told),
        [(1, false), (0, false)]
    );
    let (member, tar) = (told[0], told[1]);
    assert_eq!(member.1, Some(tar.0));
    assert_eq!(tar.1, None);
    assert_ne!(member.0, tar.0);
}

#[test]
fn a_failed_tar_members_detections_found_before_the_failure_are_in_the_verdict_and_every_match() {
    let program = Pe::new().bytes();
    let tar = tar_holding(&program);
    let whole_member = |name, category| Listed {
        purpose: HashPurpose::WholeObjectDetection,
        category,
        ..section(name, &program)
    };
    let compiled = tar_image(&[
        whole_member("Test.Member", Category::Malware),
        Listed {
            digest: sha256_of(&program),
            ..whole_member("PUA.Test.Member", Category::PotentiallyUnwanted)
        },
        section("Test.Section", &program[0x400..0x800]),
    ]);
    let image = Image::open(&compiled).unwrap();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        potentially_unwanted: true,
        ..ScanSettings::default()
    };

    let report = scan(&image, &UnreadableAgain(&tar), &settings, &mut Unobserved);

    assert!(
        matches!(report.completion, Completion::Incomplete(_)),
        "{:?}",
        report.completion
    );
    assert_eq!(report.verdict, Verdict::StrongIndicator);
    let names: Vec<String> = report
        .reported
        .into_iter()
        .map(|found| found.name)
        .collect();
    assert_eq!(names, ["Test.Member", "PUA.Test.Member"]);
}

#[test]
fn an_object_whose_sections_cannot_be_read_again_is_not_cacheable() {
    let object = Pe::new().bytes();
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };
    let scanned = |listed: &[Listed]| {
        let compiled = image(listed, true);
        let image = Image::open(&compiled).unwrap();
        let mut told = Cacheability::default();
        let report = scan(&image, &UnreadableAgain(&object), &settings, &mut told);
        (report.completion, told.0)
    };

    let (completion, told) = scanned(&[]);
    assert!(matches!(completion, Completion::Complete), "{completion:?}");
    assert_eq!(told, [true]);

    let (completion, told) = scanned(&[section("Test.Section", &object[0x400..0x800])]);
    assert!(
        matches!(completion, Completion::Incomplete(_)),
        "{completion:?}"
    );
    assert_eq!(told, [false]);
}
