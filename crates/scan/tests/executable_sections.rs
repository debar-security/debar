#![forbid(unsafe_code)]

use std::cell::Cell;

use debar_formats::{
    AccountsForItself, BUILT_IN_MODULES, BUILT_IN_MODULES_FOR_ANY_KIND, FormatModule,
    INSTALL_SHIELD_PROGRAMS, ModuleContext, ModuleError, ModuleOutput, Object, PACKED_EXECUTABLES,
    PartSource, Stage,
};
use debar_image::{
    ByteSet, Category, Digest, EngineFeature, HashPurpose, HashSignature, HashedSize, Image,
    ImageBuilder, Indicator, KindDescription, MagicTable, ObjectKind, OwnBytes, RecognitionRank,
    SignatureGroup, TypingRules,
};
use debar_matching::{DigestNeed, ExecutableSection, ObjectDigests};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, FormatModules, LayerId, Limit, Limits, Matching, NotScannedRecords,
    ObjectBytes, ObjectObserver, ScanReport, ScanSettings, ScanTime, Sight, Unobserved, Verdict,
    matched_content, scan, scan_with_modules,
};

const GENERIC: SignatureGroup = SignatureGroup(0);
const EXECUTABLES: SignatureGroup = SignatureGroup(1);
const NEW_HEADER_AT: usize = 0x80;
const PE32: u16 = 0x10b;
const PE32_PLUS: u16 = 0x20b;
const NOTHING: [&str; 0] = [];
const OVERFLOW: &str = "an offset or size overflows";

type Outcome<T = ()> = Result<T, Box<dyn std::error::Error>>;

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

fn plus(at: usize, by: usize) -> Outcome<usize> {
    Ok(at.checked_add(by).ok_or(OVERFLOW)?)
}

fn part<R: std::slice::SliceIndex<[u8], Output = [u8]>>(object: &[u8], range: R) -> Outcome<&[u8]> {
    Ok(object.get(range).ok_or("the range is outside the object")?)
}

fn from_on(object: &[u8], start: u32) -> Outcome<&[u8]> {
    part(object, usize::try_from(start)?..)
}

fn padded_start(index: u32) -> Outcome<u32> {
    Ok(index.checked_mul(0x200).ok_or(OVERFLOW)?)
}

fn virtual_address_of(index: u32) -> Outcome<u32> {
    Ok(index.checked_mul(0x1000).ok_or(OVERFLOW)?)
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

    fn section_mut(&mut self, index: usize) -> Outcome<&mut Section> {
        Ok(self.sections.get_mut(index).ok_or("no such section")?)
    }

    fn bytes(&self) -> Outcome<Vec<u8>> {
        let mut bytes: Vec<u8> = (0..self.length.max(0x400))
            .map(|at: usize| {
                let [low, high, ..] = at.to_le_bytes();
                high ^ low.wrapping_mul(31)
            })
            .collect();
        bytes.get_mut(..0x200).ok_or(OVERFLOW)?.fill(0);
        let optional_header_bytes: u16 = if self.optional_magic == PE32_PLUS {
            0xf0
        } else {
            0xe0
        };
        let mut put = |at: usize, field: &[u8]| -> Outcome {
            bytes
                .get_mut(at..plus(at, field.len())?)
                .ok_or(OVERFLOW)?
                .copy_from_slice(field);
            Ok(())
        };
        put(0, b"MZ")?;
        put(0x3c, &u32::try_from(NEW_HEADER_AT)?.to_le_bytes())?;
        put(NEW_HEADER_AT, b"PE\0\0")?;
        put(
            plus(NEW_HEADER_AT, 6)?,
            &u16::try_from(self.sections.len())?.to_le_bytes(),
        )?;
        put(
            plus(NEW_HEADER_AT, 20)?,
            &optional_header_bytes.to_le_bytes(),
        )?;
        let optional = plus(NEW_HEADER_AT, 24)?;
        put(optional, &self.optional_magic.to_le_bytes())?;
        put(plus(optional, 16)?, &self.entry_point_address.to_le_bytes())?;
        put(plus(optional, 32)?, &0x1000u32.to_le_bytes())?;
        put(plus(optional, 36)?, &self.file_alignment.to_le_bytes())?;
        put(plus(optional, 60)?, &0x200u32.to_le_bytes())?;
        let directories_count_at = if self.optional_magic == PE32_PLUS {
            108
        } else {
            92
        };
        put(plus(optional, directories_count_at)?, &16u32.to_le_bytes())?;
        let table = plus(optional, usize::from(optional_header_bytes))?;
        for (index, section) in self.sections.iter().enumerate() {
            let at = plus(table, index.checked_mul(40).ok_or(OVERFLOW)?)?;
            put(plus(at, 8)?, &section.virtual_size.to_le_bytes())?;
            put(plus(at, 12)?, &section.virtual_address.to_le_bytes())?;
            put(plus(at, 16)?, &section.raw_size.to_le_bytes())?;
            put(plus(at, 20)?, &section.raw_pointer.to_le_bytes())?;
        }
        bytes.truncate(self.length);
        Ok(bytes)
    }
}

fn md5_of(bytes: &[u8]) -> Outcome<Digest> {
    let need = DigestNeed {
        md5: true,
        ..DigestNeed::default()
    };
    Ok(Digest::Md5(
        ObjectDigests::of(bytes, need)
            .md5
            .ok_or("no MD5 was taken")?,
    ))
}

fn sha256_of(bytes: &[u8]) -> Outcome<Digest> {
    let need = DigestNeed {
        sha256: true,
        ..DigestNeed::default()
    };
    Ok(Digest::Sha256(
        ObjectDigests::of(bytes, need)
            .sha256
            .ok_or("no SHA-256 was taken")?,
    ))
}

struct Listed {
    purpose: HashPurpose,
    category: Category,
    size: HashedSize,
    digest: Digest,
    name: &'static str,
}

fn section(name: &'static str, bytes: &[u8]) -> Outcome<Listed> {
    Ok(Listed {
        purpose: HashPurpose::ExecutableSectionDetection,
        category: Category::Malware,
        size: HashedSize::Exactly(u32::try_from(bytes.len())?),
        digest: md5_of(bytes)?,
        name,
    })
}

fn image(listed: &[Listed], section_hashes_on: bool) -> Outcome<Vec<u8>> {
    if section_hashes_on {
        image_with(listed, &[EngineFeature::ExecutableSectionHashes])
    } else {
        image_with(listed, &[])
    }
}

fn image_with(listed: &[Listed], features: &[EngineFeature]) -> Outcome<Vec<u8>> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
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
        builder.add_hash_signature(&HashSignature {
            purpose: entry.purpose,
            category: entry.category,
            size: entry.size,
            digest: entry.digest,
            name: entry.name,
            indicator: match entry.category {
                Category::Malware => Indicator::Strong,
                Category::PotentiallyUnwanted => Indicator::PotentiallyUnwanted,
            },
        })?;
    }
    Ok(builder.finish()?)
}

struct Scanned {
    verdict: Verdict,
    names: Vec<String>,
    work_spent: u64,
}

fn scanned(image: &[u8], object: &[u8], matching: Matching) -> Outcome<Scanned> {
    let settings = ScanSettings {
        matching,
        ..ScanSettings::default()
    };
    scanned_with(image, object, &settings)
}

fn scanned_within(
    image: &[u8],
    object: &[u8],
    matching: Matching,
    limits: &Limits,
) -> Outcome<Scanned> {
    let settings = ScanSettings {
        matching,
        limits: *limits,
        ..ScanSettings::default()
    };
    scanned_with(image, object, &settings)
}

fn scanned_with(image: &[u8], object: &[u8], settings: &ScanSettings<'_>) -> Outcome<Scanned> {
    let image = Image::open(image)?;
    let report = scan(&image, &object, settings, &mut Unobserved);
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.completion
    );
    Ok(Scanned {
        verdict: report.verdict,
        names: report
            .reported
            .into_iter()
            .map(|reported| reported.name.to_string())
            .collect(),
        work_spent: report.work_spent,
    })
}

fn every_name(listed: &[Listed], object: &[u8]) -> Outcome<Vec<String>> {
    Ok(scanned(&image(listed, true)?, object, Matching::EveryMatch)?.names)
}

#[test]
fn a_section_whose_size_and_digest_are_listed_is_detected() -> Outcome {
    let object = Pe::new().bytes()?;
    let image = image(
        &[section("Test.Section", part(&object, 0x400..0x800)?)?],
        true,
    )?;

    let found = scanned(&image, &object, Matching::FirstMatch)?;

    assert_eq!(found.verdict, Verdict::StrongIndicator);
    assert_eq!(found.names, ["Test.Section"]);
    Ok(())
}

#[test]
fn a_listed_digest_at_another_size_is_not_detected() -> Outcome {
    let object = Pe::new().bytes()?;
    let listed = Listed {
        size: HashedSize::Exactly(0x401),
        ..section("Test.Section", part(&object, 0x400..0x800)?)?
    };

    assert_eq!(every_name(&[listed], &object)?, NOTHING);
    Ok(())
}

#[test]
fn a_section_listed_at_any_size_is_detected() -> Outcome {
    let object = Pe::new().bytes()?;
    let listed = Listed {
        size: HashedSize::Any,
        ..section("Test.AnySize", part(&object, 0x200..0x400)?)?
    };

    assert_eq!(every_name(&[listed], &object)?, ["Test.AnySize"]);
    Ok(())
}

#[test]
fn a_section_is_looked_up_by_its_sha256_too() -> Outcome {
    let object = Pe::new().bytes()?;
    let listed = Listed {
        digest: sha256_of(part(&object, 0x200..0x400)?)?,
        ..section("Test.Sha256", part(&object, 0x200..0x400)?)?
    };

    assert_eq!(every_name(&[listed], &object)?, ["Test.Sha256"]);
    Ok(())
}

#[test]
fn sections_are_reported_after_the_whole_object_in_section_order() -> Outcome {
    let object = Pe::new().bytes()?;
    let listed = [
        section("Test.Second", part(&object, 0x400..0x800)?)?,
        section("Test.First", part(&object, 0x200..0x400)?)?,
        Listed {
            purpose: HashPurpose::WholeObjectDetection,
            ..section("Test.Whole", &object)?
        },
    ];

    assert_eq!(
        every_name(&listed, &object)?,
        ["Test.Whole", "Test.First", "Test.Second"]
    );
    assert_eq!(
        scanned(&image(&listed, true)?, &object, Matching::FirstMatch)?.names,
        ["Test.Whole"]
    );
    Ok(())
}

#[test]
fn no_section_is_looked_up_when_the_image_switches_section_hashes_off() -> Outcome {
    let object = Pe::new().bytes()?;
    let image = image(
        &[section("Test.Section", part(&object, 0x400..0x800)?)?],
        false,
    )?;

    assert_eq!(
        scanned(&image, &object, Matching::EveryMatch)?.names,
        NOTHING
    );
    Ok(())
}

#[test]
fn a_section_is_hashed_from_its_aligned_start_over_its_aligned_size() -> Outcome {
    let mut pe = Pe::new();
    pe.section_mut(1)?.raw_pointer = 0x410;
    pe.section_mut(1)?.raw_size = 0x1f0;
    let object = pe.bytes()?;

    assert_eq!(
        every_name(
            &[
                section("Test.Aligned", part(&object, 0x400..0x600)?)?,
                section("Test.Declared", part(&object, 0x410..0x600)?)?,
            ],
            &object
        )?,
        ["Test.Aligned"]
    );
    Ok(())
}

#[test]
fn a_section_running_past_the_end_is_hashed_up_to_the_end() -> Outcome {
    let mut pe = Pe::new();
    pe.length = 0x700;
    let object = pe.bytes()?;

    assert_eq!(
        every_name(
            &[section("Test.Cut", part(&object, 0x400..0x700)?)?],
            &object
        )?,
        ["Test.Cut"]
    );
    Ok(())
}

#[test]
fn a_section_starting_beyond_the_end_leaves_the_others_hashed() -> Outcome {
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
    let object = pe.bytes()?;

    assert_eq!(
        every_name(
            &[
                section("Test.First", part(&object, 0x200..0x400)?)?,
                section("Test.Last", part(&object, 0x400..0x800)?)?,
            ],
            &object
        )?,
        ["Test.First", "Test.Last"]
    );
    Ok(())
}

#[test]
fn a_section_with_no_bytes_in_the_file_is_never_hashed_even_for_an_any_size_entry() -> Outcome {
    let mut pe = Pe::new();
    pe.section_mut(1)?.raw_size = 0;
    let object = pe.bytes()?;
    let empty_at_any_size = Listed {
        size: HashedSize::Any,
        ..section("Test.EmptyAnySize", &[])?
    };

    assert_eq!(
        every_name(
            &[
                section("Test.First", part(&object, 0x200..0x400)?)?,
                empty_at_any_size
            ],
            &object
        )?,
        ["Test.First"]
    );
    Ok(())
}

#[test]
fn a_64_bit_executable_has_its_sections_hashed() -> Outcome {
    let mut pe = Pe::new();
    pe.optional_magic = PE32_PLUS;
    let object = pe.bytes()?;

    assert_eq!(
        every_name(
            &[section("Test.Wide", part(&object, 0x400..0x800)?)?],
            &object
        )?,
        ["Test.Wide"]
    );
    Ok(())
}

#[test]
fn no_section_is_hashed_when_the_entry_point_cannot_be_placed() -> Outcome {
    let mut pe = Pe::new();
    pe.entry_point_address = 0x9000;
    let object = pe.bytes()?;

    assert_eq!(
        every_name(
            &[section("Test.Section", part(&object, 0x400..0x800)?)?],
            &object
        )?,
        NOTHING
    );
    Ok(())
}

fn section_running_to(length: u32, index: u32) -> Outcome<Section> {
    let size = length.checked_sub(padded_start(index)?).ok_or(OVERFLOW)?;
    Ok(Section {
        virtual_address: virtual_address_of(index)?,
        virtual_size: size,
        raw_pointer: padded_start(index)?,
        raw_size: size,
    })
}

#[test]
fn a_listed_section_after_many_long_listed_sections_is_detected_within_a_one_millisecond_scan_work_limit()
-> Outcome {
    const PADDING_SECTIONS: u32 = 3;
    const LENGTH: u32 = 0x4000;
    const LAST_START: u32 = LENGTH - 0x200;
    let mut pe = Pe::new();
    pe.length = usize::try_from(LENGTH)?;
    pe.sections = (1..=PADDING_SECTIONS)
        .map(|index| section_running_to(LENGTH, index))
        .chain([Ok(Section {
            virtual_address: 0x10_0000,
            virtual_size: 0x200,
            raw_pointer: LAST_START,
            raw_size: 0x200,
        })])
        .collect::<Outcome<_>>()?;
    let object = pe.bytes()?;
    let mut listed: Vec<Listed> = (1..=PADDING_SECTIONS)
        .map(|index| {
            Ok(Listed {
                digest: md5_of(b"no section of this file")?,
                ..section("Test.Padding", from_on(&object, padded_start(index)?)?)?
            })
        })
        .collect::<Outcome<_>>()?;
    listed.push(section("Test.Real", from_on(&object, LAST_START)?)?);
    let one_millisecond = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(1)),
        ..Limits::default()
    };

    let found = scanned_within(
        &image(&listed, true)?,
        &object,
        Matching::EveryMatch,
        &one_millisecond,
    )?;

    assert_eq!(found.names, ["Test.Real"]);
    Ok(())
}

#[test]
fn potentially_unwanted_section_entries_are_looked_up_only_when_asked_for() -> Outcome {
    let object = Pe::new().bytes()?;
    let listed = [
        Listed {
            category: Category::PotentiallyUnwanted,
            ..section("Test.Unwanted", part(&object, 0x200..0x400)?)?
        },
        Listed {
            category: Category::PotentiallyUnwanted,
            ..section("Test.UnwantedSecond", part(&object, 0x400..0x800)?)?
        },
    ];
    let image = image(&listed, true)?;
    let asking = |potentially_unwanted| ScanSettings {
        matching: Matching::EveryMatch,
        potentially_unwanted,
        ..ScanSettings::default()
    };

    assert_eq!(
        scanned_with(&image, &object, &asking(false))?.names,
        NOTHING
    );
    assert_eq!(
        scanned_with(&image, &object, &asking(true))?.names,
        ["Test.Unwanted", "Test.UnwantedSecond"]
    );
    Ok(())
}

#[test]
fn every_hashed_window_takes_the_fallback_file_alignment_when_any_section_falls_back() -> Outcome {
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
    let object = pe.bytes()?;

    assert_eq!(
        every_name(
            &[
                section("Test.Fallback", part(&object, 0x400..0x600)?)?,
                section("Test.NoFallback", part(&object, 0..0x800)?)?,
            ],
            &object
        )?,
        ["Test.Fallback"]
    );
    Ok(())
}

#[test]
fn sections_sharing_a_start_are_each_hashed_over_their_own_length() -> Outcome {
    const LENGTH: u32 = 0x3_0200;
    let mut pe = Pe::new();
    pe.length = usize::try_from(LENGTH)?;
    let sharing_a_start = |index: u32, raw_size: u32| -> Outcome<Section> {
        Ok(Section {
            virtual_address: virtual_address_of(index)?,
            virtual_size: raw_size,
            raw_pointer: 0x200,
            raw_size,
        })
    };
    pe.sections = vec![
        sharing_a_start(1, LENGTH - 0x200)?,
        sharing_a_start(0x40, 0x200)?,
        sharing_a_start(0x41, 0x2_0000)?,
        sharing_a_start(0x60, 0x200)?,
        sharing_a_start(0x61, 0x2_0200)?,
    ];
    let object = pe.bytes()?;
    let at = |end: u32| -> Outcome<&[u8]> { part(&object, 0x200..usize::try_from(end)?) };

    assert_eq!(
        every_name(
            &[
                section("Test.Short", at(0x400)?)?,
                section("Test.AtAChunk", at(0x2_0200)?)?,
                section("Test.PastAChunk", at(0x2_0400)?)?,
                section("Test.Whole", at(LENGTH)?)?,
            ],
            &object
        )?,
        [
            "Test.Whole",
            "Test.Short",
            "Test.AtAChunk",
            "Test.PastAChunk"
        ]
    );
    Ok(())
}

fn named(index: u32) -> &'static str {
    Box::leak(format!("Test.Section{index}").into_boxed_str())
}

fn overlapping_sections(count: u32, length: u32) -> Outcome<Pe> {
    let mut pe = Pe::new();
    pe.length = usize::try_from(length)?;
    pe.sections = (1..=count)
        .map(|index| section_running_to(length, index))
        .collect::<Outcome<_>>()?;
    Ok(pe)
}

fn overlapping_listed(object: &[u8], count: u32) -> Outcome<Vec<Listed>> {
    (1..=count)
        .map(|index| section(named(index), from_on(object, padded_start(index)?)?))
        .collect()
}

const STAGGERED_SECTIONS: u32 = 256;
const STAGGERED_LENGTH: u32 = 0x4_0000;
const STAGGERED_WINDOW: u32 = 0x2_0000;
fn work_units_a_millisecond() -> u64 {
    ScanTime::from_milliseconds(1).work_allowed()
}

fn staggered_sections() -> Outcome<(Vec<u8>, Vec<Listed>)> {
    let mut pe = Pe::new();
    pe.length = usize::try_from(STAGGERED_LENGTH)?;
    pe.sections = (1..=STAGGERED_SECTIONS)
        .map(|index| {
            Ok(Section {
                virtual_address: virtual_address_of(index)?,
                virtual_size: STAGGERED_WINDOW,
                raw_pointer: padded_start(index)?,
                raw_size: STAGGERED_WINDOW,
            })
        })
        .collect::<Outcome<_>>()?;
    let object = with_no_two_staggered_windows_alike(pe.bytes()?);
    let listed = (1..=STAGGERED_SECTIONS)
        .map(|index| {
            let start = usize::try_from(padded_start(index)?)?;
            let end = plus(start, usize::try_from(STAGGERED_WINDOW)?)?;
            section(named(index), part(&object, start..end)?)
        })
        .collect::<Outcome<_>>()?;
    Ok((object, listed))
}

fn with_no_two_staggered_windows_alike(mut object: Vec<u8>) -> Vec<u8> {
    for (at, byte) in object.iter_mut().enumerate() {
        let [_, _, third, ..] = at.to_le_bytes();
        *byte ^= third.wrapping_mul(0x5b);
    }
    object
}

fn work_spent_scanning(image: &[u8], object: &[u8]) -> Outcome<u64> {
    let unlimited = Limits {
        longest_scan: None,
        section_hash_bytes_per_object_byte: u64::from(STAGGERED_SECTIONS),
        ..Limits::default()
    };
    Ok(scanned_within(image, object, Matching::EveryMatch, &unlimited)?.work_spent)
}

fn a_scan_work_limit_reached_while_hashing(object: &[u8], listed: &[Listed]) -> Outcome<ScanTime> {
    let before_hashing = work_spent_scanning(&image(listed, false)?, object)?;
    let with_hashing = work_spent_scanning(&image(listed, true)?, object)?;
    let milliseconds = before_hashing
        .checked_div(work_units_a_millisecond())
        .ok_or(OVERFLOW)?
        .checked_add(1)
        .ok_or(OVERFLOW)?;
    let allowed = milliseconds
        .checked_mul(work_units_a_millisecond())
        .ok_or(OVERFLOW)?;
    assert!(
        allowed < with_hashing,
        "hashing must pass the limit: {before_hashing} {allowed} {with_hashing}"
    );
    Ok(ScanTime::from_milliseconds(milliseconds))
}

fn scanned_reaching_the_time_limit(
    object: &[u8],
    listed: &[Listed],
    section_hash_bytes_per_object_byte: u64,
) -> Outcome<(Vec<String>, Vec<Limit>, Completion)> {
    let compiled = image(listed, true)?;
    let image = Image::open(&compiled)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            longest_scan: Some(a_scan_work_limit_reached_while_hashing(object, listed)?),
            section_hash_bytes_per_object_byte,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    let report = scan(&image, &object, &settings, &mut Unobserved);
    Ok((
        report
            .reported
            .into_iter()
            .map(|found| found.name.to_string())
            .collect(),
        report.limits.iter().map(|reached| reached.limit).collect(),
        report.completion,
    ))
}

const EVERY_STAGGERED_SECTION: u64 = 256;

#[test]
fn section_hashing_stops_at_its_bound_whatever_the_scan_work_limit() -> Outcome {
    let (object, listed) = staggered_sections()?;
    let compiled = image(&listed, true)?;
    let image = Image::open(&compiled)?;
    let length = u64::try_from(object.len())?;

    for longest_scan in [None, Some(ScanTime::from_milliseconds(3_600_000))] {
        let settings = ScanSettings {
            matching: Matching::EveryMatch,
            limits: Limits {
                longest_scan,
                section_hash_bytes_per_object_byte: 4,
                ..Limits::default()
            },
            ..ScanSettings::default()
        };
        let report = scan(&image, &object.as_slice(), &settings, &mut Unobserved);

        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        let hashed =
            u64::try_from(report.reported.len())?.saturating_mul(u64::from(STAGGERED_WINDOW));
        assert!(matches!(report.completion, Completion::LimitReached));
        assert_eq!(limits, [Limit::SectionHashBytesPerObjectByte]);
        assert_ne!(report.reported, Vec::new());
        assert!(hashed <= length.saturating_mul(4), "{hashed} {length}");
    }
    Ok(())
}

#[test]
fn sections_hashed_before_the_scan_work_limit_keep_their_detections_when_a_trust_entry_lists_the_programs_size()
-> Outcome {
    let (object, mut listed) = staggered_sections()?;
    listed.push(Listed {
        purpose: HashPurpose::WholeObjectTrust,
        size: HashedSize::Exactly(u32::try_from(object.len())?),
        digest: md5_of(b"not the program")?,
        ..section("Test.Trusted", b"not the program")?
    });

    let (names, limits, completion) =
        scanned_reaching_the_time_limit(&object, &listed, EVERY_STAGGERED_SECTION)?;

    assert!(matches!(completion, Completion::LimitReached));
    assert_eq!(limits, [Limit::ScanTime]);
    assert_eq!(names.len(), usize::try_from(STAGGERED_SECTIONS)?);
    Ok(())
}

#[test]
fn section_hashing_started_within_the_scan_work_limit_runs_on_past_it_within_its_bound() -> Outcome
{
    let (object, listed) = staggered_sections()?;

    let (names, limits, completion) =
        scanned_reaching_the_time_limit(&object, &listed, EVERY_STAGGERED_SECTION)?;

    assert!(matches!(completion, Completion::LimitReached));
    assert_eq!(limits, [Limit::ScanTime]);
    assert_eq!(names.len(), usize::try_from(STAGGERED_SECTIONS)?);
    Ok(())
}

#[test]
fn section_hashing_without_a_scan_work_limit_hashes_every_section_within_its_bound() -> Outcome {
    const SECTIONS: u32 = 24;
    const LENGTH: u32 = 0x4000;
    let object = overlapping_sections(SECTIONS, LENGTH)?.bytes()?;
    let listed = overlapping_listed(&object, SECTIONS)?;
    let unlimited = Limits {
        longest_scan: None,
        section_hash_bytes_per_object_byte: u64::from(SECTIONS),
        ..Limits::default()
    };

    let found = scanned_within(
        &image(&listed, true)?,
        &object,
        Matching::EveryMatch,
        &unlimited,
    )?;

    assert_eq!(found.names.len(), usize::try_from(SECTIONS)?);
    Ok(())
}

#[test]
fn hashing_sections_counts_against_the_scan_work_limit() -> Outcome {
    let (object, listed) = staggered_sections()?;
    let hashed_bytes = u64::from(STAGGERED_SECTIONS) * u64::from(STAGGERED_WINDOW);

    let without = work_spent_scanning(&image(&listed, false)?, &object)?;
    let with = work_spent_scanning(&image(&listed, true)?, &object)?;

    assert!(
        with >= without + hashed_bytes / 256,
        "{without} {with} {hashed_bytes}"
    );
    Ok(())
}

const THREE_DIGESTS_PARTS_A_BYTE: u64 = 12;
const ONE_READ_PARTS_A_BYTE: u64 = 1;
const PARTS_OF_A_UNIT: u64 = 1024;

#[test]
fn section_hashing_past_the_scan_work_limit_spends_at_most_the_work_its_bound_allows_however_many_sections_overlap()
-> Outcome {
    let (object, listed) = staggered_sections()?;
    let longest_scan = a_scan_work_limit_reached_while_hashing(&object, &listed)?;
    let allowed = longest_scan
        .milliseconds()
        .checked_mul(work_units_a_millisecond())
        .ok_or(OVERFLOW)?;
    let bound_bytes = EVERY_STAGGERED_SECTION.saturating_mul(u64::try_from(object.len())?);
    let room = bound_bytes
        .saturating_mul(THREE_DIGESTS_PARTS_A_BYTE)
        .saturating_add(u64::try_from(object.len())?.saturating_mul(ONE_READ_PARTS_A_BYTE))
        / PARTS_OF_A_UNIT;
    let compiled = image(&listed, true)?;
    let image = Image::open(&compiled)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            longest_scan: Some(longest_scan),
            section_hash_bytes_per_object_byte: EVERY_STAGGERED_SECTION,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };

    let report = scan(&image, &object.as_slice(), &settings, &mut Unobserved);

    let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
    assert_eq!(limits, [Limit::ScanTime]);
    assert!(
        report.work_spent <= allowed.saturating_add(room),
        "{} {allowed} {room}",
        report.work_spent
    );
    Ok(())
}

#[test]
fn a_shorter_window_that_fits_the_section_hash_limit_is_hashed_and_a_longer_one_at_its_start_is_not()
-> Outcome {
    const LENGTH: usize = 0x4000;
    let mut pe = Pe::new();
    pe.length = LENGTH;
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
    let object = pe.bytes()?;
    let listed = [
        section("Test.Earlier", part(&object, 0x200..0x3200)?)?,
        section("Test.Shorter", part(&object, 0x400..0x600)?)?,
        section("Test.Longer", part(&object, 0x400..LENGTH)?)?,
    ];
    let compiled = image(&listed, true)?;
    let image = Image::open(&compiled)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            section_hash_bytes_per_object_byte: 1,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };

    let report = scan(&image, &object.as_slice(), &settings, &mut Unobserved);

    assert!(matches!(report.completion, Completion::LimitReached));
    let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
    assert_eq!(limits, [Limit::SectionHashBytesPerObjectByte]);
    let names: Vec<String> = report
        .reported
        .into_iter()
        .map(|found| found.name.to_string())
        .collect();
    assert_eq!(names, ["Test.Earlier", "Test.Shorter"]);
    Ok(())
}

const FAR_SECTION_AT: u32 = 48 << 20;

#[test]
fn sections_far_apart_are_both_hashed_once_hashing_starts_with_little_scan_time_left() -> Outcome {
    let mut pe = Pe::new();
    pe.length = 0x400;
    let far = pe.section_mut(1)?;
    far.raw_pointer = FAR_SECTION_AT;
    far.raw_size = 0x200;
    far.virtual_size = 0x200;
    let headers = pe.bytes()?;
    let program = HeadersThenZeros {
        length: u64::from(FAR_SECTION_AT).saturating_add(0x200),
        headers: headers.clone(),
    };
    let listed = [
        section("Test.Near", part(&headers, 0x200..0x400)?)?,
        section("Test.Far", &[0u8; 0x200])?,
    ];
    let scanned = |listed: &[Listed], longest_scan: Option<ScanTime>| -> Outcome<ScanReport> {
        let compiled = image(listed, true)?;
        let image = Image::open(&compiled)?;
        let settings = ScanSettings {
            matching: Matching::EveryMatch,
            limits: Limits {
                longest_scan,
                ..Limits::default()
            },
            ..ScanSettings::default()
        };
        Ok(scan(&image, &program, &settings, &mut Unobserved))
    };
    let before_hashing = scanned(&[], None)?.work_spent;
    let span_read = u64::from(FAR_SECTION_AT) / 1024;
    let milliseconds = (before_hashing / work_units_a_millisecond()).saturating_add(1);
    let left = milliseconds
        .saturating_mul(work_units_a_millisecond())
        .saturating_sub(before_hashing);
    assert!(left < span_read, "{left} {span_read}");

    let report = scanned(&listed, Some(ScanTime::from_milliseconds(milliseconds)))?;

    let names: Vec<String> = report
        .reported
        .into_iter()
        .map(|found| found.name.to_string())
        .collect();
    assert_eq!(names, ["Test.Near", "Test.Far"]);
    Ok(())
}

struct UnreadableAgain<'b>(&'b [u8]);

impl ObjectBytes for UnreadableAgain<'_> {
    fn length(&self) -> u64 {
        self.0.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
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

fn tar_image(listed: &[Listed]) -> Outcome<Vec<u8>> {
    image_with(
        listed,
        &[
            EngineFeature::ExecutableSectionHashes,
            EngineFeature::ArchiveTar,
        ],
    )
}

fn tar_holding(member: &[u8]) -> Outcome<Vec<u8>> {
    let mut header = [0u8; 512];
    let mut put = |range: std::ops::Range<usize>, field: &[u8]| -> Outcome {
        header
            .get_mut(range)
            .ok_or(OVERFLOW)?
            .copy_from_slice(field);
        Ok(())
    };
    put(0..8, b"prog.exe")?;
    put(100..108, b"0000644\0")?;
    put(124..136, format!("{:011o}\0", member.len()).as_bytes())?;
    put(136..148, b"00000000000\0")?;
    put(156..157, b"0")?;
    put(257..263, b"ustar\0")?;
    put(263..265, b"00")?;
    put(148..156, b"        ")?;
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header
        .get_mut(148..156)
        .ok_or(OVERFLOW)?
        .copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut tar = header.to_vec();
    tar.extend_from_slice(member);
    let padded = tar
        .len()
        .div_ceil(512)
        .checked_mul(512)
        .and_then(|blocks| blocks.checked_add(1024))
        .ok_or(OVERFLOW)?;
    tar.resize(padded, 0);
    Ok(tar)
}

#[test]
fn a_tar_member_whose_sections_cannot_be_read_again_and_its_tar_are_each_reported_once_not_cacheable()
-> Outcome {
    let program = Pe::new().bytes()?;
    let tar = tar_holding(&program)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        not_scanned: NotScannedRecords::Dropped,
        ..ScanSettings::default()
    };
    let scanned = |listed: &[Listed]| -> Outcome<_> {
        let compiled = tar_image(listed)?;
        let image = Image::open(&compiled)?;
        let mut told = Finished::default();
        let report = scan(&image, &UnreadableAgain(&tar), &settings, &mut told);
        Ok((report.completion, told.0))
    };

    let (completion, told) = scanned(&[])?;
    assert!(matches!(completion, Completion::Complete), "{completion:?}");
    assert_eq!(
        finished_depths_and_cacheability(&told),
        [(1, true), (0, true)]
    );

    let (completion, told) = scanned(&[section("Test.Section", part(&program, 0x400..0x800)?)?])?;
    assert!(
        matches!(completion, Completion::Incomplete(_)),
        "{completion:?}"
    );
    assert_eq!(
        finished_depths_and_cacheability(&told),
        [(1, false), (0, false)]
    );
    let [member, tar] = <[_; 2]>::try_from(told.as_slice())?;
    assert_eq!(member.1, Some(tar.0));
    assert_eq!(tar.1, None);
    assert_ne!(member.0, tar.0);
    Ok(())
}

#[test]
fn a_failed_tar_members_detections_found_before_the_failure_are_in_the_verdict_and_every_match()
-> Outcome {
    let program = Pe::new().bytes()?;
    let tar = tar_holding(&program)?;
    let whole_member = |name, category| -> Outcome<Listed> {
        Ok(Listed {
            purpose: HashPurpose::WholeObjectDetection,
            category,
            ..section(name, &program)?
        })
    };
    let compiled = tar_image(&[
        whole_member("Test.Member", Category::Malware)?,
        Listed {
            digest: sha256_of(&program)?,
            ..whole_member("PUA.Test.Member", Category::PotentiallyUnwanted)?
        },
        section("Test.Section", part(&program, 0x400..0x800)?)?,
    ])?;
    let image = Image::open(&compiled)?;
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
        .map(|found| found.name.to_string())
        .collect();
    assert_eq!(names, ["Test.Member", "PUA.Test.Member"]);
    Ok(())
}

#[test]
fn an_object_whose_sections_cannot_be_read_again_is_not_cacheable() -> Outcome {
    let object = Pe::new().bytes()?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        not_scanned: NotScannedRecords::Dropped,
        ..ScanSettings::default()
    };
    let scanned = |listed: &[Listed]| -> Outcome<_> {
        let compiled = image(listed, true)?;
        let image = Image::open(&compiled)?;
        let mut told = Cacheability::default();
        let report = scan(&image, &UnreadableAgain(&object), &settings, &mut told);
        Ok((report.completion, told.0))
    };

    let (completion, told) = scanned(&[])?;
    assert!(matches!(completion, Completion::Complete), "{completion:?}");
    assert_eq!(told, [true]);

    let (completion, told) = scanned(&[section("Test.Section", part(&object, 0x400..0x800)?)?])?;
    assert!(
        matches!(completion, Completion::Incomplete(_)),
        "{completion:?}"
    );
    assert_eq!(told, [false]);
    Ok(())
}

struct CountingReads<'b> {
    bytes: &'b [u8],
    read: Cell<u64>,
}

impl ObjectBytes for CountingReads<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let asked = u64::try_from(into.len()).unwrap_or(u64::MAX);
        self.read.set(self.read.get().saturating_add(asked));
        self.bytes.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_again_at(offset, into)
    }
}

const UNPACKING_AND_INSTALLERS: usize = 2;

#[test]
fn a_program_scanned_with_section_hashes_off_has_no_section_table_parsed() -> Outcome {
    let object = Pe::new().bytes()?;
    let switched_off = image(&[], false)?;
    let switched_on = image(&[], true)?;
    let without_sections: Vec<&dyn FormatModule> = BUILT_IN_MODULES
        .iter()
        .copied()
        .filter(|module| {
            module.feature_switch().map(|switch| switch.feature)
                != Some(EngineFeature::ExecutableSectionHashes)
        })
        .collect();
    assert_eq!(without_sections.len() + 1, BUILT_IN_MODULES.len());
    let installers_read_whether_or_not_unpacking: &dyn FormatModule = &INSTALL_SHIELD_PROGRAMS;
    let without_reading_its_headers: Vec<&dyn FormatModule> = without_sections
        .iter()
        .copied()
        .filter(|module| {
            module.kinds() != PACKED_EXECUTABLES.kinds()
                || module.stage() != PACKED_EXECUTABLES.stage()
                || module.feature_switch().is_some()
        })
        .chain([installers_read_whether_or_not_unpacking])
        .collect();
    assert_eq!(
        without_reading_its_headers.len() + UNPACKING_AND_INSTALLERS,
        without_sections.len()
    );
    let bytes_read = |compiled: &[u8],
                      modules: FormatModules<'_>,
                      not_scanned: NotScannedRecords|
     -> Outcome<u64> {
        let image = Image::open(compiled)?;
        let counting = CountingReads {
            bytes: &object,
            read: Cell::new(0),
        };
        let settings = ScanSettings {
            not_scanned,
            ..ScanSettings::default()
        };
        let report = scan_with_modules(&image, &counting, &settings, modules, &mut Unobserved);
        assert!(
            matches!(report.completion, Completion::Complete),
            "{:?}",
            report.completion
        );
        Ok(counting.read.get())
    };

    for not_scanned in [NotScannedRecords::Kept, NotScannedRecords::Dropped] {
        let off = bytes_read(&switched_off, FormatModules::built_in(), not_scanned)?;
        assert_eq!(
            off,
            bytes_read(
                &switched_off,
                FormatModules::new(&without_sections)
                    .with_those_for_any_kind(BUILT_IN_MODULES_FOR_ANY_KIND),
                not_scanned
            )?,
            "{not_scanned:?}"
        );
        if not_scanned == NotScannedRecords::Dropped {
            assert_eq!(
                off,
                bytes_read(
                    &switched_off,
                    FormatModules::new(&without_reading_its_headers)
                        .with_those_for_any_kind(BUILT_IN_MODULES_FOR_ANY_KIND),
                    not_scanned
                )?,
                "with every unpacker off and no records wanted, nothing is read to unpack"
            );
        }
        let on = bytes_read(&switched_on, FormatModules::built_in(), not_scanned)?;
        assert!(
            on > off,
            "{not_scanned:?}: {on} bytes read with section hashes on, {off} off"
        );
    }
    Ok(())
}

struct SectionsListedTwice;

const LISTED_TWICE: [ExecutableSection; 1] = [ExecutableSection {
    start: 0x200,
    length: 0x600,
}];

impl FormatModule for SectionsListedTwice {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::WindowsExecutable]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(ListsLeft(2)))
    }
}

struct ListsLeft(u32);

impl<'o> PartSource<'o> for ListsLeft {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(left) = self.0.checked_sub(1) else {
            return Ok(None);
        };
        self.0 = left;
        Ok(Some(ModuleOutput::ExecutableSections(
            LISTED_TWICE.to_vec(),
        )))
    }
}

#[test]
fn the_section_hash_limit_is_shared_by_every_section_list_of_one_object() -> Outcome {
    let object = Pe::new().bytes()?;
    let compiled = image(&[section("Test.Wide", part(&object, 0x200..0x800)?)?], true)?;
    let image = Image::open(&compiled)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            section_hash_bytes_per_object_byte: 1,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };

    let report = scan_with_modules(
        &image,
        &object.as_slice(),
        &settings,
        FormatModules::new(&[&SectionsListedTwice]),
        &mut Unobserved,
    );

    assert!(
        matches!(report.completion, Completion::LimitReached),
        "{:?}",
        report.completion
    );
    assert!(
        report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::SectionHashBytesPerObjectByte)
    );
    Ok(())
}

const ONE_GIBIBYTE: u32 = 1 << 30;

struct HeadersThenZeros {
    headers: Vec<u8>,
    length: u64,
}

impl HeadersThenZeros {
    fn fill(&self, offset: u64, into: &mut [u8]) {
        for (at, byte) in (offset..).zip(into.iter_mut()) {
            *byte = usize::try_from(at)
                .ok()
                .and_then(|at| self.headers.get(at))
                .copied()
                .unwrap_or(0);
        }
    }
}

impl ObjectBytes for HeadersThenZeros {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.fill(offset, into);
        Ok(())
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.fill(offset, into);
        Ok(())
    }
}

fn with_a_second_section_of(length: u32) -> Outcome<HeadersThenZeros> {
    let mut pe = Pe::new();
    let second = pe.section_mut(1)?;
    second.virtual_size = length;
    second.raw_size = length;
    let headers = pe.bytes()?;
    Ok(HeadersThenZeros {
        length: 0x400_u64.checked_add(u64::from(length)).ok_or(OVERFLOW)?,
        headers: part(&headers, 0..0x400)?.to_vec(),
    })
}

#[test]
fn skipping_a_section_over_one_gibibyte_ends_the_scan_at_a_limit_and_is_never_cached() -> Outcome {
    let headers = Pe::new().bytes()?;
    let compiled = image(
        &[section("Test.First", part(&headers, 0x200..0x400)?)?],
        true,
    )?;
    let image = Image::open(&compiled)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            largest_file: None,
            largest_scan: None,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    let scanned = |object: &HeadersThenZeros| {
        let mut told = Cacheability::default();
        let report = scan(&image, object, &settings, &mut told);
        let names: Vec<String> = report
            .reported
            .into_iter()
            .map(|found| found.name.to_string())
            .collect();
        let limits: Vec<Limit> = report.limits.iter().map(|reached| reached.limit).collect();
        (report.completion, names, limits, told.0)
    };

    let over = ONE_GIBIBYTE.checked_add(0x200).ok_or(OVERFLOW)?;
    let (completion, names, limits, told) = scanned(&with_a_second_section_of(over)?);
    assert!(
        matches!(completion, Completion::LimitReached),
        "{completion:?}"
    );
    assert_eq!(names, ["Test.First"]);
    assert_eq!(limits, [Limit::LargestHashedSection]);
    assert_eq!(told, [false]);

    let (completion, names, limits, told) = scanned(&with_a_second_section_of(ONE_GIBIBYTE)?);
    assert!(matches!(completion, Completion::Complete), "{completion:?}");
    assert_eq!(names, ["Test.First"]);
    assert_eq!(limits, []);
    assert_eq!(told, [true]);
    Ok(())
}

#[test]
fn each_hashed_section_window_is_sighted_with_its_start_length_and_digests() -> Outcome {
    let object = Pe::new().bytes()?;
    let second = part(&object, 0x400..0x800)?;
    let image = image(&[section("Test.Second", second)?], true)?;
    let image = Image::open(&image)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };

    let matched = matched_content(|observer| scan(&image, &object.as_slice(), &settings, observer));

    let sections: Vec<(u32, u32, ObjectDigests)> = matched
        .seen
        .iter()
        .filter_map(|sighting| match &sighting.sight {
            Sight::SectionHashed {
                start,
                length,
                digests,
            } => Some((*start, *length, *digests)),
            _ => None,
        })
        .collect();
    let md5 = DigestNeed {
        md5: true,
        ..DigestNeed::default()
    };
    assert_eq!(sections, [(0x400, 0x400, ObjectDigests::of(second, md5))]);
    Ok(())
}
