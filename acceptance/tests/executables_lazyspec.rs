#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use md5::Md5;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

use acceptance::windows_executable::{
    VERSION_LANGUAGES_AT, VERSION_NAMES_AT, VersionResource, WindowsExecutable, WindowsSection,
    utf16, version_resources, version_string_from_its_key, with_resource_directory,
};
use acceptance::{
    CompiledImage, comparison_report_with, compile, detections, lowercase_hex, scratch_directory,
    write_file,
};

const FILE_TYPES: &str = "\
0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:7f454c46:ELF:CL_TYPE_ANY:CL_TYPE_ELF
";

struct Placed {
    name: &'static str,
    target: u8,
    offset: &'static str,
    body: &'static [u8],
    at: usize,
}

const WINDOWS_PLACED: [Placed; 9] = [
    Placed {
        name: "Test.EntryPoint",
        target: 1,
        offset: "EP+0",
        body: b"ENTRYPNT",
        at: 0x410,
    },
    Placed {
        name: "Test.BeforeEntryPoint",
        target: 1,
        offset: "EP-16",
        body: b"BEFOREEP",
        at: 0x400,
    },
    Placed {
        name: "Test.SecondSection",
        target: 1,
        offset: "S1+16",
        body: b"SECTION1",
        at: 0x610,
    },
    Placed {
        name: "Test.LastSection",
        target: 1,
        offset: "SL+32",
        body: b"LASTSECT",
        at: 0x620,
    },
    Placed {
        name: "Test.WholeSection",
        target: 1,
        offset: "SE1",
        body: b"ROUNDEDU",
        at: 0x7f0,
    },
    Placed {
        name: "Test.ExecutableEnd",
        target: 1,
        offset: "EOF-8",
        body: b"EXEC_END",
        at: 0x8f8,
    },
    Placed {
        name: "Test.AnyEnd",
        target: 0,
        offset: "EOF-16",
        body: b"ANY__END",
        at: 0x8f0,
    },
    Placed {
        name: "Test.Absolute",
        target: 1,
        offset: "0",
        body: b"MZ\0\0",
        at: 0,
    },
    Placed {
        name: "Test.Anywhere",
        target: 1,
        offset: "*",
        body: b"ANYWHERE",
        at: 0x880,
    },
];

const MISPLACED: Placed = Placed {
    name: "Test.FirstSectionMissed",
    target: 1,
    offset: "S0+4",
    body: b"MISPLACE",
    at: 0x408,
};

const ELF_PLACED: [Placed; 3] = [
    Placed {
        name: "Test.ElfEntryPoint",
        target: 6,
        offset: "EP+0",
        body: b"ELFENTRY",
        at: 0x100,
    },
    Placed {
        name: "Test.ElfSection",
        target: 6,
        offset: "S1+0",
        body: b"ELFSECT1",
        at: 0x180,
    },
    Placed {
        name: "Test.ElfEnd",
        target: 0,
        offset: "EOF-8",
        body: b"ELF__END",
        at: 0x3f8,
    },
];

const SECTION_COUNTS: &str = "\
Test.TwoSections;Engine:51-255,Target:1,NumberOfSections:2-2;0;4d5a0000
Test.ThreeSections;Engine:51-255,Target:1,NumberOfSections:3-3;0;4d5a0000
Test.ElfVersionExpression;Engine:81-255,Target:6;0&1;454c46454e545259;VI:0/ELF__END/
Test.ElfVersionPattern;Engine:51-255,Target:6;0;VI:454c46454e545259
";

fn databases(test: &str) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let signatures: Vec<String> = WINDOWS_PLACED
        .iter()
        .chain([&MISPLACED])
        .chain(&ELF_PLACED)
        .map(|placed| {
            format!(
                "{}:{}:{}:{}",
                placed.name,
                placed.target,
                placed.offset,
                lowercase_hex(placed.body)
            )
        })
        .collect();
    let signatures = signatures.join("\n") + "\n";
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    write_file(&databases.join("local.ldb"), SECTION_COUNTS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn detected(directory: &Path, image: &Path, contents: &[u8]) -> Vec<String> {
    detected_with(directory, image, contents, &["--every-match"])
}

fn detected_with(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut names = detections(&comparison_report_with(image, options, &input, directory).unwrap());
    names.sort();
    names.dedup();
    names
}

fn names(placed: &[&Placed]) -> Vec<String> {
    let mut names: Vec<String> = placed
        .iter()
        .map(|placed| format!("{}.UNOFFICIAL", placed.name))
        .collect();
    names.sort();
    names
}

fn with_bodies(mut contents: Vec<u8>, placed: &[&Placed]) -> Vec<u8> {
    for each in placed {
        contents[each.at..each.at + each.body.len()].copy_from_slice(each.body);
    }
    contents
}

fn windows_executable() -> Vec<u8> {
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![
            WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x400,
                raw_size: 0x200,
            },
            WindowsSection {
                virtual_address: 0x2000,
                virtual_size: 0x180,
                raw_pointer: 0x610,
                raw_size: 0x180,
            },
        ],
        length: 0x900,
    };
    let placed: Vec<&Placed> = WINDOWS_PLACED.iter().chain([&MISPLACED]).collect();
    with_bodies(executable.bytes(), &placed)
}

fn elf_file() -> Vec<u8> {
    let mut elf = vec![0u8; 0x400];
    let mut put = |at: usize, field: &[u8]| elf[at..at + field.len()].copy_from_slice(field);
    put(0, b"\x7fELF\x01\x01\x01");
    put(24, &0x0804_8100u32.to_le_bytes());
    put(28, &52u32.to_le_bytes());
    put(32, &0x200u32.to_le_bytes());
    put(42, &32u16.to_le_bytes());
    put(44, &1u16.to_le_bytes());
    put(46, &40u16.to_le_bytes());
    put(48, &2u16.to_le_bytes());
    put(52 + 8, &0x0804_8000u32.to_le_bytes());
    put(52 + 20, &0x1000u32.to_le_bytes());
    put(0x200 + 40 + 16, &0x180u32.to_le_bytes());
    put(0x200 + 40 + 20, &0x40u32.to_le_bytes());
    let placed: Vec<&Placed> = ELF_PLACED.iter().collect();
    with_bodies(elf, &placed)
}

#[test]
fn a_signature_placed_at_an_executables_entry_point_or_sections_is_detected_where_the_reference_scanner_places_it()
 {
    const REQUIREMENT: &str = "A Signature Placed At An Executable's Entry Point Or Sections Is Detected Where The Reference Scanner Places It";
    let (directory, compiled) = databases("executable-placements");

    let found = detected(&directory, &compiled.image, &windows_executable());
    let placed: Vec<&Placed> = WINDOWS_PLACED.iter().collect();
    let mut expected = names(&placed);
    expected.push("Test.TwoSections.UNOFFICIAL".to_owned());
    expected.sort();
    assert_eq!(found, expected, "{REQUIREMENT}");

    let found = detected(&directory, &compiled.image, &elf_file());
    let placed: Vec<&Placed> = ELF_PLACED.iter().collect();
    let mut expected = names(&placed);
    expected.push("Test.ElfVersionExpression.UNOFFICIAL".to_owned());
    expected.sort();
    assert_eq!(found, expected, "{REQUIREMENT}");
}

#[test]
fn no_placed_signature_is_detected_in_an_executable_whose_header_does_not_parse() {
    const REQUIREMENT: &str =
        "No Placed Signature Is Detected In An Executable Whose Header Does Not Parse";
    let (directory, compiled) = databases("executable-header-fails");
    let mut broken = windows_executable();
    broken[0x3c..0x40].copy_from_slice(&0x000f_fff0u32.to_le_bytes());

    let found = detected(&directory, &compiled.image, &broken);

    let still: Vec<&Placed> = WINDOWS_PLACED
        .iter()
        .filter(|placed| ["0", "*"].contains(&placed.offset))
        .collect();
    assert_eq!(found, names(&still), "{REQUIREMENT}");

    let mut broken_elf = elf_file();
    broken_elf[44..46].copy_from_slice(&200u16.to_le_bytes());
    let found = detected(&directory, &compiled.image, &broken_elf);
    assert!(
        !found.contains(&"Test.ElfVersionExpression.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}"
    );
}

fn section_hash_databases(test: &str, executable: &[u8]) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let first = &executable[0x400..0x600];
    let second_aligned = &executable[0x600..0x800];
    let second_declared = &executable[0x610..0x790];
    let md5_lines = format!(
        "{}:{}:Test.FirstSection\n{}:{}:Test.DeclaredWindow\n*:{}:Test.AnySize:73\n",
        first.len(),
        lowercase_hex(&Md5::digest(first)),
        second_declared.len(),
        lowercase_hex(&Md5::digest(second_declared)),
        lowercase_hex(&Md5::digest(second_aligned)),
    );
    let second_cut = &executable[0x600..0x700];
    let sha256_line = format!(
        "{}:{}:Test.AlignedSection\n{}:{}:Test.FirstSectionSha1\n{}:{}:Test.CutSection\n",
        second_aligned.len(),
        lowercase_hex(&Sha256::digest(second_aligned)),
        first.len(),
        lowercase_hex(&Sha1::digest(first)),
        second_cut.len(),
        lowercase_hex(&Sha256::digest(second_cut)),
    );
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.mdb"), md5_lines.as_bytes()).unwrap();
    write_file(&databases.join("local.msb"), sha256_line.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

const LONG_SECTIONS_FILE_LENGTH: u32 = 0x4000;
const ONE_GIBIBYTE: u32 = 1 << 30;

fn with_long_sections_then_a_listed_one(long_sections: u32) -> Vec<u8> {
    let sections = (1..=long_sections)
        .map(|index| WindowsSection {
            virtual_address: 0x1000 * index,
            virtual_size: LONG_SECTIONS_FILE_LENGTH - 0x200 * index,
            raw_pointer: 0x200 * index,
            raw_size: LONG_SECTIONS_FILE_LENGTH - 0x200 * index,
        })
        .chain([WindowsSection {
            virtual_address: 0x10_0000,
            virtual_size: 0x200,
            raw_pointer: LONG_SECTIONS_FILE_LENGTH - 0x200,
            raw_size: 0x200,
        }])
        .collect();
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x200,
        sections,
        length: usize::try_from(LONG_SECTIONS_FILE_LENGTH).unwrap(),
    };
    let mut contents = executable.bytes();
    let table_end = 0x80 + 24 + 0xe0 + 40 * (usize::try_from(long_sections).unwrap() + 1);
    for (at, byte) in contents.iter_mut().enumerate().skip(table_end) {
        *byte = u8::try_from((at * 7 + at / 256) % 251).unwrap();
    }
    contents
}

fn long_section_databases(executable: &[u8], long_sections: u32) -> (PathBuf, CompiledImage) {
    let directory =
        scratch_directory(&format!("executable-long-sections-{long_sections}")).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut lines = String::new();
    let first = &executable[0x200..];
    writeln!(
        lines,
        "{}:{}:Test.FirstLongSection",
        first.len(),
        lowercase_hex(&Md5::digest(first))
    )
    .unwrap();
    for index in 2..=long_sections {
        writeln!(
            lines,
            "{}:{}:Test.LongSection",
            LONG_SECTIONS_FILE_LENGTH - 0x200 * index,
            lowercase_hex(&Md5::digest(b"no section of this file")),
        )
        .unwrap();
    }
    let last = &executable[usize::try_from(LONG_SECTIONS_FILE_LENGTH - 0x200).unwrap()..];
    writeln!(
        lines,
        "{}:{}:Test.LastSection",
        last.len(),
        lowercase_hex(&Md5::digest(last))
    )
    .unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.mdb"), lines.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn reported(
    directory: &Path,
    image: &Path,
    input: &Path,
    options: &[&str],
) -> (Vec<String>, Value) {
    let report = comparison_report_with(image, options, input, directory).unwrap();
    let mut names = detections(&report);
    names.sort();
    names.dedup();
    (names, report["limits"].clone())
}

fn reported_for(
    directory: &Path,
    image: &Path,
    contents: &[u8],
    options: &[&str],
) -> (Vec<String>, Value) {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    reported(directory, image, &input, options)
}

fn a_section_just_over_one_gibibyte(directory: &Path) -> (PathBuf, Vec<u8>) {
    let longest = ONE_GIBIBYTE + 0x200;
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x200,
        sections: vec![
            WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x200,
                raw_size: 0x200,
            },
            WindowsSection {
                virtual_address: 0x2000,
                virtual_size: longest,
                raw_pointer: 0x400,
                raw_size: longest,
            },
        ],
        length: 0x400,
    };
    let headers = executable.bytes();
    let input = directory.join("over-one-gibibyte");
    let mut file = std::fs::File::create(&input).unwrap();
    file.write_all(&headers).unwrap();
    file.set_len(0x400 + u64::from(longest)).unwrap();
    (input, headers)
}

fn with_filled_sections(mut contents: Vec<u8>) -> Vec<u8> {
    for (at, byte) in contents.iter_mut().enumerate().skip(0x400) {
        *byte = u8::try_from((at * 7 + at / 256) % 251).unwrap();
    }
    contents
}

#[test]
fn a_windows_executable_whose_section_is_listed_by_its_size_and_hash_is_detected() {
    const REQUIREMENT: &str =
        "A Windows Executable Whose Section Is Listed By Its Size And Hash Is Detected";
    let executable = with_filled_sections(windows_executable());
    let (directory, compiled) = section_hash_databases("executable-section-hashes", &executable);

    assert_eq!(
        detected(&directory, &compiled.image, &executable),
        [
            "Test.AlignedSection.UNOFFICIAL",
            "Test.AnySize.UNOFFICIAL",
            "Test.FirstSection.UNOFFICIAL",
            "Test.FirstSectionSha1.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );

    assert_eq!(
        detected(&directory, &compiled.image, &executable[..0x700]),
        [
            "Test.CutSection.UNOFFICIAL",
            "Test.FirstSection.UNOFFICIAL",
            "Test.FirstSectionSha1.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );

    let mut with_a_missing_section = executable.clone();
    let third_section_header = 0x80 + 24 + 0xe0 + 2 * 40;
    with_a_missing_section[0x86..0x88].copy_from_slice(&3u16.to_le_bytes());
    for (offset, value) in [(8, 0x200u32), (12, 0x8000_0000), (16, 0x200), (20, 0x4000)] {
        let at = third_section_header + offset;
        with_a_missing_section[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    assert_eq!(
        detected(&directory, &compiled.image, &with_a_missing_section),
        [
            "Test.AlignedSection.UNOFFICIAL",
            "Test.AnySize.UNOFFICIAL",
            "Test.FirstSection.UNOFFICIAL",
            "Test.FirstSectionSha1.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );

    let mut broken = executable;
    broken[0x3c..0x40].copy_from_slice(&0x000f_fff0u32.to_le_bytes());
    assert_eq!(
        detected(&directory, &compiled.image, &broken),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );

    sections_are_hashed_within_the_section_hash_limit(REQUIREMENT);
    a_section_over_one_gibibyte_is_not_hashed(REQUIREMENT);
}

fn sections_are_hashed_within_the_section_hash_limit(requirement: &str) {
    let past_the_scan_time = with_long_sections_then_a_listed_one(3);
    let (directory, compiled) = long_section_databases(&past_the_scan_time, 3);
    assert_eq!(
        reported_for(
            &directory,
            &compiled.image,
            &past_the_scan_time,
            &[
                "--every-match",
                "--max-scan-time",
                "1",
                "--alert-exceeds-max"
            ]
        ),
        (
            vec![
                "Test.FirstLongSection.UNOFFICIAL".to_owned(),
                "Test.LastSection.UNOFFICIAL".to_owned()
            ],
            serde_json::json!([])
        ),
        "{requirement}"
    );

    let past_the_section_hash_limit = with_long_sections_then_a_listed_one(24);
    let (directory, compiled) = long_section_databases(&past_the_section_hash_limit, 24);
    for scan_time in [
        &["--every-match", "--alert-exceeds-max"][..],
        &[
            "--every-match",
            "--alert-exceeds-max",
            "--max-scan-time",
            "0",
        ],
    ] {
        assert_eq!(
            reported_for(
                &directory,
                &compiled.image,
                &past_the_section_hash_limit,
                scan_time
            ),
            (
                vec!["Test.FirstLongSection.UNOFFICIAL".to_owned()],
                serde_json::json!(["section-hash-bytes-per-object-byte"])
            ),
            "{requirement}: {scan_time:?}"
        );
    }

    let (directory, compiled) = long_section_databases(&past_the_section_hash_limit, 1);
    assert_eq!(
        reported_for(
            &directory,
            &compiled.image,
            &past_the_section_hash_limit,
            &["--every-match", "--alert-exceeds-max"]
        ),
        (
            vec![
                "Test.FirstLongSection.UNOFFICIAL".to_owned(),
                "Test.LastSection.UNOFFICIAL".to_owned()
            ],
            serde_json::json!([])
        ),
        "{requirement}"
    );

    let program_shaped = with_filled_sections(windows_executable());
    let (directory, compiled) =
        section_hash_databases("executable-section-hash-limit", &program_shaped);
    assert_eq!(
        reported_for(
            &directory,
            &compiled.image,
            &program_shaped,
            &["--every-match"]
        )
        .1,
        serde_json::json!([]),
        "{requirement}"
    );
}

fn a_section_over_one_gibibyte_is_not_hashed(requirement: &str) {
    let directory = scratch_directory("executable-section-over-one-gibibyte").unwrap();
    let (input, headers) = a_section_just_over_one_gibibyte(&directory);
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let lines = format!(
        "512:{}:Test.FirstSection\n1073742336:4c6cf0640d6a0c61c2f74cfb7e0821ca:Test.OverOneGibibyte\n",
        lowercase_hex(&Md5::digest(&headers[0x200..0x400]))
    );
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.mdb"), lines.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    assert_eq!(
        reported(
            &directory,
            &compiled.image,
            &input,
            &[
                "--every-match",
                "--max-file-size",
                "0",
                "--max-scan-size",
                "0",
                "--alert-exceeds-max"
            ]
        ),
        (
            vec!["Test.FirstSection.UNOFFICIAL".to_owned()],
            serde_json::json!(["largest-hashed-section"])
        ),
        "{requirement}"
    );
}

const RESOURCES_ADDRESS: u32 = 0x2000;
const RESOURCES_AT: usize = 0x600;

fn with_version_resources(resources: &[VersionResource<'_>]) -> Vec<u8> {
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![
            WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x400,
                raw_size: 0x200,
            },
            WindowsSection {
                virtual_address: RESOURCES_ADDRESS,
                virtual_size: 0x1000,
                raw_pointer: 0x600,
                raw_size: 0x1000,
            },
        ],
        length: 0x1600,
    };
    let mut bytes = executable.bytes();
    let tree = version_resources(RESOURCES_ADDRESS, resources);
    bytes[RESOURCES_AT..RESOURCES_AT + tree.len()].copy_from_slice(&tree);
    with_resource_directory(
        &mut bytes,
        RESOURCES_ADDRESS,
        u32::try_from(tree.len()).unwrap(),
    );
    bytes
}

fn version_databases(test: &str, placed: &[(&str, &str, Vec<u8>)]) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut lines = String::new();
    for (name, offset, body) in placed {
        writeln!(
            lines,
            "{name};Engine:51-255,Target:1;0;{offset}:{}",
            lowercase_hex(body)
        )
        .unwrap();
    }
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ldb"), lines.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn unofficial(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names
        .iter()
        .map(|name| format!("{name}.UNOFFICIAL"))
        .collect();
    names.sort();
    names
}

#[test]
fn a_signature_placed_in_a_windows_executables_version_information_is_detected_where_the_reference_scanner_places_it()
 {
    const REQUIREMENT: &str = "A Signature Placed In A Windows Executable's Version Information Is Detected Where The Reference Scanner Places It";
    let keys: Vec<String> = (1..=17).map(|index| format!("Key{index:02}")).collect();
    let mut placed = vec![
        (
            "Test.VersionKey",
            "VI",
            version_string_from_its_key("CompanyName", "Acme Widgets"),
        ),
        (
            "Test.SecondVersionKey",
            "VI",
            version_string_from_its_key("ProductName", "Gizmo"),
        ),
        ("Test.VersionValue", "VI", utf16("Acme Widgets")),
        ("Test.InsideVersionKey", "VI", utf16("mpanyName")),
        ("Test.VersionValueAnywhere", "*", utf16("Acme Widgets")),
        (
            "Test.AfterDamage",
            "VI",
            version_string_from_its_key("Comments", "never"),
        ),
        ("Test.AfterDamageAnywhere", "*", utf16("Comments")),
    ];
    for (name, key) in [
        ("Test.FirstResource", &keys[0]),
        ("Test.SixteenthResource", &keys[15]),
        ("Test.SeventeenthResource", &keys[16]),
    ] {
        placed.push((name, "VI", version_string_from_its_key(key, "value")));
    }
    let (directory, compiled) = version_databases("executable-version-information", &placed);

    let company = [("CompanyName", "Acme Widgets")];
    let executable = with_version_resources(&[
        VersionResource::PastTheEnd,
        VersionResource::StringsThenDamage(&company, ("Comments", "never")),
        VersionResource::Strings(&[("ProductName", "Gizmo")]),
    ]);
    let in_the_version_information = [
        "Test.VersionKey",
        "Test.SecondVersionKey",
        "Test.VersionValueAnywhere",
        "Test.AfterDamageAnywhere",
    ];
    assert_eq!(
        detected(&directory, &compiled.image, &executable),
        unofficial(&in_the_version_information),
        "{REQUIREMENT}"
    );

    for damaged in damaged_directories(&executable) {
        assert_eq!(
            detected(&directory, &compiled.image, &damaged),
            unofficial(&in_the_version_information),
            "{REQUIREMENT}"
        );
    }

    let strings: Vec<[(&str, &str); 1]> =
        keys.iter().map(|key| [(key.as_str(), "value")]).collect();
    let resources: Vec<VersionResource<'_>> = strings
        .iter()
        .map(|strings| VersionResource::Strings(strings))
        .collect();
    assert_eq!(
        detected(
            &directory,
            &compiled.image,
            &with_version_resources(&resources)
        ),
        unofficial(&[
            "Test.FirstResource",
            "Test.SixteenthResource",
            "Test.SeventeenthResource"
        ]),
        "{REQUIREMENT}"
    );

    let mut broken = executable;
    broken[0x3c..0x40].copy_from_slice(&0x000f_fff0u32.to_le_bytes());
    assert_eq!(
        detected(&directory, &compiled.image, &broken),
        unofficial(&["Test.VersionValueAnywhere", "Test.AfterDamageAnywhere"]),
        "{REQUIREMENT}"
    );
}

fn damaged_directories(executable: &[u8]) -> Vec<Vec<u8>> {
    let languages = RESOURCES_AT + VERSION_LANGUAGES_AT;
    let first_name_offset = RESOURCES_AT + VERSION_NAMES_AT + 16 + 4;
    let back_to_the_names = 0x8000_0000u32 | u32::try_from(VERSION_NAMES_AT).unwrap();
    let patches: [(usize, [u8; 4]); 4] = [
        (languages + 12, [0, 0, 0xff, 0xff]),
        (languages + 12, [0, 0x80, 0, 0x80]),
        (first_name_offset, back_to_the_names.to_le_bytes()),
        (first_name_offset, 0xffff_fff0u32.to_le_bytes()),
    ];
    patches
        .iter()
        .map(|(at, bytes)| {
            let mut damaged = executable.to_vec();
            damaged[*at..*at + 4].copy_from_slice(bytes);
            damaged
        })
        .collect()
}
