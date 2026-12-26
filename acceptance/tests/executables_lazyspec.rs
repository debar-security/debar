#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/upx_packed.rs"]
#[allow(dead_code)]
mod upx_packed;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use md5::Md5;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

use acceptance::windows_executable::{
    IconBitmap, Imported, VERSION_LANGUAGES_AT, VERSION_NAMES_AT, VersionResource,
    WindowsExecutable, WindowsSection, icon_group, icon_resources,
    icon_resources_after_a_named_group_and_id_entries, program_importing,
    program_resources_address, program_with_resources, utf16, version_resources,
    version_string_from_its_key, with_resource_directory,
};
use acceptance::{
    CompiledImage, comparison_report_objects, comparison_report_with, compile, detections,
    lowercase_hex, native_verdict, scratch_directory, write_file,
};

const FILE_TYPES: &str = "\
0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:7f454c46:ELF:CL_TYPE_ANY:CL_TYPE_ELF
0:0:cffaedfe:Mach-O LE 64-bit:CL_TYPE_ANY:CL_TYPE_MACHO
0:0:feedface:Mach-O BE:CL_TYPE_ANY:CL_TYPE_MACHO
1:0:cafebabe0000000?:Universal Binary:CL_TYPE_ANY:CL_TYPE_MACHO_UNIBIN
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

const MACH_O_HEADER_START: &[u8] = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01";

const MACH_O_PLACED: [Placed; 6] = [
    Placed {
        name: "Test.MachOEntryPoint",
        target: 9,
        offset: "EP+0",
        body: MACH_O_HEADER_START,
        at: 0,
    },
    Placed {
        name: "Test.MachOSection",
        target: 9,
        offset: "S0+16",
        body: b"MACHSECT",
        at: 0x210,
    },
    Placed {
        name: "Test.MachOLastSection",
        target: 9,
        offset: "SL+0",
        body: b"MACHLAST",
        at: 0x200,
    },
    Placed {
        name: "Test.MachOWholeSection",
        target: 9,
        offset: "SE0",
        body: b"MACHROUN",
        at: 0x238,
    },
    Placed {
        name: "Test.MachOEnd",
        target: 9,
        offset: "EOF-16",
        body: b"MACHEND9",
        at: 0x3f0,
    },
    MACH_O_ANY_END,
];

const MACH_O_ANY_END: Placed = Placed {
    name: "Test.MachOAnyEnd",
    target: 0,
    offset: "EOF-8",
    body: b"MACH_END",
    at: 0x3f8,
};

const POWER_PC_ENTRY_POINT: Placed = Placed {
    name: "Test.PowerPcEntryPoint",
    target: 9,
    offset: "EP+0",
    body: b"PPCENTRY",
    at: 0x320,
};

const UNIVERSAL_END: Placed = Placed {
    name: "Test.UniversalEnd",
    target: 0,
    offset: "EOF-8",
    body: b"FAT__END",
    at: 0,
};

const SECTION_COUNTS: &str = "\
Test.TwoSections;Engine:51-255,Target:1,NumberOfSections:2-2;0;4d5a0000
Test.ThreeSections;Engine:51-255,Target:1,NumberOfSections:3-3;0;4d5a0000
Test.ElfVersionExpression;Engine:81-255,Target:6;0&1;454c46454e545259;VI:0/ELF__END/
Test.ElfVersionPattern;Engine:51-255,Target:6;0;VI:454c46454e545259
";

const MACH_O_PARSING_OFF: &[u8] = b"MACHO:0x0\n";

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases_switched(test, None)
}

fn databases_switched(
    test: &str,
    switch_lines: Option<&[u8]>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let signatures: Vec<String> = WINDOWS_PLACED
        .iter()
        .chain([&MISPLACED])
        .chain(&ELF_PLACED)
        .chain(&MACH_O_PLACED)
        .chain([&POWER_PC_ENTRY_POINT, &UNIVERSAL_END])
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
    if let Some(switch_lines) = switch_lines {
        write_file(&databases.join("daily.cfg"), switch_lines).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn detected(directory: &Path, image: &Path, contents: &[u8]) -> Vec<String> {
    detected_with(directory, image, contents, &["--every-match"])
}

fn detected_with(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let objects = comparison_report_objects(image, options, &input, directory).unwrap();
    assert!(!objects.is_empty(), "the report is empty");
    let mut names: Vec<String> = objects.iter().flat_map(detections).collect();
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

const SEGMENT_64: u32 = 0x19;
const SEGMENT_32: u32 = 0x1;
const UNIX_THREAD: u32 = 5;
const ZERO_FILL: u32 = 1;
const MACH_O_LENGTH: usize = 0x400;

fn word(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

fn put(contents: &mut [u8], at: usize, field: &[u8]) {
    contents[at..at + field.len()].copy_from_slice(field);
}

fn mach_o_with(command_count: u32, alignment_exponent: u32, section_flags: u32) -> Vec<u8> {
    let mut file = vec![0u8; MACH_O_LENGTH];
    put(&mut file, 0, MACH_O_HEADER_START);
    put(&mut file, 16, &command_count.to_le_bytes());
    put(&mut file, 32, &SEGMENT_64.to_le_bytes());
    put(&mut file, 36, &(8 + 64 + 80u32).to_le_bytes());
    put(&mut file, 32 + 8 + 56, &1u32.to_le_bytes());
    let section = 32 + 8 + 64;
    put(&mut file, section + 32, &0x1000u64.to_le_bytes());
    put(&mut file, section + 40, &0x21u64.to_le_bytes());
    put(&mut file, section + 48, &0x200u32.to_le_bytes());
    put(&mut file, section + 52, &alignment_exponent.to_le_bytes());
    put(&mut file, section + 64, &section_flags.to_le_bytes());
    let placed: Vec<&Placed> = MACH_O_PLACED.iter().collect();
    with_bodies(file, &placed)
}

fn mach_o_file() -> Vec<u8> {
    mach_o_with(1, 5, 0)
}

const POWER_PC_THREAD_BYTES: usize = 16 + 160;

fn power_pc_mach_o_file(with_a_section: bool, last_entry_address: u32) -> Vec<u8> {
    let mut file = vec![0u8; MACH_O_LENGTH];
    put(&mut file, 0, &0xfeed_faceu32.to_be_bytes());
    put(&mut file, 4, &18u32.to_be_bytes());
    let mut command_at = 28;
    if with_a_section {
        put(&mut file, command_at, &SEGMENT_32.to_be_bytes());
        put(&mut file, command_at + 4, &(8 + 48 + 68u32).to_be_bytes());
        put(&mut file, command_at + 8 + 40, &1u32.to_be_bytes());
        let section = command_at + 8 + 48;
        put(&mut file, section + 32, &0x1000u32.to_be_bytes());
        put(&mut file, section + 36, &0x100u32.to_be_bytes());
        put(&mut file, section + 40, &0x300u32.to_be_bytes());
        command_at = section + 68;
    }
    let mut command_count = u32::from(with_a_section);
    for entry_address in [0x1040u32, last_entry_address] {
        put(&mut file, command_at, &UNIX_THREAD.to_be_bytes());
        put(
            &mut file,
            command_at + 4,
            &word(POWER_PC_THREAD_BYTES).to_be_bytes(),
        );
        put(&mut file, command_at + 16, &entry_address.to_be_bytes());
        command_at += POWER_PC_THREAD_BYTES;
        command_count += 1;
    }
    put(&mut file, 16, &command_count.to_be_bytes());
    with_bodies(file, &[&POWER_PC_ENTRY_POINT, &MACH_O_ANY_END])
}

struct Slice {
    offset: u32,
    size: u32,
}

const SLICE_AT: usize = 0x1000;
const BROKEN_SLICE_AT: usize = 0x100;
const FIRST_SLICE_AT: usize = 0x40;
const IN_THE_SECOND_ENTRY: usize = 40;
const IN_THE_SECOND_ENTRY_END: usize = 0x100;
const UNIVERSAL_LENGTH: usize = SLICE_AT + MACH_O_LENGTH + 0x100;

fn universal_binary(slices: &[Slice]) -> Vec<u8> {
    let mut file = vec![0u8; UNIVERSAL_LENGTH];
    put(&mut file, 0, &0xcafe_babeu32.to_be_bytes());
    put(&mut file, 4, &word(slices.len()).to_be_bytes());
    for (index, slice) in slices.iter().enumerate() {
        let entry = 8 + 20 * index;
        put(&mut file, entry, &0x0100_0007u32.to_be_bytes());
        put(&mut file, entry + 8, &slice.offset.to_be_bytes());
        put(&mut file, entry + 12, &slice.size.to_be_bytes());
    }
    put(&mut file, SLICE_AT, &mach_o_file());
    put(&mut file, UNIVERSAL_LENGTH - 8, UNIVERSAL_END.body);
    file
}

fn the_mach_o_slice() -> Slice {
    Slice {
        offset: word(SLICE_AT),
        size: word(MACH_O_LENGTH),
    }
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

    let found = detected(&directory, &compiled.image, &mach_o_file());
    let placed: Vec<&Placed> = MACH_O_PLACED.iter().collect();
    assert_eq!(found, names(&placed), "{REQUIREMENT}");

    let found = detected(&directory, &compiled.image, &mach_o_with(1, 5, ZERO_FILL));
    let placed: Vec<&Placed> = MACH_O_PLACED
        .iter()
        .filter(|placed| placed.offset != "SE0")
        .collect();
    assert_eq!(found, names(&placed), "{REQUIREMENT}");

    let power_pc_placed = names(&[&POWER_PC_ENTRY_POINT, &MACH_O_ANY_END]);
    let found = detected(
        &directory,
        &compiled.image,
        &power_pc_mach_o_file(true, 0x1020),
    );
    assert_eq!(found, power_pc_placed, "{REQUIREMENT}");

    let found = detected(
        &directory,
        &compiled.image,
        &power_pc_mach_o_file(false, 0x320),
    );
    assert_eq!(found, power_pc_placed, "{REQUIREMENT}");

    let found = detected(&directory, &compiled.image, &power_pc_mach_o_file(true, 0));
    assert_eq!(found, names(&[&MACH_O_ANY_END]), "{REQUIREMENT}");

    let (directory, compiled) = databases_switched(
        "executable-placements-switched-off",
        Some(MACH_O_PARSING_OFF),
    );
    let found = detected(&directory, &compiled.image, &mach_o_file());
    let placed: Vec<&Placed> = MACH_O_PLACED.iter().collect();
    assert_eq!(found, names(&placed), "{REQUIREMENT}");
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

    for broken_mach_o in [
        mach_o_with(0, 5, 0),
        mach_o_with(1, 32, 0),
        power_pc_mach_o_file(true, 0x5000),
    ] {
        let found = detected(&directory, &compiled.image, &broken_mach_o);
        assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}");
    }

    let found = detected(&directory, &compiled.image, &universal_binary(&[]));
    assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}");
}

fn where_the_walk_over_the_slices_ends(requirement: &str, directory: &Path, image: &Path) {
    let whole_slice: Vec<&Placed> = MACH_O_PLACED.iter().collect();
    let both_slices: Vec<&Placed> = whole_slice
        .iter()
        .copied()
        .chain([&UNIVERSAL_END])
        .collect();
    let inside_the_header = Slice {
        offset: 4,
        size: word(MACH_O_LENGTH),
    };
    let found = detected(
        directory,
        image,
        &universal_binary(&[inside_the_header, the_mach_o_slice()]),
    );
    assert_eq!(found, Vec::<String>::new(), "{requirement}");

    let to_the_end_from_its_header = Slice {
        offset: word(FIRST_SLICE_AT),
        size: word(UNIVERSAL_LENGTH - FIRST_SLICE_AT),
    };
    let larger_slice_first = universal_binary(&[to_the_end_from_its_header, the_mach_o_slice()]);
    let found = detected(directory, image, &larger_slice_first);
    assert_eq!(found, names(&both_slices), "{requirement}");
    let room_for_the_smaller_slice_only = (UNIVERSAL_LENGTH + MACH_O_LENGTH + 0x100).to_string();
    let found = detected_with(
        directory,
        image,
        &larger_slice_first,
        &[
            "--every-match",
            "--max-scan-size",
            &room_for_the_smaller_slice_only,
        ],
    );
    assert_eq!(found, Vec::<String>::new(), "{requirement}");

    let mut failing_slice_first = universal_binary(&[
        Slice {
            offset: word(BROKEN_SLICE_AT),
            size: word(MACH_O_LENGTH),
        },
        the_mach_o_slice(),
    ]);
    put(
        &mut failing_slice_first,
        BROKEN_SLICE_AT,
        &mach_o_with(0, 5, 0),
    );
    let found = detected(directory, image, &failing_slice_first);
    assert_eq!(found, names(&whole_slice), "{requirement}");

    let mut inside_the_next_entry = universal_binary(&[
        Slice {
            offset: word(IN_THE_SECOND_ENTRY),
            size: word(IN_THE_SECOND_ENTRY_END - IN_THE_SECOND_ENTRY),
        },
        the_mach_o_slice(),
    ]);
    put(
        &mut inside_the_next_entry,
        IN_THE_SECOND_ENTRY_END - UNIVERSAL_END.body.len(),
        UNIVERSAL_END.body,
    );
    let found = detected(directory, image, &inside_the_next_entry);
    assert_eq!(found, names(&both_slices), "{requirement}");
}

#[test]
fn each_slice_of_a_mach_o_universal_binary_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "Each Slice Of A Mach-O Universal Binary Is Scanned As An Object Of Its Own";
    let (directory, compiled) = databases("universal-binary-slices");
    let whole_slice: Vec<&Placed> = MACH_O_PLACED.iter().collect();
    let slice_to_the_end: Vec<&Placed> = MACH_O_PLACED
        .iter()
        .filter(|placed| !placed.offset.starts_with("EOF"))
        .chain([&UNIVERSAL_END])
        .collect();

    let found = detected(
        &directory,
        &compiled.image,
        &universal_binary(&[the_mach_o_slice()]),
    );
    assert_eq!(found, names(&whole_slice), "{REQUIREMENT}");

    for size in [0, u32::MAX] {
        let slice = Slice {
            offset: word(SLICE_AT),
            size,
        };
        let found = detected(&directory, &compiled.image, &universal_binary(&[slice]));
        assert_eq!(found, names(&slice_to_the_end), "{REQUIREMENT}");
    }

    let beyond_the_end = Slice {
        offset: 0x10_0000,
        size: word(MACH_O_LENGTH),
    };
    let found = detected(
        &directory,
        &compiled.image,
        &universal_binary(&[beyond_the_end, the_mach_o_slice()]),
    );
    assert_eq!(found, names(&whole_slice), "{REQUIREMENT}");

    where_the_walk_over_the_slices_ends(REQUIREMENT, &directory, &compiled.image);

    let (directory, compiled) =
        databases_switched("universal-binary-switched-off", Some(MACH_O_PARSING_OFF));
    let found = detected(
        &directory,
        &compiled.image,
        &universal_binary(&[the_mach_o_slice()]),
    );
    assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}");
    let input = directory.join("input");
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("mach-o-universal-binary")]),
        "{REQUIREMENT}: Mach-O parsing switched off"
    );
}

fn section_hash_databases(
    test: &str,
    executable: &[u8],
) -> (acceptance::ScratchDirectory, CompiledImage) {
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

fn long_section_databases(
    executable: &[u8],
    long_sections: u32,
) -> (acceptance::ScratchDirectory, CompiledImage) {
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

fn version_databases(
    test: &str,
    placed: &[(&str, &str, Vec<u8>)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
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

const RED_SQUARE: &str = "10fe80404fe80804fe80408000000000004000000800ff0000ff0400ff0800ff0000ff0400ff08008c03098c09098c030303060608000013000b64000019";
const BETWEEN_TWO_ARITHMETICS: &str = "20f110c03d170c02a92101000000170000d130e6131af813174d1708e71a044b0317150017aa0003430f162b07163c0a03000000090d001900080124413e";
const ROUNDED_EACH_OPERATION: &str = "20bf50e03b2a0a049161010000001704f0d1316a1018dc00005c0800dc00010002171b08132e0c17880f12330a04080711000005000c001900082c0e283f";
const RED_RECTANGLE: &str = "18fe80606fe80c06fe8060c000000000006000000c00ff0000ff0600ff0c00ff0000ff0600ff0c006d050d6d0d0d6d050500080a03000008001164000019";
const ICON_SIGNATURES: &str = "\
# icon signatures
Red.Square:G1:G2:{RED}
Red.Rectangle:G1:G2:{RECTANGLE}
Two.Colours:H1:H2:{TWO}
Two.Colours.Over.Gray:J1:J2:{EACH}
";
const ICON_GROUP_SIGNATURES: &str = "\
Icon.First;Engine:51-255,Target:1,IconGroup1:G1;0;4d5a
Icon.Second;Engine:51-255,Target:1,IconGroup2:G2;0;4d5a
Icon.Both;Engine:51-255,Target:1,IconGroup1:G1,IconGroup2:G2;0;4d5a
Icon.AnyFirst;Engine:51-255,Target:1,IconGroup1:*,IconGroup2:G2;0;4d5a
Icon.FieldMismatch;Engine:51-255,Target:1,IconGroup1:G2;0;4d5a
Icon.Unknown;Engine:51-255,Target:1,IconGroup1:NOSUCH;0;4d5a
Icon.TwoColours;Engine:51-255,Target:1,IconGroup1:H1;0;4d5a
Icon.TwoColoursOverGray;Engine:51-255,Target:1,IconGroup1:J1;0;4d5a
";
const ICON_MATCHING_OFF: &[u8] = b"PE:0xBFF7F\n";
const LARGE_DIRECTORY_SHA256: &str =
    "f7b6ecec7071f9a2880e25a8ed1d2b84b9743da060b9760ec1f317d3d6982dcf";
const DLL_FLAG: u16 = 0x2000;
const FILE_CHARACTERISTICS_AT: usize = 0x96;

fn detected_with_group_names(test: &str, icon_group: &[u8], logical_group: &[u8]) -> Vec<String> {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let icons = [
        b"Red.Square:".as_slice(),
        icon_group,
        b":G2:",
        RED_SQUARE.as_bytes(),
        b"\n",
    ]
    .concat();
    let logical = [
        b"Icon.Raw;Engine:51-255,Target:1,IconGroup1:".as_slice(),
        logical_group,
        b";0;4d5a\n",
    ]
    .concat();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.idb"), &icons).unwrap();
    write_file(&databases.join("local.ldb"), &logical).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    detected(&directory, &compiled.image, &one_group(vec![red_square()]))
}

fn icon_group_names_are_compared_byte_for_byte(requirement: &str) {
    let replacement_character = "\u{FFFD}".as_bytes();
    assert!(
        detected_with_group_names("icon-group-bytes-differ", replacement_character, &[0xFF])
            .is_empty(),
        "{requirement}: a group of byte FF is not a group of U+FFFD"
    );
    assert_eq!(
        detected_with_group_names("icon-group-bytes-equal", &[0xFF], &[0xFF]),
        unofficial(&["Icon.Raw"]),
        "{requirement}: a group of byte FF is itself"
    );
}

fn icon_databases(
    test: &str,
    switch_lines: Option<&[u8]>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let icons = ICON_SIGNATURES
        .replace("{RED}", RED_SQUARE)
        .replace("{RECTANGLE}", RED_RECTANGLE)
        .replace("{TWO}", BETWEEN_TWO_ARITHMETICS)
        .replace("{EACH}", ROUNDED_EACH_OPERATION);
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.idb"), icons.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ldb"),
        ICON_GROUP_SIGNATURES.as_bytes(),
    )
    .unwrap();
    if let Some(switch_lines) = switch_lines {
        write_file(&databases.join("daily.cfg"), switch_lines).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn red_square() -> Vec<u8> {
    let rows: Vec<Vec<u8>> = (0..16)
        .map(|y| {
            (0..16)
                .flat_map(|x| {
                    if (4..12).contains(&x) && (4..12).contains(&y) {
                        [0, 0, 0xff]
                    } else {
                        [0xff, 0xff, 0xff]
                    }
                })
                .collect()
        })
        .collect();
    IconBitmap {
        side: 16,
        depth: 24,
        palette: &[],
        rows_from_the_top: &rows,
    }
    .bytes()
}

fn black_ring() -> Vec<u8> {
    let white = |x: u32, y: u32| {
        !((4..28).contains(&x) && (4..28).contains(&y))
            || ((10..22).contains(&x) && (10..22).contains(&y))
    };
    let rows: Vec<Vec<u8>> = (0..32)
        .map(|y| {
            (0..16)
                .map(|pair| (u8::from(white(pair * 2, y)) << 4) | u8::from(white(pair * 2 + 1, y)))
                .collect()
        })
        .collect();
    IconBitmap {
        side: 32,
        depth: 4,
        palette: &[0x0000_0000, 0x00ff_ffff],
        rows_from_the_top: &rows,
    }
    .bytes()
}

fn two_colours_over_black_and_white() -> Vec<u8> {
    two_colours_over_two_grays([[0x16, 0xaa, 0x4d], [0x0e, 0xcd, 0xbe]], [0, 0xff])
}

fn two_colours_over_black_and_dark_gray() -> Vec<u8> {
    two_colours_over_two_grays([[0xc8, 0xdc, 0x52], [0x97, 0x0b, 0x28]], [0, 0x20])
}

fn two_colours_over_two_grays(colours: [[u8; 3]; 2], grays: [u8; 2]) -> Vec<u8> {
    let pixel = |x: u32, y: u32| -> [u8; 3] {
        match (y < 24, x < 16) {
            (true, true) => colours[0],
            (true, false) => colours[1],
            (false, true) => [grays[0]; 3],
            (false, false) => [grays[1]; 3],
        }
    };
    let rows: Vec<Vec<u8>> = (0..32)
        .map(|y| (0..32).flat_map(|x| pixel(x, y)).collect())
        .collect();
    IconBitmap {
        side: 32,
        depth: 24,
        palette: &[],
        rows_from_the_top: &rows,
    }
    .bytes()
}

fn red_rectangle_32_wide(height: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(40u32.to_le_bytes());
    bytes.extend(32u32.to_le_bytes());
    bytes.extend((height * 2).to_le_bytes());
    bytes.extend(1u16.to_le_bytes());
    bytes.extend(24u16.to_le_bytes());
    bytes.resize(40, 0);
    for y in (0..height).rev() {
        for x in 0..32 {
            let inside = (8..24).contains(&x) && (height / 4..height * 3 / 4).contains(&y);
            bytes.extend(if inside {
                [0, 0, 0xff]
            } else {
                [0xff, 0xff, 0xff]
            });
        }
    }
    bytes.resize(bytes.len() + 4 * usize::try_from(height).unwrap(), 0);
    bytes
}

fn png_icon() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.resize(64, 0);
    png
}

fn with_icons(groups: &[(u32, Vec<Vec<u8>>)], icons: &[(u16, Vec<u8>)]) -> Vec<u8> {
    with_resource_tree(&icon_resources(RESOURCES_ADDRESS, groups, icons))
}

fn red_square_after_a_named_group_and_every_id_entry() -> Vec<u8> {
    with_resource_tree(&icon_resources_after_a_named_group_and_id_entries(
        RESOURCES_ADDRESS,
        u16::MAX,
        &icon_group(&[1]),
        (1, &red_square()),
    ))
}

fn with_resource_tree(tree: &[u8]) -> Vec<u8> {
    assert_eq!(program_resources_address(), RESOURCES_ADDRESS);
    program_with_resources(tree)
}

fn one_group(icons: Vec<Vec<u8>>) -> Vec<u8> {
    let ids: Vec<u16> = (1..=u16::try_from(icons.len()).unwrap()).collect();
    let icons: Vec<(u16, Vec<u8>)> = ids.iter().copied().zip(icons).collect();
    with_icons(&[(1, vec![icon_group(&ids)])], &icons)
}

fn icons_are_compared_up_to_the_entry_limit(directory: &Path, image: &Path, requirement: &str) {
    let red_square_detections =
        unofficial(&["Icon.First", "Icon.Second", "Icon.Both", "Icon.AnyFirst"]);
    let red_second = one_group(vec![black_ring(), red_square()]);
    let every = ["--every-match"];
    assert_eq!(
        detected_with(directory, image, &red_second, &every),
        red_square_detections,
        "{requirement}"
    );
    assert!(
        detected_with(
            directory,
            image,
            &red_second,
            &["--every-match", "--max-iconspe", "1"]
        )
        .is_empty(),
        "{requirement}"
    );
    assert!(
        detected_with(
            directory,
            image,
            &red_second,
            &["--every-match", "--max-iconspe", "0"]
        )
        .is_empty(),
        "{requirement}"
    );
    assert_eq!(
        detected_with(
            directory,
            image,
            &red_second,
            &["--every-match", "--max-iconspe", "2"]
        ),
        red_square_detections,
        "{requirement}"
    );
    let red_first = one_group(vec![red_square(), black_ring()]);
    assert_eq!(
        detected_with(
            directory,
            image,
            &red_first,
            &["--every-match", "--max-iconspe", "0"]
        ),
        red_square_detections,
        "{requirement}: 0 means 1"
    );
}

fn only_the_first_name_holding_a_group_is_compared(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let red_square_detections =
        unofficial(&["Icon.First", "Icon.Second", "Icon.Both", "Icon.AnyFirst"]);
    let second_name = with_icons(
        &[(1, vec![icon_group(&[1])]), (2, vec![icon_group(&[2])])],
        &[(1, black_ring()), (2, red_square())],
    );
    assert!(
        detected(directory, image, &second_name).is_empty(),
        "{requirement}"
    );

    let first_name_holding_no_group = with_icons(
        &[(1, Vec::new()), (2, vec![icon_group(&[2])])],
        &[(1, black_ring()), (2, red_square())],
    );
    assert_eq!(
        detected(directory, image, &first_name_holding_no_group),
        red_square_detections.clone(),
        "{requirement}: the first name that holds a group"
    );

    let second_language = with_icons(
        &[(1, vec![icon_group(&[1]), icon_group(&[2])])],
        &[(1, black_ring()), (2, red_square())],
    );
    assert_eq!(
        detected(directory, image, &second_language),
        red_square_detections.clone(),
        "{requirement}: every language of the first name"
    );
}

fn icons_square_enough_and_under_a_large_directory_are_compared(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let red_square_detections =
        unofficial(&["Icon.First", "Icon.Second", "Icon.Both", "Icon.AnyFirst"]);
    assert_eq!(
        detected(
            directory,
            image,
            &one_group(vec![red_rectangle_32_wide(24)])
        ),
        red_square_detections.clone(),
        "{requirement}: 32 by 24 is square enough"
    );
    assert!(
        detected(
            directory,
            image,
            &one_group(vec![red_rectangle_32_wide(23)])
        )
        .is_empty(),
        "{requirement}: 32 by 23 is far from square"
    );

    let large_directory = red_square_after_a_named_group_and_every_id_entry();
    assert_eq!(
        lowercase_hex(&Sha256::digest(&large_directory)),
        LARGE_DIRECTORY_SHA256,
        "{requirement}: the file the reference proof extracted its icon from"
    );
    assert_eq!(
        detected(directory, image, &large_directory),
        red_square_detections.clone(),
        "{requirement}: a group under more than 65,535 named and ID entries"
    );
}

#[test]
fn a_windows_executable_whose_icon_is_like_an_icon_signature_in_the_named_groups_is_detected() {
    const REQUIREMENT: &str =
        "A Windows Executable Whose Icon Is Like An Icon Signature In The Named Groups Is Detected";
    let (directory, compiled) = icon_databases("executable-icons", None);
    let image = &compiled.image;
    let red_square_detections =
        unofficial(&["Icon.First", "Icon.Second", "Icon.Both", "Icon.AnyFirst"]);

    let red = one_group(vec![red_square()]);
    assert_eq!(
        detected(&directory, image, &red),
        red_square_detections,
        "{REQUIREMENT}"
    );
    let ring = one_group(vec![black_ring()]);
    assert!(
        detected(&directory, image, &ring).is_empty(),
        "{REQUIREMENT}"
    );

    let both_forms = one_group(vec![two_colours_over_black_and_white()]);
    assert_eq!(
        detected(&directory, image, &both_forms),
        unofficial(&["Icon.TwoColours"]),
        "{REQUIREMENT}: an icon only fused multiply-adds judge alike is detected"
    );
    let each_operation = one_group(vec![two_colours_over_black_and_dark_gray()]);
    assert_eq!(
        detected(&directory, image, &each_operation),
        unofficial(&["Icon.TwoColoursOverGray"]),
        "{REQUIREMENT}: an icon only rounding each operation judges alike is detected"
    );

    only_the_first_name_holding_a_group_is_compared(&directory, image, REQUIREMENT);
    icon_group_names_are_compared_byte_for_byte(REQUIREMENT);
    for (side, height_field) in [(8u32, 16u32), (512, 1024), (32, 40)] {
        let mut out_of_shape = red_square();
        out_of_shape[4..8].copy_from_slice(&side.to_le_bytes());
        out_of_shape[8..12].copy_from_slice(&height_field.to_le_bytes());
        assert!(
            detected(&directory, image, &one_group(vec![out_of_shape])).is_empty(),
            "{REQUIREMENT}: {side} by {height_field}"
        );
    }

    icons_square_enough_and_under_a_large_directory_are_compared(&directory, image, REQUIREMENT);

    let unreadable_first = one_group(vec![png_icon(), red_square()]);
    assert_eq!(
        detected(&directory, image, &unreadable_first),
        red_square_detections,
        "{REQUIREMENT}"
    );
    let mut too_small_header = red_square();
    too_small_header[..4].copy_from_slice(&12u32.to_le_bytes());
    assert_eq!(
        detected(
            &directory,
            image,
            &one_group(vec![too_small_header, red_square()])
        ),
        red_square_detections,
        "{REQUIREMENT}"
    );
    assert!(
        detected(&directory, image, &one_group(vec![png_icon()])).is_empty(),
        "{REQUIREMENT}"
    );

    let mut library = red.clone();
    let characteristics = u16::from_le_bytes([
        library[FILE_CHARACTERISTICS_AT],
        library[FILE_CHARACTERISTICS_AT + 1],
    ]) | DLL_FLAG;
    library[FILE_CHARACTERISTICS_AT..FILE_CHARACTERISTICS_AT + 2]
        .copy_from_slice(&characteristics.to_le_bytes());
    assert!(
        detected(&directory, image, &library).is_empty(),
        "{REQUIREMENT}"
    );

    icons_are_compared_up_to_the_entry_limit(&directory, image, REQUIREMENT);

    let (directory, compiled) = icon_databases("executable-icons-off", Some(ICON_MATCHING_OFF));
    assert!(
        detected(&directory, &compiled.image, &red).is_empty(),
        "{REQUIREMENT}"
    );
}

fn import_hash_databases(
    test: &str,
    lines: &str,
    switches: Option<&str>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("own.imp"), lines.as_bytes()).unwrap();
    write_file(
        &databases.join("other.ndb"),
        b"Own.Elsewhere:0:*:6e6f7768657265\n",
    )
    .unwrap();
    if let Some(switches) = switches {
        write_file(&databases.join("own.cfg"), switches.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn md5_line(text: &str, name: &str) -> String {
    format!(
        "{}:{}:{name}\n",
        lowercase_hex(&Md5::digest(text)),
        text.len()
    )
}

const PROGRAM_IMPORTS_TEXT: &str =
    "kernel32.exitprocess,user32.messageboxa,ws2_32.accept,mfc42.ord1176";

fn program_with_four_imports() -> Vec<u8> {
    program_importing(&[
        ("KERNEL32.dll", &[Imported::Named("ExitProcess")]),
        ("USER32.DLL", &[Imported::Named("MessageBoxA")]),
        ("WS2_32.dll", &[Imported::Numbered(1)]),
        ("MFC42.ocx", &[Imported::Numbered(1176)]),
    ])
}

fn what_is_packed_beside_a_broken_import_table_is_still_scanned(requirement: &str) {
    const TABLE_WHOSE_LIBRARY_NAME_IS_THE_IMAGE_BASE: u32 = 0x98 + 28 - 12;
    const IMPORT_DIRECTORY_AT: usize = 0x98 + 96 + 8;
    let packed_text = b"where it is found: nowhere else, ".repeat(24);
    let mut packed = upx_packed::UpxPacked {
        packed: upx_packed::nrv_compressed(upx_packed::NrvStream::TwoB, &packed_text),
        decompressor: upx_packed::Decompressor::Named(upx_packed::NrvStream::TwoB),
        room_in_memory: 0x3000,
        packed_room_in_memory: None,
        wide: false,
        bytes_after_the_entry_point: None,
        skew: 0,
        import_pointer: None,
        packed_address: None,
        file_alignment: None,
        packed_bytes_in_the_file: None,
        entry_point_address: None,
        image_base: None,
    }
    .bytes();
    for (at, value) in [(0, TABLE_WHOSE_LIBRARY_NAME_IS_THE_IMAGE_BASE), (4, 40)] {
        let at = IMPORT_DIRECTORY_AT + at;
        packed[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let stands_unpacked = |bytes: &[u8]| bytes.windows(7).any(|seven| seven == b"nowhere");
    assert!(stands_unpacked(&packed_text) && !stands_unpacked(&packed));
    let nothing = format!("{}:*:Own.Nothing\n", lowercase_hex(&Md5::digest("")));
    let (directory, compiled) =
        import_hash_databases("executable-packed-broken-imports", &nothing, None);
    assert_eq!(
        detected(&directory, &compiled.image, &packed),
        ["Own.Elsewhere.UNOFFICIAL"],
        "{requirement}"
    );
}

const IMPORTS_AT: usize = 0x400;
const FIRST_FUNCTION_AT: usize = IMPORTS_AT + 2 * 20;
const LIST_OF_TWO_FUNCTIONS_AT: usize = FIRST_FUNCTION_AT + 2 * 4 + "a.dll\0".len();

fn functions_named_near_the_end_or_outside_the_file(
    names: impl Fn(&[u8]) -> Vec<String>,
    requirement: &str,
) {
    const FEWEST_BYTES_LEFT_FOR_A_FUNCTION: usize = 258;
    let program = program_importing(&[("a.dll", &[Imported::Named("f"), Imported::Named("g")])]);
    let ending_after_the_first = |bytes: usize| names(&program[..FIRST_FUNCTION_AT + bytes]);
    assert_eq!(names(&program), ["Own.Both.UNOFFICIAL"], "{requirement}");
    assert_eq!(
        ending_after_the_first(FEWEST_BYTES_LEFT_FOR_A_FUNCTION),
        ["Own.First.UNOFFICIAL"],
        "{requirement}"
    );
    assert_eq!(
        ending_after_the_first(FEWEST_BYTES_LEFT_FOR_A_FUNCTION - 1),
        ["Own.Nothing.UNOFFICIAL"],
        "{requirement}"
    );

    let mut outside = program;
    let second = LIST_OF_TWO_FUNCTIONS_AT + 4;
    outside[second..second + 4].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    outside[2..5].copy_from_slice(b"\x90\0\x03");
    assert!(names(&outside).is_empty(), "{requirement}");
    outside[2..5].copy_from_slice(b"AB\0");
    assert_eq!(
        names(&outside),
        ["Own.StartOfTheFile.UNOFFICIAL"],
        "{requirement}"
    );
}

#[test]
fn a_32_bit_windows_program_whose_import_table_is_listed_by_its_hash_is_detected() {
    const OPTIONAL_HEADER_AT: usize = 0x98;
    const FIRST_LIBRARYS_NAME_AT: usize = IMPORTS_AT + 12;
    const REQUIREMENT: &str =
        "A 32-Bit Windows Program Whose Import Table Is Listed By Its Hash Is Detected";
    let program = program_with_four_imports();
    let text = PROGRAM_IMPORTS_TEXT;
    let many = |count: usize| vec!["a.f"; count].join(",");
    let long = "n".repeat(256);
    let lines = [
        md5_line(text, "Own.Md5"),
        format!(
            "{}:{}:Own.Sha1\n",
            lowercase_hex(&Sha1::digest(text)),
            text.len()
        ),
        format!(
            "{}:*:Own.Sha256AnyLength\n",
            lowercase_hex(&Sha256::digest(text))
        ),
        format!(
            "{}:{}:Own.AnotherLength\n",
            lowercase_hex(&Sha256::digest(text)),
            text.len() + 1
        ),
        format!("{}:*:Own.Nothing\n", lowercase_hex(&Md5::digest(""))),
        md5_line(&many(1024), "Own.Most"),
        md5_line(&format!("a.b.dll.{long},{long}.ord7"), "Own.Long"),
        md5_line("a.f,a.g", "Own.Both"),
        md5_line("a.f", "Own.First"),
        md5_line("a.f,a.ab", "Own.StartOfTheFile"),
    ]
    .concat();
    let (directory, compiled) = import_hash_databases("executable-import-hashes", &lines, None);
    let names = |program: &[u8]| detected(&directory, &compiled.image, program);

    assert_eq!(
        names(&program),
        [
            "Own.Md5.UNOFFICIAL",
            "Own.Sha1.UNOFFICIAL",
            "Own.Sha256AnyLength.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );
    let longer = "n".repeat(300);
    assert_eq!(
        names(&program_importing(&[
            ("A.b.dll", &[Imported::Named(&longer)]),
            (&longer, &[Imported::Numbered(7)]),
        ])),
        ["Own.Long.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        names(&program_importing(&[])),
        ["Own.Nothing.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let library: (&str, &[Imported<'_>]) = ("a.dll", &[Imported::Named("f")]);
    assert_eq!(
        names(&program_importing(&vec![library; 1025])),
        ["Own.Most.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let mut wide = program.clone();
    wide[OPTIONAL_HEADER_AT..OPTIONAL_HEADER_AT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    let mut nameless = program.clone();
    nameless[FIRST_LIBRARYS_NAME_AT..FIRST_LIBRARYS_NAME_AT + 4]
        .copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    let decorated = program_importing(&[("a.dll", &[Imported::Named("?f@@YAXXZ")])]);
    for broken in [&wide, &nameless, &decorated] {
        assert!(names(broken).is_empty(), "{REQUIREMENT}");
    }
    functions_named_near_the_end_or_outside_the_file(names, REQUIREMENT);
    what_is_packed_beside_a_broken_import_table_is_still_scanned(REQUIREMENT);

    let (directory, compiled) =
        import_hash_databases("executable-import-hashes-off", &lines, Some("PE:0x7ff7f\n"));
    assert!(
        detected(&directory, &compiled.image, &program).is_empty(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        compiled.account["switched_off"][0]["switch"], "executable-import-hashes",
        "{REQUIREMENT}"
    );
}
