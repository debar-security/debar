#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::Command;

use acceptance::windows_executable::program_with_imports;
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    THE_PROCESSOR_HASHES_BY_ITSELF_UNDER_THE_COUNTER, compile, instructions_to_measure_scan,
    release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";
const MD5: &str = "00112233445566778899aabbccddeeff:*:Test.Md5\n";
const EVERY_DIGEST: &str = "\
00112233445566778899aabbccddeeff:*:Test.Md5
00112233445566778899aabbccddeeff00112233:*:Test.Sha1
00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:*:Test.Sha256
";
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 20;
const FEWEST_WHERE_THE_PROCESSOR_HASHES_BY_ITSELF: u64 = 6;
const SECTION_ADDRESS: u32 = 0x1000;
const BY_ORDINAL: u32 = 0x8000_0000;
const LIBRARY_BYTES: usize = 20;
const FUNCTIONS: usize = 20_000;
const FAR_APART: usize = 1024;
const PLACES_FAR_APART: usize = 4096;
const LIBRARIES_FAR_APART: usize = 1024;
const BYTES_BETWEEN_LIBRARIES: usize = 4096;

struct Table {
    library: Vec<u8>,
    libraries: usize,
    functions: Vec<u32>,
    names: Vec<u8>,
}

impl Table {
    fn of(library: &[u8], functions: impl Fn(usize) -> u32, names: Vec<u8>) -> Self {
        Self {
            library: library.to_vec(),
            libraries: 1,
            functions: (0..FUNCTIONS).map(functions).collect(),
            names,
        }
    }

    fn with_names_far_apart(length: usize) -> Self {
        let mut names = vec![0; FAR_APART * PLACES_FAR_APART];
        for name in names.as_chunks_mut::<FAR_APART>().0 {
            name[2..2 + length].fill(b'n');
        }
        Self::of(
            b"a.dll",
            |at| name_address(at.wrapping_mul(7919) % PLACES_FAR_APART * FAR_APART),
            names,
        )
    }

    fn program(&self) -> Vec<u8> {
        let mut section = self.names.clone();
        section.resize(names_at() + self.names.len(), 0);
        section.rotate_right(names_at());
        let library_at = address(section.len());
        section.extend_from_slice(&self.library);
        section.push(0);
        let list_at = address(section.len());
        for function in self.functions.iter().chain([&0]) {
            section.extend_from_slice(&function.to_le_bytes());
        }
        section.resize(section.len() + 0x400, 0);
        for index in 0..self.libraries {
            list_library(&mut section, index, library_at, list_at);
        }
        program_with_imports(&section, names_at())
    }
}

fn program_with_every_library_far_from_the_next() -> Vec<u8> {
    let mut section = vec![0; names_at() + LIBRARIES_FAR_APART * BYTES_BETWEEN_LIBRARIES];
    for index in 0..LIBRARIES_FAR_APART {
        let place = index * 7919 % LIBRARIES_FAR_APART * BYTES_BETWEEN_LIBRARIES;
        let library_at = names_at() + place;
        let list_at = library_at + 64;
        section[library_at] = b'a';
        section[list_at..list_at + 4].copy_from_slice(&(BY_ORDINAL + 1).to_le_bytes());
        list_library(&mut section, index, address(library_at), address(list_at));
    }
    program_with_imports(&section, names_at())
}

fn list_library(section: &mut [u8], index: usize, library_at: u32, list_at: u32) {
    let at = index * LIBRARY_BYTES;
    section[at + 12..at + 16].copy_from_slice(&library_at.to_le_bytes());
    section[at + 16..at + 20].copy_from_slice(&list_at.to_le_bytes());
}

const fn names_at() -> usize {
    1025 * LIBRARY_BYTES
}

fn address(offset: usize) -> u32 {
    SECTION_ADDRESS + u32::try_from(offset).unwrap()
}

fn name_address(offset: usize) -> u32 {
    address(names_at() + offset)
}

fn libraries_without_functions(name_length: usize) -> Vec<u8> {
    Table {
        library: vec![b'L'; name_length],
        libraries: 1024,
        functions: Vec::new(),
        names: Vec::new(),
    }
    .program()
}

fn compressed_in_an_archive(program: &[u8]) -> Vec<u8> {
    zip_archive(&[Member::deflated("a.exe", program)])
}

fn shapes() -> Vec<(&'static str, Vec<u8>)> {
    let short_names = [0, 0, b'f', 0].repeat(FUNCTIONS);
    let long_name = [&[0, 0][..], &[b'N'; 256]].concat();
    let scattered = [&[0, 0][..], &[b'n'; 62]].concat().repeat(FUNCTIONS);
    let far_apart = |length: usize| Table::with_names_far_apart(length).program();
    vec![
        (
            "numbered functions",
            Table::of(b"a.dll", |_| BY_ORDINAL + 60_000, Vec::new()).program(),
        ),
        (
            "numbered functions with names",
            Table::of(b"oleaut32.dll", |_| BY_ORDINAL + 411, Vec::new()).program(),
        ),
        (
            "short names in order",
            Table::of(b"a.dll", |at| name_address(at * 4), short_names).program(),
        ),
        (
            "one name of 256 bytes",
            Table::of(&[b'L'; 256], |_| name_address(0), long_name).program(),
        ),
        (
            "names scattered over the file",
            Table::of(
                b"a.dll",
                |at| name_address(at.wrapping_mul(7919) % (FUNCTIONS - 8) * 64),
                scattered,
            )
            .program(),
        ),
        ("empty names far apart", far_apart(0)),
        ("names of 8 bytes far apart", far_apart(8)),
        ("names of 20 bytes far apart", far_apart(20)),
        ("names of 62 bytes far apart", far_apart(62)),
        ("names of 256 bytes far apart", far_apart(256)),
        (
            "empty names far apart in an archive",
            compressed_in_an_archive(&far_apart(0)),
        ),
        (
            "libraries far apart",
            program_with_every_library_far_from_the_next(),
        ),
        (
            "libraries far apart in an archive",
            compressed_in_an_archive(&program_with_every_library_far_from_the_next()),
        ),
        (
            "one list for every library",
            Table {
                libraries: 1024,
                functions: vec![BY_ORDINAL + 7; 20],
                ..Table::of(b"a.dll", |_| 0, Vec::new())
            }
            .program(),
        ),
        (
            "libraries with names of 5 bytes without functions",
            libraries_without_functions(5),
        ),
        (
            "libraries with names of 12 bytes without functions",
            libraries_without_functions(12),
        ),
        (
            "libraries with names of 40 bytes without functions",
            libraries_without_functions(40),
        ),
        (
            "libraries with names of 100 bytes without functions",
            libraries_without_functions(100),
        ),
        (
            "libraries with names of 256 bytes without functions",
            libraries_without_functions(256),
        ),
    ]
}

fn units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

#[test]
fn hashing_an_import_table_costs_about_what_it_is_charged_whatever_the_table_repeats() {
    let mut out_of_step = Vec::new();
    let fewest_with_sha = if THE_PROCESSOR_HASHES_BY_ITSELF_UNDER_THE_COUNTER {
        FEWEST_WHERE_THE_PROCESSOR_HASHES_BY_ITSELF
    } else {
        FEWEST_INSTRUCTIONS_FOR_A_UNIT
    };
    for (digests, lines, fewest) in [
        ("md5", MD5, FEWEST_INSTRUCTIONS_FOR_A_UNIT),
        ("every-digest", EVERY_DIGEST, fewest_with_sha),
    ] {
        let directory = scratch_directory(&format!("import-table-cost-{digests}")).unwrap();
        let image_with = |test: &str, lines: Option<&str>| {
            let databases = directory.join(test);
            std::fs::create_dir(&databases).unwrap();
            write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
            write_file(
                &databases.join("own.hdb"),
                b"00112233445566778899aabbccddeeff:1:A\n",
            )
            .unwrap();
            if let Some(lines) = lines {
                write_file(&databases.join("own.imp"), lines.as_bytes()).unwrap();
            }
            compile(&databases, &directory, test).unwrap()
        };
        let (hashing, not_hashing) = (image_with("with", Some(lines)), image_with("without", None));
        for (index, (named, program)) in shapes().into_iter().enumerate() {
            let its_own = directory.join(index.to_string());
            std::fs::create_dir(&its_own).unwrap();
            let input = its_own.join("program");
            write_file(&input, &program).unwrap();
            let added = |measured: &dyn Fn(&Path) -> u64| {
                measured(&hashing.image).saturating_sub(measured(&not_hashing.image))
            };
            let spent = added(&|image| {
                instructions_to_measure_scan(image, std::slice::from_ref(&input), &its_own).unwrap()
            });
            let charged = added(&|image| units_to_scan(image, &input)).max(1);
            let line = format!(
                "{digests}, {named}: {spent} instructions for {charged} units, {} each",
                spent / charged
            );
            println!("{line}");
            let costs = charged * fewest..=charged * MOST_INSTRUCTIONS_FOR_A_UNIT;
            if !costs.contains(&spent) {
                out_of_step.push(line);
            }
        }
    }
    assert_eq!(out_of_step, Vec::<String>::new());
}
