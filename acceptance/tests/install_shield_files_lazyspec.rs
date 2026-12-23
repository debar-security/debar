#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::install_shield::{
    EncodedFile, encoded_package, encoded_package_declaring, record, records, setup_stream,
    stored_package, zlib_stream,
};
use acceptance::install_shield_cabinets::{
    CabinetFile, CabinetSet, Edition, INVALID, Packed, raw_stream,
};
use acceptance::windows_executable::{WindowsExecutable, WindowsSection, program_with_resources};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:496e7374616c6c536869656c6400{292}0600000000000000????????????????0000000001:ISHIELD-MSI:CL_TYPE_ANY:CL_TYPE_ISHIELD_MSI
";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const UNPROVED: &str = "--unproved-extra-content";
const PIECE: usize = 8192;
const CERTIFICATE_TABLE_AT: usize = 0x80 + 24 + 96 + 32;
const DEBUG_DIRECTORY_AT: usize = CERTIFICATE_TABLE_AT + 16;

struct Scanner {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

struct Native {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    findings: Vec<Value>,
}

impl Scanner {
    fn named(test: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)] {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn input(&self, contents: &[u8]) -> std::path::PathBuf {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        input
    }

    fn image(&self) -> &Path {
        &self.compiled.image
    }

    fn objects(&self, contents: &[u8], options: &[&str]) -> Vec<Value> {
        let mut all = vec!["--every-match"];
        all.extend_from_slice(options);
        comparison_report_objects(self.image(), &all, &self.input(contents), &self.directory)
            .unwrap()
    }

    fn hashes_below(&self, contents: &[u8], options: &[&str]) -> Vec<String> {
        self.objects(contents, options)
            .iter()
            .skip(1)
            .map(|object| object["sha256"].as_str().unwrap().to_owned())
            .collect()
    }

    fn native(&self, contents: &[u8], settings: &[&str]) -> Native {
        let mut all = vec!["--matching.every-match=true"];
        all.extend_from_slice(settings);
        let record = native_scan(self.image(), &all, &self.input(contents)).unwrap();
        let list = |field: &str| record[field].as_array().cloned().unwrap_or_default();
        let texts = |field: &str, key: &str| {
            list(field)
                .iter()
                .filter_map(|entry| entry[key].as_str().map(str::to_owned))
                .collect()
        };
        Native {
            verdict: record["verdict"].as_str().unwrap().to_owned(),
            detections: texts("detections", "name"),
            limits_named: texts("findings", "limit"),
            findings: list("findings"),
        }
    }
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn unlike_anything(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = b"\x01\x00\xfe".to_vec();
    while bytes.len() < length {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        bytes.push(state.to_le_bytes()[2]);
    }
    bytes
}

fn holding_the_member(seed: u32, length: usize) -> Vec<u8> {
    [unlike_anything(seed, length).as_slice(), b"MEMBERBODY\0"].concat()
}

#[test]
fn the_files_of_an_installshield_package_are_each_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "The Files Of An InstallShield Package Are Each Scanned As One Object";
    let scanner = Scanner::named("installshield-package");
    let first = unlike_anything(1, 70_000);
    let second = holding_the_member(2, 500);
    let package = encoded_package(&[
        EncodedFile::holding("setup.exe", &first),
        EncodedFile::holding("a name longer than four letters.msi", &second),
    ]);

    let found = scanner.objects(&package, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_ISHIELD_MSI", "{REQUIREMENT}");
    assert_eq!(found.len(), 3, "{REQUIREMENT}: {found:?}");
    for (object, contents) in found[1..].iter().zip([&first, &second]) {
        assert_eq!(object["sha256"], sha256(contents), "{REQUIREMENT}");
        assert_eq!(object["depth"], 1, "{REQUIREMENT}");
    }

    let installer = [program_with_resources(&[]), package.clone()].concat();
    let below = scanner.hashes_below(&installer, &[]);
    assert_eq!(
        below,
        [sha256(&package), sha256(&first), sha256(&second)],
        "{REQUIREMENT}"
    );

    for file in [&package, &installer] {
        let native = scanner.native(file, &[]);
        assert_eq!(native.detections, [MEMBER], "{REQUIREMENT}");
        let clean = encoded_package(&[EncodedFile::holding("setup.exe", &first)]);
        let native = scanner.native(&clean, &[]);
        assert_eq!(
            native.verdict, "clean",
            "{REQUIREMENT}: {:?}",
            native.findings
        );
    }
}

#[test]
fn an_installshield_package_is_read_as_far_as_its_files_go_whatever_is_damaged() {
    const REQUIREMENT: &str =
        "An InstallShield Package Is Read As Far As Its Files Go, Whatever Is Damaged";
    let scanner = Scanner::named("installshield-damaged-package");
    let whole = unlike_anything(1, 500);
    let member = holding_the_member(2, 500);
    let noise = || vec![0xff; PIECE * 2 + 700];
    let last = EncodedFile::holding("last.dll", &member);
    let cut = |mut bytes: Vec<u8>, by: usize| {
        bytes.truncate(bytes.len() - by);
        bytes
    };
    for (case, package) in [
        (
            "a file after one whose stream is damaged",
            encoded_package(&[EncodedFile::of_the_stream("bad.exe", noise()), last.clone()]),
        ),
        (
            "a file after one that is empty",
            encoded_package(&[
                EncodedFile::of_the_stream("none.txt", Vec::new()),
                last.clone(),
            ]),
        ),
        (
            "a file past the count",
            encoded_package_declaring(1, &[EncodedFile::holding("a.exe", &whole), last.clone()]),
        ),
        (
            "a file whose data is cut short",
            cut(
                encoded_package(&[EncodedFile::of_the_stream(
                    "last.dll",
                    zlib_stream(&[member.clone(), unlike_anything(3, 9000)].concat()),
                )]),
                4000,
            ),
        ),
    ] {
        let native = scanner.native(&package, &[]);
        assert_eq!(native.detections, [MEMBER], "{REQUIREMENT}: {case}");
        let without = scanner.objects(&package, &[]);
        assert!(
            without
                .iter()
                .all(|object| object["parent"].is_null() || object["sha256"] != sha256(&member)),
            "{REQUIREMENT}: {case}"
        );
        let with = scanner.hashes_below(&package, &[UNPROVED]);
        assert!(with.len() >= without.len(), "{REQUIREMENT}: {case}");
    }

    for (case, package) in [
        (
            "a damaged stream",
            encoded_package(&[EncodedFile::of_the_stream("bad.exe", noise())]),
        ),
        (
            "a stream cut short",
            cut(encoded_package(&[EncodedFile::holding("a.exe", &whole)]), 9),
        ),
        (
            "a stream that ends before its data",
            encoded_package(&[EncodedFile::of_the_stream(
                "a.exe",
                [zlib_stream(&whole), b"and more".to_vec()].concat(),
            )]),
        ),
        (
            "a file with no name",
            encoded_package(&[EncodedFile::holding("", &whole)]),
        ),
    ] {
        let native = scanner.native(&package, &[]);
        assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert!(
            native
                .limits_named
                .iter()
                .any(|named| named == "damaged-structure"),
            "{REQUIREMENT}: {case}: {:?}",
            native.findings
        );
    }
}

fn behind_a_program(contents: &[u8]) -> Vec<u8> {
    [program_with_resources(&[]).as_slice(), contents].concat()
}

const COUNT_AT: usize = 512 + 0x28;
const EDITIONS: [Edition; 2] = [Edition::FilesPointedAt, Edition::FilesInRecords];

#[test]
fn the_files_that_follow_an_installshield_program_are_each_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "The Files That Follow An InstallShield Program Are Each Scanned As One Object";
    let scanner = Scanner::named("installshield-records");
    let first = unlike_anything(1, 30_000);
    let second = holding_the_member(2, 25_000);
    let plain = [
        record("setup.exe", &first),
        record("none.txt", b""),
        record("setup.msi", &second),
        b"\0".to_vec(),
    ]
    .concat();
    let installer = behind_a_program(&plain);
    assert_eq!(
        scanner.hashes_below(&installer, &[]),
        [sha256(&first), sha256(&second)],
        "{REQUIREMENT}"
    );
    assert_eq!(scanner.native(&installer, &[]).detections, [MEMBER]);

    let files = [
        CabinetFile::holding("a.exe", &first, Packed::InChunks),
        CabinetFile::holding("b.dll", &second, Packed::InChunks),
    ];
    let set = CabinetSet::of(Edition::FilesInRecords, &files, usize::MAX / 2);
    let installer = behind_a_program(&[records(&set.named()), b"\0".to_vec()].concat());
    assert_eq!(
        scanner.hashes_below(&installer, &[]),
        [sha256(&first), sha256(&second)],
        "{REQUIREMENT}: only the files of a set read whole"
    );
    let native = scanner.native(&installer, &[]);
    assert_eq!(native.detections, [MEMBER], "{REQUIREMENT}");

    let without_the_second = [
        CabinetFile::holding("a.exe", &first, Packed::InChunks),
        CabinetFile::of_the_chunks("b.dll", &[vec![0xff; 40]], 40),
    ];
    let set = CabinetSet::of(Edition::FilesInRecords, &without_the_second, usize::MAX / 2);
    let installer = behind_a_program(&[records(&set.named()), b"\0".to_vec()].concat());
    assert_eq!(
        scanner.hashes_below(&installer, &[]),
        [sha256(&first), sha256(&set.header), sha256(&set.volumes[0])],
        "{REQUIREMENT}: the header and the cabinets too, where a file is not read whole"
    );
}

#[test]
fn the_files_of_an_installshield_cabinet_are_scanned_in_native_mode_as_its_format_defines() {
    const REQUIREMENT: &str =
        "The Files Of An InstallShield Cabinet Are Scanned In Native Mode As Its Format Defines";
    let scanner = Scanner::named("installshield-cabinets");
    let first = unlike_anything(1, 30_000);
    let member = holding_the_member(2, 25_000);
    for edition in EDITIONS {
        for packed in [Packed::InChunks, Packed::AsOneStream, Packed::NotAtAll] {
            for is_scrambled in [false, true] {
                let file = |name: &str, contents: &[u8]| {
                    let file = CabinetFile::holding(name, contents, packed);
                    if is_scrambled { file.scrambled() } else { file }
                };
                let files = [file("a.exe", &first), file("b.dll", &member)];
                let case = format!("{edition:?}, {packed:?}, scrambled {is_scrambled}");
                let alone = CabinetSet::in_one_cabinet(edition, &files);
                let set = CabinetSet::of(edition, &files, usize::MAX / 2);
                let over_volumes = CabinetSet::of(edition, &files, 7_001);
                assert!(over_volumes.volumes.len() > 3, "{case}");
                for (place, holder) in [
                    ("alone", alone.clone()),
                    (
                        "in a ZIP archive",
                        zip_archive(&[Member::deflated("data1.cab", &alone)]),
                    ),
                    ("behind a program", behind_a_program(&records(&set.named()))),
                    (
                        "over several volumes",
                        behind_a_program(&records(&over_volumes.named())),
                    ),
                ] {
                    let native = scanner.native(&holder, &[]);
                    assert_eq!(
                        native.detections,
                        [MEMBER],
                        "{REQUIREMENT}: {case}, {place}: {:?}",
                        native.findings
                    );
                    let below = scanner.hashes_below(&holder, &[UNPROVED]);
                    for contents in [&first, &member] {
                        assert!(
                            below.contains(&sha256(contents)),
                            "{REQUIREMENT}: {case}, {place}"
                        );
                    }
                }
                let clean = [file("a.exe", &first), file("b.dll", &first[..9_000])];
                let native = scanner.native(&CabinetSet::in_one_cabinet(edition, &clean), &[]);
                assert_eq!(
                    native.verdict, "clean",
                    "{REQUIREMENT}: {case}: {:?}",
                    native.findings
                );
            }
        }
    }
}

#[test]
fn a_file_an_installshield_cabinet_hides_is_scanned_in_native_mode_too() {
    const REQUIREMENT: &str = "A File An InstallShield Cabinet Hides Is Scanned In Native Mode Too";
    let scanner = Scanner::named("installshield-hidden-files");
    let first = unlike_anything(1, 30_000);
    let member = holding_the_member(2, 25_000);
    for edition in EDITIONS {
        let files = [
            CabinetFile::holding("a.exe", &first, Packed::InChunks),
            CabinetFile::holding("b.dll", &member, Packed::InChunks),
        ];
        let deleted = [files[0].clone(), files[1].clone().flagged(INVALID)];
        let mut unlisted = CabinetSet::in_one_cabinet(edition, &files);
        unlisted[COUNT_AT] = 1;
        let set = CabinetSet::of(edition, &deleted, usize::MAX / 2);
        let no_file = CabinetSet::of(edition, &files[..1], usize::MAX / 2);
        let mut named = no_file.named();
        let of_no_table = CabinetSet::in_one_cabinet(edition, &files[1..]);
        named.push(("data7.cab".to_owned(), &of_no_table));
        for (case, holder) in [
            (
                "a file marked as deleted",
                CabinetSet::in_one_cabinet(edition, &deleted),
            ),
            (
                "a file marked as deleted, behind a program",
                behind_a_program(&records(&set.named())),
            ),
            ("a file no table lists", unlisted),
            (
                "a cabinet no table names",
                behind_a_program(&records(&named)),
            ),
        ] {
            let native = scanner.native(&holder, &[]);
            assert_eq!(
                native.detections,
                [MEMBER],
                "{REQUIREMENT}: {edition:?}: {case}: {:?}",
                native.findings
            );
        }
    }
}

fn section(virtual_address: u32, raw_pointer: u32, raw_size: usize) -> WindowsSection {
    let raw_size = u32::try_from(raw_size).unwrap();
    WindowsSection {
        virtual_address,
        virtual_size: raw_size,
        raw_pointer,
        raw_size,
    }
}

fn program_of(sections: Vec<WindowsSection>, length: usize) -> Vec<u8> {
    WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections,
        length,
    }
    .bytes()
}

fn claiming_certificates(mut installer: Vec<u8>, from: usize) -> Vec<u8> {
    let bytes = installer.len() - from;
    for (at, field) in [(0, from), (4, bytes)] {
        installer[CERTIFICATE_TABLE_AT + at..][..4]
            .copy_from_slice(&u32::try_from(field).unwrap().to_le_bytes());
    }
    installer
}

fn certificates() -> Vec<u8> {
    let mut table = vec![0, 0, 0, 0, 0, 2, 2, 0, 0x30, 0x82, 0, 0xf4];
    table.resize(256, 0x17);
    table[..4].copy_from_slice(&256u32.to_le_bytes());
    table
}

fn signed(installer: Vec<u8>) -> Vec<u8> {
    let from = installer.len();
    claiming_certificates([installer, certificates()].concat(), from)
}

fn installers_keeping_their_files_elsewhere(contents: &[u8]) -> [(&'static str, Vec<u8>); 3] {
    let after = |fields: &[(usize, [u32; 2])]| {
        let mut program = program_of(vec![section(0x1000, 0x400, 0x200)], 0x600);
        for (at, [first, second]) in fields {
            program[*at..at + 4].copy_from_slice(&first.to_le_bytes());
            program[at + 4..at + 8].copy_from_slice(&second.to_le_bytes());
        }
        program.resize(0x630, 0);
        [program.as_slice(), contents].concat()
    };
    let with_a_gap = vec![section(0x1000, 0x400, 0x200), section(0x2000, 0x800, 0x400)];
    let mut from_within_its_last_section = program_of(with_a_gap, 0xc00);
    from_within_its_last_section.truncate(0xa00);
    from_within_its_last_section.extend_from_slice(contents);
    [
        ("from within its last section", from_within_its_last_section),
        (
            "after its certificate table",
            after(&[(CERTIFICATE_TABLE_AT, [0x600, 0x30])]),
        ),
        (
            "after its debug data",
            after(&[
                (DEBUG_DIRECTORY_AT, [0x1000, 28]),
                (0x400 + 16, [0x30, 0]),
                (0x400 + 24, [0x600, 0]),
            ]),
        ),
    ]
}

#[test]
fn the_files_of_an_installshield_setup_stream_are_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "The Files Of An InstallShield Setup Stream Are Scanned In Native Mode";
    let scanner = Scanner::named("installshield-setup-stream");
    let first = unlike_anything(1, 30_000);
    let member = holding_the_member(2, 25_000);
    let files: [(&str, &[u8]); 2] = [("0x0409.ini", &first), ("Setup of it.msi", &member)];
    for contents in [setup_stream(&files), stored_package(&files)] {
        let installer = behind_a_program(&contents);
        let native = scanner.native(&installer, &[]);
        assert!(
            native.detections.iter().all(|name| name == MEMBER) && !native.detections.is_empty(),
            "{REQUIREMENT}: {:?}",
            native.findings
        );
        let below = scanner.hashes_below(&installer, &[UNPROVED]);
        for contents in [&first, &member] {
            assert!(below.contains(&sha256(contents)), "{REQUIREMENT}");
        }
        assert_eq!(
            scanner.hashes_below(&installer, &[]),
            Vec::<String>::new(),
            "{REQUIREMENT}: left out of a comparison report"
        );
    }
    for (place, installer) in installers_keeping_their_files_elsewhere(&setup_stream(&files)) {
        let native = scanner.native(&installer, &[]);
        assert_eq!(
            native.detections,
            [MEMBER],
            "{REQUIREMENT}: {place}: {:?}",
            native.findings
        );
        let below = scanner.hashes_below(&installer, &[UNPROVED]);
        for contents in [&first, &member] {
            assert!(
                below.contains(&sha256(contents)),
                "{REQUIREMENT}: {place}: {below:?}"
            );
        }
    }
    let clean = behind_a_program(&setup_stream(&files[..1]));
    for clean in [clean.clone(), signed(clean)] {
        let native = scanner.native(&clean, &[]);
        assert_eq!(
            native.verdict, "clean",
            "{REQUIREMENT}: {:?}",
            native.findings
        );
    }
    let whole = behind_a_program(&setup_stream(&files));
    let starts_at = whole.len() - setup_stream(&files).len();
    let second_file_at = starts_at + setup_stream(&files[..1]).len();
    for claimed_from in [starts_at, second_file_at] {
        let native = scanner.native(&claiming_certificates(whole.clone(), claimed_from), &[]);
        assert_eq!(
            native.detections,
            [MEMBER],
            "{REQUIREMENT}: its files claimed as certificates from {claimed_from}: {:?}",
            native.findings
        );
    }
    assert_eq!(
        scanner.native(&signed(whole), &[]).detections,
        [MEMBER],
        "{REQUIREMENT}: signed"
    );
}

#[test]
fn what_debar_cannot_read_of_an_installshield_installer_is_named() {
    const REQUIREMENT: &str = "What Debar Cannot Read Of An InstallShield Installer Is Named";
    let scanner = Scanner::named("installshield-left-unread");
    let contents = unlike_anything(1, 30_000);
    let files: Vec<CabinetFile> = ["a.exe", "b.dll"]
        .iter()
        .map(|name| CabinetFile::holding(name, &contents, Packed::InChunks))
        .collect();
    for edition in EDITIONS {
        let set = CabinetSet::of(edition, &files, 40_000);
        let mut without_its_second = set.named();
        without_its_second.remove(2);
        let damaged = [
            files[0].clone(),
            CabinetFile::of_the_chunks(
                "b.dll",
                &[raw_stream(&contents[..500]), vec![0xff; 40]],
                900,
            ),
        ];
        let shorter = CabinetFile {
            expanded: 30_001,
            ..files[0].clone()
        };
        let mut without_tables = CabinetSet::in_one_cabinet(edition, &files);
        without_tables[16..20].fill(0);
        for (case, holder, named) in [
            (
                "a volume that is missing",
                behind_a_program(&records(&without_its_second)),
                "missing-volume",
            ),
            ("a volume alone", set.volumes[1].clone(), "missing-volume"),
            (
                "a cabinet without its tables",
                without_tables,
                "missing-volume",
            ),
            (
                "a damaged chunk",
                CabinetSet::in_one_cabinet(edition, &damaged),
                "damaged-structure",
            ),
            (
                "a file shorter than its tables say",
                CabinetSet::in_one_cabinet(edition, &[shorter]),
                "damaged-structure",
            ),
        ] {
            let native = scanner.native(&holder, &[]);
            assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}: {case}");
            assert!(
                native.limits_named.iter().any(|limit| limit == named),
                "{REQUIREMENT}: {edition:?}: {case}: {:?}",
                native.findings
            );
        }
        let native = scanner.native(
            &CabinetSet::in_one_cabinet(edition, &files),
            &["--limits.extra-size=20KiB"],
        );
        assert!(
            native
                .limits_named
                .iter()
                .any(|limit| limit == "extra-size"),
            "{REQUIREMENT}: {:?}",
            native.findings
        );
    }
}

fn symbol_table() -> Vec<u8> {
    let source_file = b".file\0\0\x005\0\0\0\xfe\xff\0\0\x67\x01crtexe.c\0\0\0\0\0\0\0\0\0\0";
    let symbol = b"_start\0\0\x10\0\0\0\x01\0 \0\x03\0";
    [source_file.as_slice(), &symbol.repeat(60)].concat()
}

#[test]
fn a_file_that_only_starts_like_an_installshield_cabinet_names_nothing() {
    const REQUIREMENT: &str = "A File That Only Starts Like An InstallShield Cabinet Names Nothing";
    let scanner = Scanner::named("installshield-lookalikes");
    let noise = unlike_anything(5, 3_000);
    for lookalike in [
        b"ISc(".to_vec(),
        b"ISc(x) is a function that some file explains\n".repeat(40),
        [b"ISc(".as_slice(), &[0x77; 16], &noise].concat(),
        behind_a_program(b"a\0b\0c\0twelve\0and text that follows a program"),
        behind_a_program(&noise),
        behind_a_program(&symbol_table()),
    ] {
        let native = scanner.native(&lookalike, &[]);
        assert_eq!(
            native.verdict, "clean",
            "{REQUIREMENT}: {:?}",
            native.findings
        );
        assert_eq!(scanner.hashes_below(&lookalike, &[UNPROVED]).len(), 0);
    }
}
