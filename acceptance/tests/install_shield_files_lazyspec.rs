#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::path::Path;

use acceptance::install_shield::{
    EncodedFile, encoded_package, encoded_package_declaring, record, record_at, records,
    setup_stream, stored_package, zlib_stream,
};
use acceptance::install_shield_cabinets::{
    CabinetFile, CabinetSet, Edition, INVALID, Packed, compressed_to, not_marked_as_split,
    of_the_version, place_in_the_cabinet, raw_stream, with_data_starting_at,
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
1:*:4d5a{60-300}50450000:PE:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:0,1024:3c68746d6c3e:HTML:CL_TYPE_ANY:CL_TYPE_HTML
1:0,1024:3c7363726970743e:HTML-SCRIPT:CL_TYPE_ANY:CL_TYPE_HTML
1:0,1024:255044462d:PDF:CL_TYPE_ANY:CL_TYPE_PDF
1:*:496e7374616c6c536869656c6400{292}0600000000000000????????????????0000000001:ISHIELD-MSI:CL_TYPE_ANY:CL_TYPE_ISHIELD_MSI
";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const INSTALLER: &str = "installshield-installer";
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
    named: Vec<String>,
    findings: Vec<Value>,
}

impl Native {
    fn names_the_installer_alone_where_it_is_marked(&self, contents: &[u8], case: &str) {
        let is_marked = [b"InstallShield\0", b"ISSetupStream\0"]
            .iter()
            .any(|mark| contents.windows(mark.len()).any(|bytes| bytes == *mark));
        let mut named = self.named.clone();
        named.dedup();
        let expected: &[&str] = if is_marked { &[INSTALLER] } else { &[] };
        assert_eq!(named, expected, "{case}: {:?}", self.findings);
    }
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

    fn compares_each_file_once(&self, contents: &[u8], files: &[&[u8]], case: &str) {
        let objects = self.objects(contents, &[UNPROVED]);
        assert_eq!(objects[0]["limits"], serde_json::json!([]), "{case}");
        for file in files {
            let digest = sha256(file);
            let times = objects
                .iter()
                .filter(|object| object["sha256"] == digest.as_str())
                .count();
            assert_eq!(times, 1, "{case}: {objects:?}");
        }
    }

    fn native(&self, contents: &[u8], settings: &[&str]) -> Native {
        let mut all = vec!["--matching.every-match=true"];
        all.extend_from_slice(settings);
        let record = native_scan(self.image(), &all, &self.input(contents)).unwrap();
        let list = |field: &str| record[field].as_array().cloned().unwrap_or_default();
        let texts = |field: &str, key: &str| -> Vec<String> {
            list(field)
                .iter()
                .filter_map(|entry| entry[key].as_str().map(str::to_owned))
                .collect()
        };
        Native {
            verdict: record["verdict"].as_str().unwrap().to_owned(),
            detections: texts("detections", "name"),
            named: [texts("findings", "limit"), texts("findings", "what")].concat(),
            findings: list("findings"),
        }
    }
}

impl Scanner {
    fn finds_the_member_and_names_no_fault(&self, contents: &[u8], case: &str) {
        let native = self.native(contents, &[]);
        assert_eq!(native.detections, [MEMBER], "{case}: {:?}", native.findings);
        native.names_the_installer_alone_where_it_is_marked(contents, case);
    }

    fn finds_the_member_and_names_nothing(&self, contents: &[u8], case: &str) {
        let native = self.native(contents, &[]);
        assert_eq!(native.detections, [MEMBER], "{case}: {:?}", native.findings);
        assert!(native.named.is_empty(), "{case}: {:?}", native.findings);
    }

    fn names_no_fault(&self, contents: &[u8], case: &str) {
        self.native(contents, &[])
            .names_the_installer_alone_where_it_is_marked(contents, case);
    }

    fn names(&self, contents: &[u8], limit: &str, case: &str) -> Native {
        let native = self.native(contents, &[]);
        assert!(
            native.named.iter().any(|named| named == limit),
            "{case}: {:?}",
            native.findings
        );
        native
    }

    fn finds_nothing_to_name(&self, contents: &[u8], case: &str) {
        let native = self.native(contents, &[]);
        assert_eq!(native.verdict, "clean", "{case}: {:?}", native.findings);
    }

    fn scans_each_of(&self, contents: &[u8], files: &[&[u8]], case: &str) {
        let databases = self.directory.join("databases-of-whole-files");
        std::fs::create_dir_all(&databases).unwrap();
        let names: Vec<String> = (0..files.len())
            .map(|number| format!("Test.File{number}"))
            .collect();
        let mut known = String::new();
        for (name, file) in names.iter().zip(files) {
            writeln!(known, "{}:{}:{name}", sha256(file), file.len()).unwrap();
        }
        for (name, lines) in [("types.ftm", FILE_TYPES), ("known.hsb", &known)] {
            write_file(&databases.join(name), lines.as_bytes()).unwrap();
        }
        let image = compile(&databases, &self.directory, "whole-files")
            .unwrap()
            .image;
        let record = native_scan(
            &image,
            &["--matching.every-match=true"],
            &self.input(contents),
        )
        .unwrap();
        let found = record["detections"].to_string();
        for name in names {
            assert!(
                found.contains(&format!("\"{name}.UNOFFICIAL\"")),
                "{case}: {name} is not scanned by itself: {record}"
            );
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

    let short = holding_the_member(2, 60);
    let mut marked_like_a_cabinet = encoded_package(&[EncodedFile::holding("a.exe", &short)]);
    marked_like_a_cabinet[..14].copy_from_slice(b"ISc(\0\x60\0\x01\0\0\0\0\0\0");
    marked_like_a_cabinet.extend(encoded_package(&[EncodedFile::holding("b.exe", &short)]));
    let case = format!("{REQUIREMENT}: a package whose mark is that of a cabinet");
    assert!(
        scanner
            .hashes_below(&marked_like_a_cabinet, &[])
            .contains(&sha256(&short)),
        "{case}"
    );

    for file in [&package, &installer] {
        let native = scanner.native(file, &[]);
        assert_eq!(native.detections, [MEMBER], "{REQUIREMENT}");
        let clean = encoded_package(&[EncodedFile::holding("setup.exe", &first)]);
        let native = scanner.native(&clean, &[]);
        assert!(native.detections.is_empty(), "{REQUIREMENT}");
        native.names_the_installer_alone_where_it_is_marked(&clean, REQUIREMENT);
    }
}

fn holding_no_data(name: &[u8]) -> Vec<u8> {
    let wide: Vec<u8> = name.iter().flat_map(|byte| [*byte, 0]).collect();
    let mut bytes = u32::try_from(wide.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend([6, 0, 0, 0]);
    bytes.resize(24, 0);
    bytes[22] = 1;
    bytes.extend(wide);
    bytes
}

fn with_an_entry_of_no_data(name: &str, after: &[u8]) -> [(&'static str, Vec<u8>); 2] {
    let mut stream = setup_stream(&[]);
    stream[14] = 2;
    stream.extend(holding_no_data(name.as_bytes()));
    stream.extend_from_slice(&setup_stream(&[("after.msi", after)])[46..]);
    let stored = stored_package(&[(name, b""), ("after.msi", after)]);
    [("a stored package", stored), ("a setup stream", stream)]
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
                .named
                .iter()
                .any(|named| named == "damaged-structure"),
            "{REQUIREMENT}: {case}: {:?}",
            native.findings
        );
    }

    for (name, is_garbage) in [("\u{1}\u{2}", true), ("empty.txt", false)] {
        for (form, contents) in with_an_entry_of_no_data(name, &member) {
            let installer = behind_a_program(&contents);
            let case = format!("{REQUIREMENT}: {form} with {name:?} and no data");
            if is_garbage {
                let native = scanner.names(&installer, "damaged-structure", &case);
                assert_eq!(native.detections, [MEMBER], "{case}");
            } else {
                scanner.finds_the_member_and_names_no_fault(&installer, &case);
            }
        }
    }
}

fn behind_a_program(contents: &[u8]) -> Vec<u8> {
    [program_with_resources(&[]).as_slice(), contents].concat()
}

const COUNT_AT: usize = 512 + 0x28;
const EDITIONS: [Edition; 2] = [Edition::FilesPointedAt, Edition::FilesInRecords];

fn files_that_end_like_a_certificate_without_being_one(scanner: &Scanner, requirement: &str) {
    let member = holding_the_member(2, 2_000);
    for (case, length, revision) in [
        ("whose content does not fill it", 16u32, 2u8),
        ("of no known revision", 256, 3),
        ("that is longer than the file", 256, 2),
    ] {
        let mut start = certificates()[..16].to_vec();
        start[..4].copy_from_slice(&length.to_le_bytes());
        start[5] = revision;
        if length == 16 {
            start[10] = 0x07;
        }
        let ending = if revision == 3 {
            let mut whole = certificates();
            whole[5] = revision;
            whole
        } else {
            start
        };
        let file = [member.as_slice(), &ending].concat();
        let installer = behind_a_program(&stored_package(&[("a.exe", &file)]));
        let claimed_from = installer.len() - ending.len();
        let installer = claiming_certificates(installer, claimed_from);
        let case = format!("{requirement}: a file ending in a certificate header {case}");
        scanner.finds_the_member_and_names_no_fault(&installer, &case);
        scanner.scans_each_of(&installer, &[&file], &case);
    }
}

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

    one_form_of_setup_after_another(&scanner, REQUIREMENT);
    records_that_end_the_installer(&scanner, REQUIREMENT);
    installers_within_another_program(&scanner, REQUIREMENT);
    files_that_end_like_a_certificate_without_being_one(&scanner, REQUIREMENT);
    setups_beside_certificate_tables(&scanner, REQUIREMENT);
    certificates_of_every_length_between_setups(&scanner, REQUIREMENT);
    setups_after_a_package_whose_last_file_is_empty(&scanner, REQUIREMENT);
    a_certificate_that_reads_like_one_more_file(&scanner, REQUIREMENT);
}

fn a_certificate_that_reads_like_one_more_file(scanner: &Scanner, requirement: &str) {
    const LENGTH_OF_ITS_DATA_AT: usize = 260 + 8;
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let mut certificate = certificates();
    certificate.resize(520, 0);
    certificate[..4].copy_from_slice(&520u32.to_le_bytes());
    certificate[10..12].copy_from_slice(&508u16.to_be_bytes());
    certificate[LENGTH_OF_ITS_DATA_AT] = 100;
    for (form, write) in &FORMS[..2] {
        for (after, write_after) in FORMS {
            let installer = behind_a_program(
                &[write(&first), certificate.clone(), write_after(&second)].concat(),
            );
            let case = format!("{requirement}: {form}, a certificate like a file, {after}");
            scanner.finds_the_member_and_names_no_fault(&installer, &case);
            scanner.scans_each_of(&installer, &[&first, &second], &case);
        }
    }
}

fn certificates_of_every_length_between_setups(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    for (form, write) in &FORMS[1..] {
        for signed_bytes in [30, 37, 127] {
            let installer = behind_a_program(
                &[
                    write(&first),
                    certificate_of(signed_bytes),
                    write(&second),
                    certificate_of(signed_bytes),
                ]
                .concat(),
            );
            let case = format!("{requirement}: {form}, a certificate of {signed_bytes} between");
            scanner.finds_the_member_and_names_no_fault(&installer, &case);
            scanner.scans_each_of(&installer, &[&first, &second], &case);
        }
    }
}

fn setups_after_a_package_whose_last_file_is_empty(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let package = stored_package(&[("a.exe", &first), ("none.txt", b"")]);
    for (form, write) in FORMS {
        for (between, bytes) in [("nothing", Vec::new()), ("a certificate", certificates())] {
            let setups = [package.clone(), bytes, write(&second)].concat();
            for program in [program_with_resources(&[]), program_of_64_bits()] {
                let installer = [program, setups.clone()].concat();
                let case = format!(
                    "{requirement}: {form} after a package whose last file is empty, \
                     {between} between"
                );
                scanner.finds_the_member_and_names_no_fault(&installer, &case);
                scanner.scans_each_of(&installer, &[&first, &second], &case);
            }
        }
    }
    let case = format!("{requirement}: a package whose last file is empty, then other bytes");
    let installer = behind_a_program(&[package, second].concat());
    scanner.names(&installer, "damaged-structure", &case);
}

type Form = (&'static str, fn(&[u8]) -> Vec<u8>);

const PACKAGE: &str = "a package";
const RECORDS: &str = "records";
const FORMS: [Form; 4] = [
    (PACKAGE, |contents| {
        encoded_package(&[EncodedFile::holding("a.exe", contents)])
    }),
    ("a stored package", |contents| {
        stored_package(&[("b.exe", contents)])
    }),
    ("a setup stream", |contents| {
        setup_stream(&[("c.exe", contents)])
    }),
    (RECORDS, |contents| record("d.exe", contents)),
];

fn one_form_of_setup_after_another(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    for (before, write_before) in FORMS {
        for (after, write_after) in FORMS {
            let installer =
                behind_a_program(&[write_before(&first), write_after(&second)].concat());
            let case = format!("{requirement}: {after} after {before}");
            if before == RECORDS && after != PACKAGE {
                scanner.finds_the_member_and_names_nothing(&installer, &case);
            } else {
                scanner.finds_the_member_and_names_no_fault(&installer, &case);
            }
            scanner.scans_each_of(&installer, &[&first, &second], &case);
        }
    }
}

fn records_that_end_the_installer(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let files = two_files(&first, &second);
    let without_a_path = |name: &str, contents: &[u8]| record_at(name, "", contents);
    let pathless = [
        without_a_path("a.exe", &first),
        without_a_path("b.exe", &second),
    ]
    .concat();
    let set_of = |edition| records(&CabinetSet::of(edition, &files, usize::MAX / 2).named());
    for (case, carried) in [
        (
            "one record without a path",
            without_a_path("a.exe", &second),
        ),
        ("records without a path", pathless.clone()),
        (
            "records without a path, then a byte",
            [pathless, vec![0]].concat(),
        ),
        (
            "a record that ends the file",
            [record("a.exe", &first), record("b.exe", &second)].concat(),
        ),
        (
            "a set of the first edition that ends the file",
            set_of(Edition::FilesPointedAt),
        ),
        (
            "a set of the later edition that ends the file",
            set_of(Edition::FilesInRecords),
        ),
    ] {
        let installer = behind_a_program(&carried);
        let case = format!("{requirement}: {case}");
        scanner.finds_the_member_and_names_no_fault(&installer, &case);
        scanner.scans_each_of(&installer, &[&second], &case);
    }
}

fn setups_beside_certificate_tables(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let claiming = |write: fn(&[u8]) -> Vec<u8>, between: Vec<u8>| {
        let before = behind_a_program(&write(&first));
        let claimed_from = before.len();
        claiming_certificates([before, between, write(&second)].concat(), claimed_from)
    };
    let is_read = |installer: Vec<u8>, case: &str| {
        let native = scanner.native(&installer, &[]);
        assert_eq!(native.detections, [MEMBER], "{case}: {:?}", native.findings);
        scanner.scans_each_of(&installer, &[&second], case);
    };
    let signed_names_nothing = |(form, write): Form| {
        let case = format!("{requirement}: {form} before its certificates");
        scanner.names_no_fault(&signed(behind_a_program(&write(&first))), &case);
        let installer = signed(behind_a_program(&write(&second)));
        scanner.finds_the_member_and_names_no_fault(&installer, &case);
    };
    for (form, write) in FORMS {
        let case = format!("{requirement}: {form} claimed as certificates");
        is_read(claiming(write, Vec::new()), &case);
    }
    for form in &FORMS[1..] {
        signed_names_nothing(*form);
    }
    for (form, write) in FORMS {
        let case = format!("{requirement}: {form} claimed with the certificate before it");
        is_read(claiming(write, certificates()), &case);
    }
    signed_names_nothing(FORMS[0]);
}

fn old_volumes_whose_files_are_not_marked_as_split(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 30_000);
    let second = holding_the_member(2, 25_000);
    let third = unlike_anything(3, 20_000);
    for packed in [Packed::InChunks, Packed::NotAtAll] {
        let files = [
            CabinetFile::holding("a.exe", &first, packed),
            CabinetFile::holding("b.dll", &second, packed),
            CabinetFile::holding("c.dll", &third, packed),
        ];
        for bytes_a_volume in [7_001, 40_000] {
            let mut set = CabinetSet::of(Edition::FilesPointedAt, &files, bytes_a_volume);
            not_marked_as_split(&mut set.header, files.len());
            let case = format!(
                "{requirement}: split files without their flag, {packed:?}, {bytes_a_volume}"
            );
            let installer = behind_a_program_as_records(&set);
            scanner.finds_the_member_and_names_no_fault(&installer, &case);
            scanner.scans_each_of(&installer, &[&first, &second, &third], &case);
        }
    }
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
                scanner.compares_each_file_once(
                    &alone,
                    &[&first, &member],
                    &format!("{REQUIREMENT}: {case}"),
                );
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

    cabinets_of_every_known_version(&scanner, REQUIREMENT);
    old_volumes_whose_files_are_not_marked_as_split(&scanner, REQUIREMENT);
    cabinets_that_start_like_another_type(&scanner, REQUIREMENT);
    valid_installers_of_sets(&scanner, REQUIREMENT);
    bytes_of_a_cabinet_that_hold_no_file(&scanner, REQUIREMENT);
    sets_whose_cabinets_are_not_all_read_from(&scanner, REQUIREMENT);
}

fn two_files(first: &[u8], second: &[u8]) -> [CabinetFile; 2] {
    [
        CabinetFile::holding("a.exe", first, Packed::InChunks),
        CabinetFile::holding("b.dll", second, Packed::InChunks),
    ]
}

fn behind_a_program_as_records(set: &CabinetSet) -> Vec<u8> {
    behind_a_program(&[records(&set.named()), vec![0]].concat())
}

fn cabinets_of_every_known_version(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let files = two_files(&first, &second);
    for (version, edition) in [
        (0x0100_5100, Edition::FilesPointedAt),
        (0x0100_6000, Edition::FilesInRecords),
        (0x0200_01f4, Edition::FilesPointedAt),
        (0x0200_03e8, Edition::FilesInRecords),
        (0x0400_01f4, Edition::FilesPointedAt),
        (0x0400_0640, Edition::FilesInRecords),
        (0x0300_0000, Edition::FilesPointedAt),
    ] {
        let case = format!("{requirement}: version {version:#x}");
        let alone = of_the_version(CabinetSet::in_one_cabinet(edition, &files), version);
        let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
        set.header = of_the_version(set.header, version);
        set.volumes = set
            .volumes
            .into_iter()
            .map(|volume| of_the_version(volume, version))
            .collect();
        for holder in [alone, behind_a_program_as_records(&set)] {
            scanner.finds_the_member_and_names_no_fault(&holder, &case);
            scanner.scans_each_of(&holder, &[&first, &second], &case);
        }
    }
}

fn cabinets_that_start_like_another_type(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let files = two_files(&first, &second);
    for edition in EDITIONS {
        for (mark, typed_as) in [
            (b"<html>".as_slice(), "CL_TYPE_HTML"),
            (b"<script>", "CL_TYPE_HTML"),
            (b"%PDF-1.4", "CL_TYPE_PDF"),
        ] {
            let mut cabinet = CabinetSet::in_one_cabinet(edition, &files);
            cabinet[0x80..0x80 + mark.len()].copy_from_slice(mark);
            let case = format!("{requirement}: {edition:?} starting a {typed_as} file");
            assert_eq!(
                scanner.objects(&cabinet, &[])[0]["type"],
                typed_as,
                "{case}"
            );
            scanner.finds_the_member_and_names_no_fault(&cabinet, &case);
            scanner.scans_each_of(&cabinet, &[&first, &second], &case);
        }
    }
}

fn valid_installers_of_sets(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 30_000);
    let second = holding_the_member(2, 25_000);
    let files = two_files(&first, &second);
    for edition in EDITIONS {
        let set = CabinetSet::of(edition, &files, 7_001);
        let mut header_last = set.named();
        header_last.rotate_left(1);
        let mut after_a_file = set.named();
        after_a_file.insert(0, ("setup.exe".to_owned(), &first[..900]));
        let alone = CabinetSet::in_one_cabinet(edition, &files);
        let lone = vec![("data1.cab".to_owned(), alone.as_slice())];
        for (case, named) in [
            ("over several volumes", set.named()),
            ("with its header last", header_last),
            ("after another file", after_a_file),
            ("in a cabinet by itself", lone),
        ] {
            let case = format!("{requirement}: {edition:?}: a set {case}");
            let installer = behind_a_program(&[records(&named), vec![0]].concat());
            scanner.finds_the_member_and_names_no_fault(&installer, &case);
            scanner.scans_each_of(&installer, &[&first, &second], &case);
        }
    }
}

fn bytes_of_a_cabinet_that_hold_no_file(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let left_over = unlike_anything(9, 300);
    let files = two_files(&first, &second);
    for edition in EDITIONS {
        let case = format!("{requirement}: {edition:?}: leftovers below offset 512");
        let mut alone = CabinetSet::in_one_cabinet(edition, &files);
        alone[100..100 + left_over.len()].copy_from_slice(&left_over);
        scanner.finds_the_member_and_names_no_fault(&alone, &case);
        let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
        set.volumes[0][100..100 + left_over.len()].copy_from_slice(&left_over);
        scanner.finds_the_member_and_names_no_fault(&behind_a_program_as_records(&set), &case);

        let case = format!("{requirement}: {edition:?}: the files all beside the cabinet");
        let mut alone = CabinetSet::in_one_cabinet(edition, &files);
        let data_at = alone.len() - files[0].data.len() - files[1].data.len();
        alone.truncate(data_at);
        for file in 0..files.len() {
            place_in_the_cabinet(&mut alone, edition, files.len(), file, data_at);
        }
        scanner.finds_nothing_to_name(&alone, &case);
    }
}

fn sets_whose_cabinets_are_not_all_read_from(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 30_000);
    let second = holding_the_member(2, 25_000);
    let files = two_files(&first, &second);
    for edition in EDITIONS {
        let cut_up = CabinetSet::of(edition, &files, 7_001);
        let mut named = cut_up.named();
        named.reverse();
        let case = format!("{requirement}: {edition:?}: a set in the reverse order");
        let installer = behind_a_program(&[records(&named), vec![0]].concat());
        scanner.finds_the_member_and_names_no_fault(&installer, &case);
        scanner.scans_each_of(&installer, &[&first, &second], &case);

        let mut beside = CabinetSet::of(edition, &files, usize::MAX / 2);
        let data_at = beside.volumes[0].len() - files[0].data.len() - files[1].data.len();
        beside.volumes[0].truncate(data_at);
        for file in 0..files.len() {
            place_in_the_cabinet(&mut beside.header, edition, files.len(), file, data_at);
        }
        let case = format!("{requirement}: {edition:?}: a set whose files all lie beside it");
        scanner.finds_nothing_to_name(&behind_a_program_as_records(&beside), &case);
    }
}

fn hidden_whatever_holds_the_cabinet(scanner: &Scanner, requirement: &str, edition: Edition) {
    let first = unlike_anything(1, 3_000);
    let member = holding_the_member(2, 2_000);
    let files = two_files(&first, &member);
    let of = |second: CabinetFile| vec![files[0].clone(), second];
    let unlisted = "a file no table lists, the last";
    let no_size = CabinetFile {
        expanded: 0,
        ..files[1].clone()
    };
    let mut cases = vec![
        (
            "a file marked as deleted",
            of(files[1].clone().flagged(INVALID)),
        ),
        ("a file of no size in the tables", of(no_size)),
        (unlisted, of(files[1].clone())),
    ];
    if edition == Edition::FilesInRecords {
        let other = files[1].clone().linked_to(0);
        cases.push(("a file linked to one with other data", of(other)));
        cases.push(("a file linked to itself", of(files[1].clone().linked_to(1))));
    }
    for (case, files) in cases {
        let mut alone = CabinetSet::in_one_cabinet(edition, &files);
        let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
        if case == unlisted {
            alone[COUNT_AT] = 1;
            set.header[COUNT_AT] = 1;
        }
        for (holder_name, holder) in [
            ("alone", alone),
            ("behind a program", behind_a_program_as_records(&set)),
        ] {
            let case = format!("{requirement}: {edition:?}: {case}, {holder_name}");
            let native = scanner.native(&holder, &[]);
            assert_eq!(native.detections, [MEMBER], "{case}: {:?}", native.findings);
            if case.contains("linked to") {
                scanner.finds_the_member_and_names_no_fault(&holder, &case);
            }
            if case.contains("deleted") {
                assert!(
                    !scanner
                        .hashes_below(&holder, &[])
                        .contains(&sha256(&member)),
                    "{case}: left out of a comparison report"
                );
            }
        }
    }
    hidden_right_behind_a_volume_header(scanner, requirement, edition);
    files_linked_to_the_same_data(scanner, requirement, edition);
    listed_where_another_file_lies(scanner, requirement, edition);
    data_no_table_lists(scanner, requirement, edition);
    hidden_behind_what_a_header_says(scanner, requirement, edition);
}

fn listed_where_another_file_lies(scanner: &Scanner, requirement: &str, edition: Edition) {
    let member = holding_the_member(2, 2_000);
    let compressed = CabinetFile::holding("b.dll", &member, Packed::InChunks);
    let stored = CabinetFile::holding("a.exe", &compressed.data, Packed::NotAtAll);
    let files = [
        CabinetFile {
            data: Vec::new(),
            ..compressed
        },
        stored.clone(),
    ];
    let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
    let data_at = set.volumes[0].len() - stored.data.len();
    place_in_the_cabinet(&mut set.header, edition, files.len(), 0, data_at);
    compressed_to(&mut set.header, edition, files.len(), 0, stored.data.len());
    let holder = behind_a_program_as_records(&set);
    let case = format!("{requirement}: {edition:?}: a file where another one is stored");
    scanner.finds_the_member_and_names_no_fault(&holder, &case);
    scanner.scans_each_of(&holder, &[&stored.data, &member], &case);
}

fn hidden_right_behind_a_volume_header(scanner: &Scanner, requirement: &str, edition: Edition) {
    let first = unlike_anything(1, 40);
    let member = holding_the_member(2, 200);
    let long_member = holding_the_member(3, 9_000);
    let deleted =
        |contents: &[u8], packed| CabinetFile::holding("b.dll", contents, packed).flagged(INVALID);
    let listed = CabinetFile::holding("a.exe", &first, Packed::InChunks);
    let whole = usize::MAX / 2;
    for data_at in [84, 100, 512] {
        for packed in [Packed::InChunks, Packed::AsOneStream, Packed::NotAtAll] {
            for (contents, bytes_a_volume) in [(&member, whole), (&long_member, 300)] {
                let files = [listed.clone(), deleted(contents, packed)];
                let set = CabinetSet::with_data_at(data_at, edition, &files, bytes_a_volume);
                let holder = behind_a_program_as_records(&set);
                let case = format!(
                    "{requirement}: {edition:?}: a deleted file of {} bytes, {packed:?}, \
                     data from {data_at} on",
                    contents.len()
                );
                scanner.finds_the_member_and_names_no_fault(&holder, &case);
                scanner.scans_each_of(&holder, &[&first, contents], &case);
            }
        }
        let files = [
            listed.clone(),
            CabinetFile::holding("b.dll", &member, Packed::InChunks),
        ];
        let mut set = CabinetSet::with_data_at(data_at, edition, &files, whole);
        set.header[COUNT_AT] = 1;
        let holder = behind_a_program_as_records(&set);
        let case = format!("{requirement}: {edition:?}: an unlisted file from {data_at} on");
        scanner.names(&holder, "damaged-structure", &case);
        scanner.scans_each_of(&holder, &[&first, &member], &case);
    }
    let files = [
        listed,
        CabinetFile::holding("b.dll", &long_member, Packed::InChunks),
    ];
    let mut set = CabinetSet::with_data_at(100, edition, &files, 300);
    set.header[COUNT_AT] = 1;
    set.volumes = set
        .volumes
        .into_iter()
        .map(|volume| with_data_starting_at(volume, 512))
        .collect();
    let case = format!("{requirement}: {edition:?}: unlisted where only its pieces are stated");
    scanner.names(
        &behind_a_program_as_records(&set),
        "damaged-structure",
        &case,
    );
}

fn hidden_behind_what_a_header_says(scanner: &Scanner, requirement: &str, edition: Edition) {
    const TABLES_LENGTH_AT: usize = 16;
    let first = unlike_anything(1, 60);
    let member = holding_the_member(2, 200);
    let files = [
        CabinetFile::holding("a.exe", &first, Packed::InChunks),
        CabinetFile::holding("b.dll", &member, Packed::InChunks),
    ];
    let whole = usize::MAX / 2;
    let of = |data_at, tables_said_to_be_of: Option<u32>| {
        let mut set = CabinetSet::with_data_at(data_at, edition, &files, whole);
        set.header[COUNT_AT] = 1;
        let length = set.volumes[0].len();
        let mut volume = with_data_starting_at(set.volumes[0].clone(), length);
        if let Some(said) = tables_said_to_be_of {
            volume[12..16].copy_from_slice(&512u32.to_le_bytes());
            volume[TABLES_LENGTH_AT..][..4].copy_from_slice(&said.to_le_bytes());
        }
        set.volumes[0] = volume;
        behind_a_program_as_records(&set)
    };
    let mut alone = CabinetSet::in_one_cabinet(edition, &files);
    alone[COUNT_AT] = 1;
    let length = alone.len();
    let mut alone = with_data_starting_at(alone, length);
    alone[TABLES_LENGTH_AT..][..4].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    for (case, holder) in [
        ("tables said to fill the volume", of(512, Some(0x00ff_ffff))),
        ("tables said to be of a few bytes", of(512, Some(0x30))),
        ("data right behind the header", of(100, None)),
        ("tables said to run past the end", alone),
    ] {
        let case = format!("{requirement}: {edition:?}: an unlisted file, {case}");
        scanner.names(&holder, "damaged-structure", &case);
        scanner.scans_each_of(&holder, &[&first, &member], &case);
    }
    whose_header_moves_its_data_past_a_file(scanner, requirement, edition);
}

fn whose_header_moves_its_data_past_a_file(scanner: &Scanner, requirement: &str, edition: Edition) {
    const TABLES_LENGTH_AT: usize = 16;
    let first = unlike_anything(1, 600);
    let member = holding_the_member(2, 700);
    for packed in [Packed::InChunks, Packed::AsOneStream] {
        let hidden = CabinetFile::holding("b.dll", &member, packed);
        let listed = CabinetFile::holding("a.exe", &first, Packed::InChunks);
        let mut honest = CabinetSet::in_one_cabinet(edition, &[hidden.clone(), listed.clone()]);
        let data_at = honest.len() - hidden.data.len() - listed.data.len();
        let moved_to = data_at + hidden.data.len();
        let mut alone = CabinetSet::in_one_cabinet(edition, std::slice::from_ref(&listed));
        let tables_end_at = alone.len() - listed.data.len();
        alone.truncate(tables_end_at);
        alone.resize(data_at, 0);
        alone.extend_from_slice(&honest[data_at..]);
        place_in_the_cabinet(&mut alone, edition, 1, 0, moved_to);
        let alone = with_data_starting_at(alone, moved_to);
        let mut longer = alone.clone();
        let length = u32::from_le_bytes(longer[TABLES_LENGTH_AT..][..4].try_into().unwrap());
        let longer_by = u32::try_from(hidden.data.len()).unwrap();
        longer[TABLES_LENGTH_AT..][..4].copy_from_slice(&(length + longer_by).to_le_bytes());
        honest[COUNT_AT] = 1;
        for (case, cabinet) in [
            ("counted out", honest),
            ("its data said to start behind it", alone),
            ("its tables said to hold it", longer),
        ] {
            for (place, holder) in [
                ("by itself", cabinet.clone()),
                (
                    "in records",
                    behind_a_program(&[record("data1.cab", &cabinet), vec![0]].concat()),
                ),
            ] {
                let case =
                    format!("{requirement}: {edition:?}, {packed:?}, {place}: a file, {case}");
                scanner.names(&holder, "damaged-structure", &case);
                scanner.scans_each_of(&holder, &[&member], &case);
            }
        }
    }
    let files = [
        CabinetFile::holding("a.exe", &first, Packed::InChunks),
        CabinetFile::holding("b.exe", &first, Packed::InChunks),
    ];
    let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
    let hidden = CabinetFile::holding("b.dll", &member, Packed::InChunks).data;
    let length = u32::from_le_bytes(set.header[TABLES_LENGTH_AT..][..4].try_into().unwrap());
    let longer_by = u32::try_from(hidden.len()).unwrap();
    set.header[TABLES_LENGTH_AT..][..4].copy_from_slice(&(length + longer_by).to_le_bytes());
    set.header.extend_from_slice(&hidden);
    let holder = behind_a_program_as_records(&set);
    let case = format!("{requirement}: {edition:?}: a file behind the tables of a header");
    scanner.names(&holder, "damaged-structure", &case);
    scanner.scans_each_of(&holder, &[&first, &member], &case);
}

fn files_linked_to_the_same_data(scanner: &Scanner, requirement: &str, edition: Edition) {
    if edition == Edition::FilesPointedAt {
        return;
    }
    let member = holding_the_member(2, 2_000);
    let other = unlike_anything(3, 1_000);
    let stored =
        |name: &str, contents: &[u8]| CabinetFile::holding(name, contents, Packed::NotAtAll);
    let files = [
        stored("a.exe", &member),
        stored("b.dll", &other),
        CabinetFile {
            data: Vec::new(),
            ..stored("c.dll", &member).linked_to(0)
        },
    ];
    let case = format!("{requirement}: a file linked to one with the same data");
    let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
    let data_at = set.volumes[0].len() - files[0].data.len() - files[1].data.len();
    place_in_the_cabinet(&mut set.header, edition, files.len(), 2, data_at);
    let holder = behind_a_program_as_records(&set);
    scanner.finds_the_member_and_names_no_fault(&holder, &case);
    let below = scanner.hashes_below(&holder, &[UNPROVED]);
    let times = below
        .iter()
        .filter(|hash| **hash == sha256(&member))
        .count();
    assert_eq!(times, 1, "{case}: {below:?}");
}

fn data_no_table_lists(scanner: &Scanner, requirement: &str, edition: Edition) {
    let first = unlike_anything(1, 3_000);
    let member = holding_the_member(2, 2_000);
    let files = two_files(&first, &member);
    for is_said_to_start_past_it in [false, true] {
        let case = format!(
            "{requirement}: {edition:?}: a file no table lists, data start past it \
             {is_said_to_start_past_it}"
        );
        let mut alone = CabinetSet::in_one_cabinet(edition, &files);
        alone[COUNT_AT] = 1;
        let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
        set.header[COUNT_AT] = 1;
        if is_said_to_start_past_it {
            let length = alone.len();
            alone = with_data_starting_at(alone, length);
            let length = set.volumes[0].len();
            set.volumes[0] = with_data_starting_at(set.volumes[0].clone(), length);
        }
        for holder in [alone, behind_a_program_as_records(&set)] {
            let native = scanner.names(&holder, "damaged-structure", &case);
            assert_eq!(native.detections, [MEMBER], "{case}");
        }
    }
}

fn several_files_no_table_lists(scanner: &Scanner, requirement: &str) {
    for edition in EDITIONS {
        for first_length in [3_000, 12_288] {
            let first = unlike_anything(1, first_length);
            let second = holding_the_member(2, 2_000);
            let third = unlike_anything(3, 1_000);
            let files = [
                CabinetFile::holding("a.exe", &first, Packed::InChunks),
                CabinetFile::holding("b.dll", &second, Packed::InChunks),
                CabinetFile::holding("c.dll", &third, Packed::InChunks),
            ];
            let mut cabinet = CabinetSet::in_one_cabinet(edition, &files);
            cabinet[COUNT_AT] = 0;
            let case = format!("{requirement}: {edition:?}: unlisted, the first {first_length}");
            scanner.scans_each_of(&cabinet, &[&first, &second, &third], &case);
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
        hidden_whatever_holds_the_cabinet(&scanner, REQUIREMENT, edition);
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
    several_files_no_table_lists(&scanner, REQUIREMENT);
    headers_that_state_the_length_of_all_tables(&scanner, REQUIREMENT);
}

fn headers_that_state_the_length_of_all_tables(scanner: &Scanner, requirement: &str) {
    const LENGTH_OF_THE_TABLES_AT: usize = 16;
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    for edition in EDITIONS {
        let files = two_files(&first, &second);
        let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
        let tables_at = u32::from_le_bytes(set.header[12..16].try_into().unwrap());
        let all = u32::try_from(set.header.len()).unwrap() - tables_at;
        let mut stating = |length: u32| {
            set.header[LENGTH_OF_THE_TABLES_AT..][..4].copy_from_slice(&length.to_le_bytes());
            behind_a_program_as_records(&set)
        };
        let case = format!("{requirement}: {edition:?}: a header that states the length of");
        let whole = stating(all);
        scanner.finds_the_member_and_names_no_fault(&whole, &format!("{case} all its tables"));
        let longer = stating(all + 10_000);
        let native = scanner.names(&longer, "damaged-structure", &format!("{case} more"));
        assert_eq!(native.detections, [MEMBER], "{case} more");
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

fn where_its_certificate_table_is_stated(program: &[u8]) -> usize {
    let is_of_64_bits = program[0x80 + 24..0x80 + 26] == 0x20bu16.to_le_bytes();
    CERTIFICATE_TABLE_AT + if is_of_64_bits { 16 } else { 0 }
}

fn claiming_certificates(installer: Vec<u8>, from: usize) -> Vec<u8> {
    claiming_certificates_at(CERTIFICATE_TABLE_AT, installer, from)
}

fn claiming_certificates_at(table_at: usize, mut installer: Vec<u8>, from: usize) -> Vec<u8> {
    let bytes = installer.len() - from;
    for (at, field) in [(0, from), (4, bytes)] {
        installer[table_at + at..][..4]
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

fn certificate_of(signed_bytes: u8) -> Vec<u8> {
    let declared = usize::from(signed_bytes) + 10;
    let mut table = vec![0, 0, 0, 0, 0, 2, 2, 0, 0x30, signed_bytes];
    table.resize(declared, 0x17);
    table[..4].copy_from_slice(&u32::try_from(declared).unwrap().to_le_bytes());
    table.resize(declared.next_multiple_of(8), 0);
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

fn after_certificates_longer_than_the_table_says(scanner: &Scanner, requirement: &str) {
    let member = holding_the_member(2, 2_000);
    let program = program_with_resources(&[]);
    let certificates_at = program.len();
    let mut installer = [program, certificates(), setup_stream(&[("a.msi", &member)])].concat();
    for (at, field) in [(0, certificates_at), (4, 16)] {
        installer[CERTIFICATE_TABLE_AT + at..][..4]
            .copy_from_slice(&u32::try_from(field).unwrap().to_le_bytes());
    }
    let case = format!("{requirement}: after certificates longer than their table says");
    scanner.finds_the_member_and_names_nothing(&installer, &case);
    scanner.scans_each_of(&installer, &[&member], &case);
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
        assert!(native.detections.is_empty(), "{REQUIREMENT}");
        native.names_the_installer_alone_where_it_is_marked(&clean, REQUIREMENT);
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
    after_certificates_longer_than_the_table_says(&scanner, REQUIREMENT);
    every_place_that_holds_a_setup(&scanner, REQUIREMENT);
    places_within_records_already_read(&scanner, REQUIREMENT);
    files_without_a_mark(&scanner, REQUIREMENT);
    records_only_debar_looks_for(&scanner, REQUIREMENT);
    a_package_with_more_files_than_it_counts(&scanner, REQUIREMENT);
}

fn a_package_with_more_files_than_it_counts(scanner: &Scanner, requirement: &str) {
    const COUNT_AT: usize = 14;
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let mut package = stored_package(&[("a.exe", &first), ("b.exe", &second)]);
    package[COUNT_AT] = 1;
    let whole = behind_a_program(&package);
    let case = format!("{requirement}: a package with more files than it counts");
    scanner.names(&whole, "damaged-structure", &case);
    scanner.scans_each_of(&whole, &[&first, &second], &case);

    let mut counting_one_more = setup_stream(&[("a.exe", &first)]);
    counting_one_more[COUNT_AT] = 2;
    let whole = behind_a_program(&counting_one_more);
    let case = format!("{requirement}: a stream that counts a file it does not hold");
    scanner.names(&whole, "damaged-structure", &case);
    scanner.scans_each_of(&whole, &[&first], &case);
}

fn program_of_64_bits() -> Vec<u8> {
    const OPTIONAL_HEADER_AT: usize = 0x80 + 24;
    const WIDER_BY: usize = 16;
    let mut program = program_with_resources(&[]);
    let headers_end_at = 0x400;
    program[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    let length_at = 0x80 + 20;
    let length = u16::from_le_bytes([program[length_at], program[length_at + 1]]) + 16;
    program[length_at..length_at + 2].copy_from_slice(&length.to_le_bytes());
    program[OPTIONAL_HEADER_AT..OPTIONAL_HEADER_AT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    let wider_at = OPTIONAL_HEADER_AT + 88;
    assert_eq!(
        program
            .drain(headers_end_at - WIDER_BY..headers_end_at)
            .max(),
        Some(0)
    );
    program.splice(wider_at..wider_at, [0; WIDER_BY]);
    program
}

fn setups_with_a_mark(files: &[(&str, &[u8])]) -> [(&'static str, Vec<u8>); 4] {
    let encoded: Vec<EncodedFile> = files
        .iter()
        .map(|(name, contents)| EncodedFile::holding(name, contents))
        .collect();
    let listed: Vec<CabinetFile> = files
        .iter()
        .map(|(name, contents)| CabinetFile::holding(name, contents, Packed::InChunks))
        .collect();
    [
        ("a stream", setup_stream(files)),
        ("a package of stored files", stored_package(files)),
        ("a package", encoded_package(&encoded)),
        (
            "a cabinet",
            CabinetSet::in_one_cabinet(Edition::FilesInRecords, &listed),
        ),
    ]
}

fn setups_behind_bytes_that_follow_a_whole_one(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    for program in [program_with_resources(&[]), program_of_64_bits()] {
        for (form, whole) in [
            ("a stream", setup_stream(&[("a.exe", &first)])),
            (
                "a package",
                encoded_package(&[EncodedFile::holding("a.exe", &first)]),
            ),
        ] {
            for (behind, setup) in setups_with_a_mark(&[("b.exe", &second)]) {
                for stray in [1, 9, 5_000] {
                    let installer = [
                        program.clone(),
                        whole.clone(),
                        vec![7; stray],
                        setup.clone(),
                    ]
                    .concat();
                    let left = &installer[program.len() + whole.len()..];
                    let case = format!("{requirement}: {behind} {stray} bytes behind {form}");
                    scanner.names(&installer, INSTALLER, &case);
                    scanner.scans_each_of(&installer, &[&first, left], &case);
                }
            }
        }
    }
}

fn packages_beside_what_is_read(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let package = encoded_package(&[EncodedFile::holding("a.exe", &first)]);
    for program in [program_with_resources(&[]), program_of_64_bits()] {
        for (form, setup) in setups_with_a_mark(&[("b.exe", &second)]) {
            for before_it in [vec![7; 9], record("c.exe", &first)[..3_000].to_vec()] {
                let installer = [
                    program.clone(),
                    before_it,
                    setup.clone(),
                    vec![9; 40],
                    package.clone(),
                ]
                .concat();
                let case = format!("{requirement}: {form} behind other bytes, then a package");
                scanner.names(&installer, INSTALLER, &case);
                scanner.scans_each_of(&installer, &[&first], &case);
            }
        }
    }
}

fn every_place_that_holds_a_setup(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 60);
    let second = holding_the_member(2, 2_000);
    let sections = || vec![section(0x1000, 0x400, 0x200), section(0x2000, 0x800, 0x600)];
    let (looked_for_first, ends_at) = (0xc00, 0xe00);
    for (inner, write_inner) in FORMS {
        for (outer, write_outer) in FORMS {
            let mut installer = program_of(sections(), ends_at);
            let setup = write_inner(&first);
            assert!(setup.len() <= ends_at - looked_for_first, "{inner}");
            installer[looked_for_first..looked_for_first + setup.len()].copy_from_slice(&setup);
            installer.extend(write_outer(&second));
            let case = format!("{requirement}: {inner} within the last section, {outer} behind it");
            assert_eq!(
                scanner.native(&installer, &[]).detections,
                [MEMBER],
                "{case}"
            );
            scanner.scans_each_of(&installer, &[&first, &second], &case);
        }
    }
    let setup = setup_stream(&[("a.msi", &first)]);
    let mut installer = program_of(sections(), ends_at);
    installer[looked_for_first..looked_for_first + setup.len()].copy_from_slice(&setup);
    installer.extend(record_at("b.exe", "Disk\u{1}", &second));
    installer.push(0);
    let case = format!("{requirement}: a setup before records that are not well formed");
    scanner.scans_each_of(&installer, &[&first, &second], &case);

    let setup = setup_stream(&[("a.msi", &second)]);
    let covering = record("covering.bin", &[first.as_slice(), &setup].concat());
    let covered_at = covering.len() - setup.len();
    let program = program_with_resources(&[]);
    let claimed_from = program.len();
    let mut installer = [program, covering, vec![0]].concat();
    for (at, field) in [(0, claimed_from), (4, covered_at)] {
        installer[CERTIFICATE_TABLE_AT + at..][..4]
            .copy_from_slice(&u32::try_from(field).unwrap().to_le_bytes());
    }
    let case = format!("{requirement}: a setup within the data of a record");
    scanner.scans_each_of(&installer, &[&second], &case);

    let mut half_a_certificate = certificates();
    half_a_certificate[9..12].copy_from_slice(&[0x82, 0, 0x10]);
    let program = program_with_resources(&[]);
    let claimed_from = program.len();
    let mut installer = [program, half_a_certificate, setup].concat();
    for (at, field) in [(0, claimed_from), (4, 16)] {
        installer[CERTIFICATE_TABLE_AT + at..][..4]
            .copy_from_slice(&u32::try_from(field).unwrap().to_le_bytes());
    }
    let case = format!("{requirement}: after a certificate its content does not fill");
    scanner.finds_the_member_and_names_nothing(&installer, &case);
    scanner.scans_each_of(&installer, &[&second], &case);
}

fn places_within_records_already_read(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let files = two_files(&first, &second);
    let set = CabinetSet::of(Edition::FilesInRecords, &files, 1_000);
    let mut named = set.named();
    let carried = [records(&named), vec![0]].concat();
    let fourth_record_at = records(&named[..3]).len();
    named.truncate(2);
    let second_record_at = records(&named[..1]).len();
    let third_record_at = records(&named).len();
    for program in [program_with_resources(&[]), program_of_64_bits()] {
        for place in [
            second_record_at,
            second_record_at + 5,
            third_record_at,
            third_record_at + 5,
            fourth_record_at - 20,
        ] {
            let claimed_from = program.len() + place;
            let table_at = where_its_certificate_table_is_stated(&program);
            let installer = [program.as_slice(), &carried].concat();
            let installer = claiming_certificates_at(table_at, installer, claimed_from);
            let case = format!("{requirement}: certificates claimed at {place} of a set");
            scanner.finds_the_member_and_names_no_fault(&installer, &case);
            scanner.scans_each_of(&installer, &[&first, &second], &case);
        }
    }

    let pathless = [
        record_at("a.exe", "", &first),
        record_at("b.exe", "", &second),
    ]
    .concat();
    let package = encoded_package(&[EncodedFile::holding("b.exe", &second)]);
    let stream = setup_stream(&[("b.exe", &second)]);
    let before_the_stream = behind_a_program(&record("a.exe", &first));
    let claimed_from = before_the_stream.len();
    let followed_by_a_stream =
        claiming_certificates([before_the_stream, stream].concat(), claimed_from);
    for (case, installer) in [
        ("records without a path", behind_a_program(&pathless)),
        ("a package", behind_a_program(&package)),
        ("a stream after records", followed_by_a_stream),
    ] {
        let below = scanner.hashes_below(&installer, &[UNPROVED]);
        let times = below
            .iter()
            .filter(|hash| **hash == sha256(&second))
            .count();
        assert_eq!(times, 1, "{requirement}: {case}: {below:?}");
    }
}

fn within_another_program(carried: &[u8], followed_by: &[u8]) -> Vec<u8> {
    let mut resource = [behind_a_program(carried).as_slice(), followed_by].concat();
    resource.resize(resource.len().next_multiple_of(0x200), 0);
    let length = 0x400 + resource.len();
    let mut whole = program_of(vec![section(0x1000, 0x400, resource.len())], length);
    whole[0x400..].copy_from_slice(&resource);
    whole
}

fn installers_within_another_program(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let files = two_files(&first, &second);
    for (form, carried) in [
        (
            "records",
            [record("a.exe", &first), record("b.exe", &second)].concat(),
        ),
        (
            "a set",
            records(&CabinetSet::of(Edition::FilesInRecords, &files, usize::MAX / 2).named()),
        ),
        (
            "a stream",
            setup_stream(&[("a.exe", &first), ("b.exe", &second)]),
        ),
        (
            "a package",
            encoded_package(&[
                EncodedFile::holding("a.exe", &first),
                EncodedFile::holding("b.exe", &second),
            ]),
        ),
        (
            "a package of stored files",
            stored_package(&[("a.exe", &first), ("b.exe", &second)]),
        ),
        (
            "a stream, a certificate and a package of stored files",
            [
                setup_stream(&[("a.exe", &first)]),
                certificate_of(37),
                stored_package(&[("b.exe", &second)]),
            ]
            .concat(),
        ),
        (
            "a stream, a certificate and records",
            [
                setup_stream(&[("a.exe", &first)]),
                certificate_of(37),
                record("b.exe", &second),
            ]
            .concat(),
        ),
    ] {
        let case = format!("{requirement}: {form} of an installer within another program");
        let alone = within_another_program(&carried, b"");
        scanner.finds_the_member_and_names_no_fault(&alone, &case);
        scanner.scans_each_of(&alone, &[&first, &second], &case);
        let before_other_bytes = within_another_program(&carried, &unlike_anything(3, 700));
        if form == "records" || form == "a set" {
            scanner.finds_the_member_and_names_no_fault(&before_other_bytes, &case);
        } else {
            let native = scanner.names(&before_other_bytes, INSTALLER, &case);
            assert_eq!(native.detections, [MEMBER], "{case}");
            assert_eq!(native.named, [INSTALLER], "{case}");
        }
        scanner.scans_each_of(&before_other_bytes, &[&first, &second], &case);
    }
}

fn setups_left_unread_behind_weak_records(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let stray = [0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88];
    let stream = setup_stream(&[("b.exe", &second)]);
    for program in [program_with_resources(&[]), program_of_64_bits()] {
        for (form, whole) in setups_with_a_mark(&[("a.exe", &first)]).into_iter().take(3) {
            for (named, weak) in [
                ("without an extension", record("README", &first)),
                ("holding nothing", record("c.txt", b"")),
            ] {
                let carried = [weak.as_slice(), &stray, &stream].concat();
                let installer = [program.as_slice(), &whole, &carried].concat();
                let case = format!("{requirement}: {form}, a file {named}, then a setup");
                scanner.names(&installer, INSTALLER, &case);
                scanner.scans_each_of(&installer, &[&first], &case);
            }
        }
    }
}

fn packages_within_files_already_read(scanner: &Scanner, requirement: &str) {
    let member = holding_the_member(2, 2_000);
    let package = encoded_package(&[EncodedFile::holding("b.exe", &member)]);
    let carried = [record("a.bin", &package), record("c.exe", &member)].concat();
    let case = format!("{requirement}: a package that is a file of the installer");
    scanner.finds_the_member_and_names_no_fault(&behind_a_program(&carried), &case);
    let stream = setup_stream(&[("a.bin", &package)]);
    let case = format!("{requirement}: a package that is a file of a setup stream");
    scanner.finds_the_member_and_names_no_fault(&behind_a_program(&stream), &case);
}

fn installers_whose_files_reach_a_limit(scanner: &Scanner, requirement: &str) {
    let contents = unlike_anything(1, 40);
    let files = record("a.exe", &contents).repeat(2_000);
    let stream = setup_stream(&[("c.exe", &contents)]);
    let program = program_with_resources(&[]);
    let claimed_from = program.len();
    let mut installer = [program.as_slice(), &files, &stream].concat();
    for (at, field) in [(0, claimed_from), (4, files.len())] {
        installer[CERTIFICATE_TABLE_AT + at..][..4]
            .copy_from_slice(&u32::try_from(field).unwrap().to_le_bytes());
    }
    let native = scanner.native(&installer, &["--limits.scan-work=32ms"]);
    let case = format!("{requirement}: a limit reached by the files before a setup");
    for named in ["scan-work", INSTALLER] {
        assert!(
            native.named.iter().any(|name| name == named),
            "{case}: {:?}",
            native.findings
        );
    }
}

fn setups_left_unread_behind_two_places(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let before = record("a.exe", &first);
    let stream = setup_stream(&[("b.exe", &second)]);
    let carried = [
        before.as_slice(),
        &stream,
        &[0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88],
        &stream,
    ]
    .concat();
    let program = program_with_resources(&[]);
    let claimed_from = program.len();
    let mut installer = [program, carried].concat();
    for (at, field) in [(0, claimed_from), (4, before.len())] {
        installer[CERTIFICATE_TABLE_AT + at..][..4]
            .copy_from_slice(&u32::try_from(field).unwrap().to_le_bytes());
    }
    installer.resize(installer.len().next_multiple_of(0x200), 0);
    let mut whole = program_of(
        vec![section(0x1000, 0x400, installer.len())],
        0x400 + installer.len(),
    );
    whole[0x400..].copy_from_slice(&installer);
    for (place, holder) in [("alone", installer), ("within another program", whole)] {
        let case = format!("{requirement}: a setup behind records, then another, {place}");
        scanner.names(&holder, INSTALLER, &case);
        scanner.scans_each_of(&holder, &[&first, &second], &case);
    }
}

fn setups_that_read_like_an_empty_file(scanner: &Scanner, requirement: &str) {
    const COUNT_AT: usize = 14;
    let first = unlike_anything(1, 60);
    let second = unlike_anything(2, 60);
    let mut counting_one_more = stored_package(&[("a.exe", &first)]);
    counting_one_more[COUNT_AT] = 2;
    for (form, setup) in [
        ("a stream", setup_stream(&[("b.exe", &second)])),
        ("a record", record("b.exe", &second)),
    ] {
        let carried = [counting_one_more.as_slice(), &setup, &[0; 300]].concat();
        let installer = behind_a_program(&carried);
        let case = format!("{requirement}: a package that counts {form} as its last file");
        scanner.names(&installer, INSTALLER, &case);
    }
}

fn installers_within_another_program_not_read_whole(scanner: &Scanner, requirement: &str) {
    const COUNT_AT: usize = 14;
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let mut counting_none = setup_stream(&[]);
    counting_none.truncate(23);
    let mut counting_one_more = stored_package(&[("a.exe", &first)]);
    counting_one_more[COUNT_AT] = 2;
    let mut counting_one_less = stored_package(&[("a.exe", &first), ("c.exe", &first[..900])]);
    counting_one_less[COUNT_AT] = 1;
    let whole = setup_stream(&[("a.exe", &first)]);
    let last_cut_short = whole[..whole.len() - 1].to_vec();
    for (case, first_setup) in [
        ("counts no file and is cut short", counting_none),
        ("counts a file it does not hold", counting_one_more),
        ("holds a file it does not count", counting_one_less),
        ("ends within its last file", last_cut_short),
    ] {
        for (behind, setup) in setups_with_a_mark(&[("b.exe", &second)]) {
            let carried = [first_setup.as_slice(), &setup].concat();
            for followed_by in [Vec::new(), unlike_anything(3, 700)] {
                let holder = within_another_program(&carried, &followed_by);
                let case = format!(
                    "{requirement}: a setup within another program that {case}, then {behind}"
                );
                scanner.names(&holder, INSTALLER, &case);
            }
        }
    }
}

fn files_without_a_mark(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let behind = |carried: &[u8]| [program_of_64_bits().as_slice(), carried].concat();
    let pathless = record_at("a.exe", "", &second);
    for (case, carried) in [
        ("one that ends the file", pathless.clone()),
        (
            "two in a row",
            [record("a.exe", &first), pathless.clone()].concat(),
        ),
        (
            "one, then a certificate",
            [pathless.clone(), certificate_of(37)].concat(),
        ),
    ] {
        let case = format!("{requirement}: files without a mark: {case}");
        assert!(
            !scanner
                .hashes_below(&behind(&carried), &[UNPROVED])
                .contains(&sha256(&second)),
            "{case}"
        );
        assert!(
            scanner.native(&behind(&carried), &[]).named.is_empty(),
            "{case}"
        );
    }
}

fn records_only_debar_looks_for(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let behind = |carried: &[u8]| [program_of_64_bits().as_slice(), carried].concat();
    let set = CabinetSet::of(
        Edition::FilesInRecords,
        &two_files(&first, &second),
        usize::MAX / 2,
    );
    for (case, carried) in [
        (
            "one without a path, a certificate, then a set",
            [
                record_at("c.exe", "", &[7; 80]),
                certificate_of(37),
                records(&set.named()),
            ]
            .concat(),
        ),
        (
            "one without a path, then a setup",
            [
                record_at("c.exe", "", &[7; 80]),
                setup_stream(&[("a.msi", &second)]),
            ]
            .concat(),
        ),
        (
            "an empty one, a certificate, then a setup",
            [
                record_at("", "", b""),
                certificate_of(37),
                setup_stream(&[("a.msi", &second)]),
            ]
            .concat(),
        ),
        (
            "an empty one, then a setup",
            [record("none.txt", b""), setup_stream(&[("a.msi", &second)])].concat(),
        ),
        (
            "an empty one without a path, then a setup",
            [
                record_at("none.txt", "", b""),
                setup_stream(&[("a.msi", &second)]),
            ]
            .concat(),
        ),
    ] {
        let case = format!("{requirement}: records: {case}");
        scanner.finds_the_member_and_names_nothing(&behind(&carried), &case);
        scanner.scans_each_of(&behind(&carried), &[&second], &case);
    }
    let too_long = "p".repeat(261);
    for path in ["Disk\t1", too_long.as_str()] {
        let carried = [
            record_at("a.exe", path, &first),
            record("b.exe", &second),
            setup_stream(&[("c.exe", &first)]),
        ]
        .concat();
        let case = format!("{requirement}: records: a path of {} bytes", path.len());
        scanner.names(&behind(&carried), "damaged-structure", &case);
        scanner.scans_each_of(&behind(&carried), &[&first, &second], &case);
    }
    let two_without_a_path = [
        record_at("a.exe", "", &first),
        record_at("b.exe", "", &second),
        first[..100].to_vec(),
    ]
    .concat();
    let case = format!("{requirement}: records: two without a path, then other bytes");
    let installer = behind_a_program(&two_without_a_path);
    scanner.names(&installer, "damaged-structure", &case);
    scanner.scans_each_of(&installer, &[&first, &second], &case);
    for path in ["", "Disk1"] {
        let no_name = record_at("a\u{1}.exe", path, &first);
        let case = format!("{requirement}: bytes that only read like a record, path {path:?}");
        scanner.finds_nothing_to_name(&behind(&no_name), &case);
    }
}

fn left_out_of_a_set_behind_a_program(scanner: &Scanner, requirement: &str, edition: Edition) {
    let first = unlike_anything(1, 30_000);
    let member = holding_the_member(2, 25_000);
    let files = two_files(&first, &member);
    let set = CabinetSet::of(edition, &files, 7_001);
    for left_out in 1..=set.volumes.len() {
        let mut named = set.named();
        named.remove(left_out);
        let case = format!("{requirement}: {edition:?}: without volume {left_out}");
        scanner.names(&behind_a_program(&records(&named)), "missing-volume", &case);
    }
    let damaged = [
        files[0].clone(),
        CabinetFile::of_the_chunks("b.dll", &[raw_stream(&first[..500]), vec![0xff; 40]], 900),
    ];
    let set = CabinetSet::of(edition, &damaged, 7_001);
    let case = format!("{requirement}: {edition:?}: a damaged file of a set");
    scanner.names(
        &behind_a_program_as_records(&set),
        "damaged-structure",
        &case,
    );

    let whole = CabinetSet::in_one_cabinet(edition, &files);
    let cut = whole[..whole.len() - files[1].data.len()].to_vec();
    let mut set = CabinetSet::of(edition, &files, usize::MAX / 2);
    let kept = set.volumes[0].len() - files[1].data.len();
    set.volumes[0].truncate(kept);
    for holder in [cut, behind_a_program_as_records(&set)] {
        let case = format!("{requirement}: {edition:?}: cut right before its last file");
        scanner.names(&holder, "missing-volume", &case);
    }
}

fn records_that_are_not_well_formed(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    let too_long = "n".repeat(261);
    for (case, name, path) in [
        ("a control character in its name", "b\u{1}.exe", "Disk1"),
        ("a control character in its path", "b.exe", "Disk\u{1}"),
        ("a name of more than 260 bytes", too_long.as_str(), "Disk1"),
        ("a path of more than 260 bytes", "b.exe", too_long.as_str()),
    ] {
        let carried = [
            record("a.exe", &first),
            record_at(name, path, &second),
            vec![0],
        ]
        .concat();
        let case = format!("{requirement}: a record with {case}");
        scanner.names(&behind_a_program(&carried), "damaged-structure", &case);
    }
}

fn bytes_and_sizes_that_do_not_fit(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 3_000);
    let second = holding_the_member(2, 2_000);
    for edition in EDITIONS {
        let stored =
            |name: &str, contents: &[u8]| CabinetFile::holding(name, contents, Packed::NotAtAll);
        let files = [stored("a.exe", &first), stored("b.dll", &second)];
        let longer_than_its_data = CabinetFile {
            expanded: 3_100,
            ..files[0].clone()
        };
        let whole = CabinetSet::in_one_cabinet(edition, &files);
        let mut last_is_longer = setup_stream(&[("a.exe", &first), ("b.exe", &second)]);
        let name: Vec<u8> = "b.exe".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let length_at = last_is_longer
            .windows(name.len())
            .rposition(|bytes| bytes == name)
            .unwrap()
            - 14;
        last_is_longer[length_at] += 1;
        for (case, holder) in [
            (
                "a stream whose last file is a byte longer than what is left",
                behind_a_program(&last_is_longer),
            ),
            (
                "a stored file whose two sizes differ",
                CabinetSet::in_one_cabinet(edition, &[longer_than_its_data, files[1].clone()]),
            ),
            (
                "a stored file cut short",
                whole[..whole.len() - 500].to_vec(),
            ),
            (
                "a few bytes after the files",
                [whole.as_slice(), &[1, 2, 3]].concat(),
            ),
        ] {
            let case = format!("{requirement}: {edition:?}: {case}");
            scanner.names(&holder, "damaged-structure", &case);
        }
    }
    let carried = [record("a.exe", &first), vec![0], second.clone()].concat();
    let case = format!("{requirement}: bytes that form no record after one of a setup");
    scanner.names(&behind_a_program(&carried), "damaged-structure", &case);
}

fn files_of_a_package_past_a_limit(scanner: &Scanner, requirement: &str) {
    let first = unlike_anything(1, 30_000);
    let second = holding_the_member(2, 2_000);
    let package = encoded_package(&[
        EncodedFile::holding("a.exe", &first),
        EncodedFile::holding("b.dll", &second),
    ]);
    for (setting, named) in [
        ("--limits.objects=2", "objects"),
        ("--limits.file-size=20KiB", "file-size"),
    ] {
        let native = scanner.native(&package, &[setting]);
        assert!(
            native.named.iter().any(|limit| limit == named),
            "{requirement}: {setting}: {:?}",
            native.findings
        );
    }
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
                native.named.iter().any(|limit| limit == named),
                "{REQUIREMENT}: {edition:?}: {case}: {:?}",
                native.findings
            );
        }
        left_out_of_a_set_behind_a_program(&scanner, REQUIREMENT, edition);
        let native = scanner.native(
            &CabinetSet::in_one_cabinet(edition, &files),
            &["--limits.extra-content-objects=0"],
        );
        assert!(
            native
                .named
                .iter()
                .any(|limit| limit == "extra-content-objects"),
            "{REQUIREMENT}: {:?}",
            native.findings
        );
    }
    records_that_are_not_well_formed(&scanner, REQUIREMENT);
    setups_behind_bytes_that_follow_a_whole_one(&scanner, REQUIREMENT);
    packages_beside_what_is_read(&scanner, REQUIREMENT);
    installers_within_another_program_not_read_whole(&scanner, REQUIREMENT);
    setups_left_unread_behind_weak_records(&scanner, REQUIREMENT);
    packages_within_files_already_read(&scanner, REQUIREMENT);
    installers_whose_files_reach_a_limit(&scanner, REQUIREMENT);
    setups_left_unread_behind_two_places(&scanner, REQUIREMENT);
    setups_that_read_like_an_empty_file(&scanner, REQUIREMENT);
    bytes_and_sizes_that_do_not_fit(&scanner, REQUIREMENT);
    files_of_a_package_past_a_limit(&scanner, REQUIREMENT);
}

fn text_that_reads_like_a_record(first: &str, third: &str) -> Vec<u8> {
    format!("{first}\0en-US\0{third}\x0012\0Copyright Example 2020\0All rights reserved")
        .into_bytes()
}

fn in_utf_16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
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
    for text in [
        text_that_reads_like_a_record("Example", "Release"),
        in_utf_16("ab12, and more text\n"),
        in_utf_16("abc2dabc2dabc2d, and more text\n"),
    ] {
        scanner.finds_nothing_to_name(&behind_a_program(&text), REQUIREMENT);
    }
    let of_an_unknown_version = of_the_version(
        CabinetSet::in_one_cabinet(
            Edition::FilesInRecords,
            &[CabinetFile::holding("a.exe", &noise, Packed::InChunks)],
        ),
        0x0777_7777,
    );
    let mut counting_no_file = setup_stream(&[("a.exe", &noise)]);
    counting_no_file[14] = 0;
    let longer_than_the_file = setup_stream(&[("a.exe", &noise)]);
    let longer_than_the_file = &longer_than_the_file[..longer_than_the_file.len() - 1];
    for text in [
        b"import struct\nMARKS = [b'ISc(\x01', b'InstallShield\0', b'ISSetupStream\0']\n".repeat(9),
        b"char mark[] = {\"ISc(\"};\r\n".to_vec(),
        [
            b"ISc(\0\0\0\0data1.cab\0".as_slice(),
            &b"usage: tool file\0".repeat(20),
        ]
        .concat(),
        of_an_unknown_version,
    ] {
        for before_it in [b"".as_slice(), b"a line before it\n"] {
            for program in [program_with_resources(&[]), program_of_64_bits()] {
                let holder = [program.as_slice(), before_it, &text].concat();
                scanner.finds_nothing_to_name(&holder, REQUIREMENT);
            }
        }
    }
    for damaged in [counting_no_file.as_slice(), longer_than_the_file] {
        let behind_other_bytes = [b"a line before it\n", damaged].concat();
        scanner.finds_nothing_to_name(&behind_a_program(&behind_other_bytes), REQUIREMENT);
        scanner.names(&behind_a_program(damaged), "damaged-structure", REQUIREMENT);
    }
    for length in 4..40 {
        let text = b"ISc(value, 100);\nreturn value + length;\n";
        scanner.finds_nothing_to_name(&text[..length], REQUIREMENT);
        assert_eq!(scanner.hashes_below(&text[..length], &[UNPROVED]).len(), 0);
    }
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
