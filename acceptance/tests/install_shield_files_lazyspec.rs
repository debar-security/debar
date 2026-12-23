#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::install_shield::{
    EncodedFile, encoded_package, encoded_package_declaring, zlib_stream,
};
use acceptance::windows_executable::program_with_resources;
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:496e7374616c6c536869656c6400{292}0600000000000000????????????????0000000001:ISHIELD-MSI:CL_TYPE_ANY:CL_TYPE_ISHIELD_MSI
";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const UNPROVED: &str = "--unproved-extra-content";
const PIECE: usize = 8192;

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
