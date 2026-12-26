#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};

use acceptance::symbian::{
    Certificates, Edition, IDENTIFIES_AN_OLD_PACKAGE, OldRecord, OldSymbianPackage, Packing,
    SymbianPackageOfFields, zlib_stream,
};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner as Library};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
1:8,12:19040010:SIS:CL_TYPE_ANY:CL_TYPE_SIS
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";
const FILE_TYPES_FOUND_IN_ANY_FILE: &str = "\
1:8,12:19040010:SIS:CL_TYPE_ANY:CL_TYPE_SIS
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:3c68746d6c3e:HTML:CL_TYPE_ANY:CL_TYPE_HTML
1:*:4d5a{60-300}50450000:PE:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:255044462d312e:PDF:CL_TYPE_ANY:CL_TYPE_PDF
";
const BODIES: &str = "\
Test.First:0:*:46495253544d41524b
Test.Second:0:*:5345434f4e444d41524b
";
const FIRST_MARK: &[u8] = b"FIRSTMARK";
const SECOND_MARK: &[u8] = b"SECONDMARK";
const FIRST: &str = "Test.First.UNOFFICIAL";
const SECOND: &str = "Test.Second.UNOFFICIAL";
const UNPROVED: &str = "--unproved-extra-content";
const DAMAGED: &str = "damaged-structure";
const SIS_OFF: &[u8] = b"ARCHIVE:0x3FFFFBFF\n";
const PACKINGS: [Packing; 2] = [Packing::Compressed, Packing::Stored];

struct Scanner {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

#[derive(Debug)]
struct Native {
    verdict: String,
    detections: Vec<String>,
    named: Vec<String>,
}

impl Scanner {
    fn named(test: &str) -> Self {
        Self::configured(test, &[])
    }

    fn configured(test: &str, more: &[(&str, &[u8])]) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let ours: [(&str, &[u8]); 2] = [
            ("types.ftm", FILE_TYPES.as_bytes()),
            ("local.ndb", BODIES.as_bytes()),
        ];
        for (name, contents) in ours.iter().chain(more) {
            write_file(&databases.join(name), contents).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn input(&self, contents: &[u8]) -> PathBuf {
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

    fn below(&self, contents: &[u8], options: &[&str]) -> Vec<(String, u64)> {
        self.objects(contents, options)
            .iter()
            .skip(1)
            .map(|object| {
                (
                    object["sha256"].as_str().unwrap().to_owned(),
                    object["depth"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    fn hashes_below(&self, contents: &[u8], options: &[&str]) -> Vec<String> {
        self.below(contents, options)
            .into_iter()
            .map(|(hash, _)| hash)
            .collect()
    }

    fn native(&self, contents: &[u8], settings: &[&str]) -> Native {
        let mut all = vec!["--matching.every-match=true"];
        all.extend_from_slice(settings);
        let record = native_scan(self.image(), &all, &self.input(contents)).unwrap();
        let texts = |field: &str, key: &str| {
            record[field]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|entry| entry[key].as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        };
        let mut named = texts("findings", "limit");
        named.extend(texts("findings", "what"));
        named.sort();
        named.dedup();
        Native {
            verdict: record["verdict"].as_str().unwrap().to_owned(),
            detections: texts("detections", "name"),
            named,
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
    bytes.truncate(length);
    bytes
}

fn marked(seed: u32, length: usize, mark: &[u8]) -> Vec<u8> {
    [unlike_anything(seed, length).as_slice(), mark].concat()
}

fn two_files(length: usize) -> [Vec<u8>; 2] {
    [
        marked(1, length, FIRST_MARK),
        marked(2, length / 2, SECOND_MARK),
    ]
}

fn old_package(files: &[Vec<u8>]) -> OldSymbianPackage {
    OldSymbianPackage::holding(&files.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

fn package_of_fields(files: &[Vec<u8>]) -> SymbianPackageOfFields {
    SymbianPackageOfFields::holding(
        b"the controller",
        &files.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    )
}

fn hashed(files: &[Vec<u8>], depth: u64) -> Vec<(String, u64)> {
    files.iter().map(|file| (sha256(file), depth)).collect()
}

#[test]
fn the_files_of_a_symbian_package_of_the_older_form_are_each_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "The Files Of A Symbian Package Of The Older Form Are Each Scanned As One Object";
    let scanner = Scanner::named("symbian-files");
    let files = two_files(3_000);
    for packing in PACKINGS {
        let mut package = old_package(&files);
        package.packing = packing;
        let bytes = package.bytes();
        let found = scanner.objects(&bytes, &[]);
        assert_eq!(found[0]["type"], "CL_TYPE_SIS", "{REQUIREMENT}");
        assert_eq!(
            scanner.below(&bytes, &[]),
            hashed(&files, 1),
            "{REQUIREMENT}: {packing:?}"
        );
        let native = scanner.native(&bytes, &[]);
        assert_eq!(
            native.detections,
            [FIRST, SECOND],
            "{REQUIREMENT}: {packing:?}"
        );

        let archive = zip_archive(&[Member::deflated("a.sis", &bytes)]);
        assert_eq!(
            scanner.below(&archive, &[]),
            [vec![(sha256(&bytes), 1)], hashed(&files, 2)].concat(),
            "{REQUIREMENT}: inside a ZIP archive, {packing:?}"
        );

        let mut outer = OldSymbianPackage::holding(&[]);
        outer.packing = packing;
        outer.records = vec![OldRecord::nested_package(&bytes)];
        assert_eq!(
            scanner.below(&outer.bytes(), &[]),
            [vec![(sha256(&bytes), 1)], hashed(&files, 2)].concat(),
            "{REQUIREMENT}: a package a package carries, {packing:?}"
        );
    }
}

#[test]
fn files_the_reference_scanner_leaves_unread_of_a_symbian_package_are_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "Files The Reference Scanner Leaves Unread Of A Symbian Package Are Scanned In Native Mode";
    let scanner = Scanner::named("symbian-unread");
    let files = two_files(400);

    let mut first_version = old_package(&files);
    first_version.edition = Edition::First;
    let mut languages = old_package(&[]);
    languages.languages = 3;
    languages.records = vec![OldRecord::FileForEachLanguage {
        contents: vec![files[0].clone(), files[1].clone(), unlike_anything(9, 100)],
    }];

    for (case, package) in [
        ("a header of 68 bytes", first_version),
        ("several languages", languages),
    ] {
        let bytes = package.bytes();
        let without = scanner.hashes_below(&bytes, &[]);
        let with = scanner.hashes_below(&bytes, &[UNPROVED]);
        for file in &files {
            assert!(!without.contains(&sha256(file)), "{REQUIREMENT}: {case}");
            assert!(
                with.contains(&sha256(file)),
                "{REQUIREMENT}: {case}: {with:?}"
            );
        }
        let native = scanner.native(&bytes, &[]);
        assert_eq!(
            native.detections,
            [FIRST, SECOND],
            "{REQUIREMENT}: {case}: {native:?}"
        );
        assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");
    }

    let inner = unlike_anything(5, 200);
    let outer = [
        unlike_anything(6, 40),
        inner.clone(),
        unlike_anything(7, 40),
    ]
    .concat();
    let of_its_own = OldRecord::file(&inner);
    let for_each_language = OldRecord::FileForEachLanguage {
        contents: vec![inner.clone()],
    };
    for (case, records) in [
        ("a file for each of one language", vec![for_each_language]),
        (
            "a file after options",
            vec![OldRecord::Options { count: 1 }, of_its_own],
        ),
    ] {
        let mut package = old_package(std::slice::from_ref(&outer));
        package.packing = Packing::Stored;
        package.records.extend(records);
        let bytes = package.bytes();
        let within_the_outer = place_of(&bytes, &inner);
        let behind = within_the_outer + 1 + place_of(&bytes[within_the_outer + 1..], &inner);
        let named_at = place_of(&bytes, &u32::try_from(behind).unwrap().to_le_bytes());
        let mut bytes = with_word_at(&bytes, named_at, u32::try_from(within_the_outer).unwrap());
        bytes[behind..behind + inner.len()].fill(0);
        let native = scanner.native(&bytes, &[]);
        assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");
        assert!(
            scanner
                .hashes_below(&bytes, &[UNPROVED])
                .contains(&sha256(&inner)),
            "{REQUIREMENT}: {case} that lies inside another file"
        );
    }

    packed_in_place_of_a_condition(&scanner, REQUIREMENT);
    let scanner = Scanner::configured(
        "symbian-other-marks",
        &[("types.ftm", FILE_TYPES_FOUND_IN_ANY_FILE.as_bytes())],
    );
    packages_showing_another_kinds_mark(&scanner, REQUIREMENT);
}

fn packed_in_place_of_a_condition(scanner: &Scanner, requirement: &str) {
    let files = two_files(400);
    let hidden = marked(9, 300, SECOND_MARK);
    let mut package = old_package(&files[..1]);
    package.records.push(OldRecord::If {
        condition: zlib_stream(&hidden),
    });
    let native = scanner.native(&package.bytes(), &[]);
    assert_eq!(
        native.detections,
        [FIRST, SECOND],
        "{requirement}: compressed bytes in place of a condition: {native:?}"
    );

    let repeated = [
        b"one and the same line of text\n".repeat(20).as_slice(),
        SECOND_MARK,
    ]
    .concat();
    let mut package = old_package(&files[..1]);
    package.records.push(OldRecord::If {
        condition: zlib_stream(&repeated),
    });
    let bytes = package.bytes();
    assert!(
        !bytes
            .windows(SECOND_MARK.len())
            .any(|part| part == SECOND_MARK)
    );
    assert_eq!(
        scanner.native(&bytes, &[]).detections,
        [FIRST, SECOND],
        "{requirement}: a repeated line in place of a condition"
    );
}

fn packages_showing_another_kinds_mark(scanner: &Scanner, requirement: &str) {
    let text = b"one and the same line of text\n".repeat(20);
    let packed_mark = [text.as_slice(), SECOND_MARK].concat();
    let archive = zip_archive(&[Member::stored("a", &unlike_anything(21, 3_000))]);
    let program = [
        b"MZ".as_slice(),
        &unlike_anything(22, 100),
        b"PE\0\0",
        &unlike_anything(24, 3_000),
    ]
    .concat();
    for (case, shown) in [
        ("a page of six bytes", b"<html>".to_vec()),
        ("an archive", archive),
        ("a program", program),
        (
            "a PDF",
            [b"%PDF-1.4\n".as_slice(), &unlike_anything(23, 300)].concat(),
        ),
    ] {
        for packing in PACKINGS {
            for edition in [Edition::First, Edition::Later] {
                let mut package = old_package(&[shown.clone(), packed_mark.clone()]);
                package.packing = packing;
                package.edition = edition;
                let bytes = package.bytes();
                let inside = zip_archive(&[Member::deflated("a.sis", &bytes)]);
                for (place, file) in [("alone", &bytes), ("inside a ZIP archive", &inside)] {
                    let native = scanner.native(file, &[]);
                    let case = format!("{requirement}: {case}, {packing:?}, {edition:?}, {place}");
                    assert!(
                        native.detections.iter().any(|name| name == SECOND),
                        "{case}: {native:?}"
                    );
                    assert!(
                        scanner
                            .hashes_below(file, &[UNPROVED])
                            .contains(&sha256(&packed_mark)),
                        "{case}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_files_of_a_symbian_9_package_are_scanned_in_native_mode() {
    const REQUIREMENT: &str = "The Files Of A Symbian 9 Package Are Scanned In Native Mode";
    let scanner = Scanner::named("symbian-fields");
    let files = two_files(2_000);
    let controller = marked(3, 300, SECOND_MARK);
    for packing in PACKINGS {
        for long in [false, true] {
            let mut package = package_of_fields(&files[..1]);
            package.controller.clone_from(&controller);
            package.units.push(vec![files[1].clone()]);
            package.packing = packing;
            package.has_long_lengths = long;
            let bytes = package.bytes();
            let case = format!("{packing:?}, long lengths {long}");
            let with = scanner.hashes_below(&bytes, &[UNPROVED]);
            for file in [&controller, &files[0], &files[1]] {
                assert!(
                    with.contains(&sha256(file)),
                    "{REQUIREMENT}: {case}: {with:?}"
                );
                assert!(
                    !scanner.hashes_below(&bytes, &[]).contains(&sha256(file)),
                    "{REQUIREMENT}: {case}"
                );
            }
            let mut native = scanner.native(&bytes, &[]);
            native.detections.sort();
            assert_eq!(
                native.detections,
                [FIRST, SECOND],
                "{REQUIREMENT}: {case}: {native:?}"
            );
            assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");

            let its_own_identifier = with_word_at(&bytes, 8, IDENTIFIES_AN_OLD_PACKAGE);
            let native = scanner.native(&its_own_identifier, &[]);
            assert_eq!(
                native.detections.len(),
                2,
                "{REQUIREMENT}: {case}: with the older form's number for its own: {native:?}"
            );
            assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");
        }
    }

    for shown in [b"<html>".as_slice(), b"%PDF-1.4\n", b"MZ"] {
        let shown = [shown, &unlike_anything(25, 300)].concat();
        let mut package = package_of_fields(&[shown, files[1].clone()]);
        package.packing = Packing::Stored;
        let native = scanner.native(&package.bytes(), &[]);
        assert_eq!(
            native.detections,
            [SECOND],
            "{REQUIREMENT}: behind a file that shows another kind's mark: {native:?}"
        );
    }

    let small = unlike_anything(12, 5);
    let mut stored = package_of_fields(&[small, files[0].clone(), files[1].clone()]);
    stored.packing = Packing::Stored;
    let native = scanner.native(&stored.bytes(), &[]);
    assert!(native.named.is_empty(), "{REQUIREMENT}: {native:?}");
    let native = scanner.native(&stored.bytes(), &["--limits.extra-content-objects=2"]);
    assert_eq!(
        native.named,
        ["extra-content-objects"],
        "{REQUIREMENT}: {native:?}"
    );
}

fn place_of(bytes: &[u8], part: &[u8]) -> usize {
    bytes
        .windows(part.len())
        .position(|window| window == part)
        .unwrap()
}

fn with_word_at(bytes: &[u8], at: usize, word: u32) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at..at + 4].copy_from_slice(&word.to_le_bytes());
    changed
}

fn library(scanner: &Scanner) -> (Image, Library) {
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
        ],
    })
    .unwrap();
    let image = Image::open(scanner.image(), &settings).unwrap();
    let library = Library::new(&image, settings).unwrap();
    (image, library)
}

fn is_lost_silently(library: &Library, file: &[u8]) -> bool {
    let (result, _) = library
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("damaged"));
    if result.detections().len() == 2 {
        return false;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } => not_scanned.is_empty(),
        FileResult::Failed { .. } => false,
        FileResult::Skipped { .. } => true,
    }
}

fn without_its_last(bytes: &[u8], count: usize) -> Vec<u8> {
    bytes[..bytes.len() - count].to_vec()
}

fn with_one_byte_changed(bytes: &[u8], within: &[u8]) -> Vec<u8> {
    let at = bytes
        .windows(within.len())
        .position(|window| window == within)
        .unwrap()
        + within.len() / 2;
    let mut damaged = bytes.to_vec();
    damaged[at] ^= 0xff;
    damaged
}

fn silently_lost_changes(library: &Library, bytes: &[u8], from: usize) -> Vec<(usize, u8)> {
    (from..bytes.len())
        .flat_map(|at| {
            let whole = bytes[at];
            [whole ^ 0x01, whole ^ 0x80, whole ^ 0xff, 0]
                .into_iter()
                .filter(move |changed| *changed != whole)
                .map(move |changed| (at, changed))
        })
        .filter(|(at, changed)| {
            let mut damaged = bytes.to_vec();
            damaged[*at] = *changed;
            is_lost_silently(library, &damaged)
        })
        .collect()
}

const SHORTEST_OBJECT_SCANNED: usize = 6;

fn tables_that_hold_no_table(
    package: &OldSymbianPackage,
    files: &[Vec<u8>],
) -> Vec<(&'static str, Vec<u8>)> {
    const COUNTS_AT: usize = 18;
    const LENGTHS_BEHIND_A_RECORDS_START: usize = 28;
    let whole = package.bytes();
    let half = u16::try_from(whole.len() / 2).unwrap();
    let mut languages_over_everything = whole.clone();
    languages_over_everything[COUNTS_AT..COUNTS_AT + 2].copy_from_slice(&half.to_le_bytes());
    languages_over_everything[COUNTS_AT + 2..COUNTS_AT + 4].fill(0);
    let mut no_language = old_package(files);
    no_language
        .records
        .insert(0, OldRecord::Options { count: 1 });
    let options_at = no_language.records_at();
    let mut no_language = with_word_at(&no_language.bytes(), options_at + 4, u32::MAX);
    no_language[COUNTS_AT..COUNTS_AT + 2].fill(0);

    let mut empty_files = old_package(files);
    empty_files.languages = 3;
    empty_files.records.push(OldRecord::FileForEachLanguage {
        contents: vec![Vec::new(); 3],
    });
    empty_files.records.rotate_right(1);
    let lengths_at = empty_files.records_at() + LENGTHS_BEHIND_A_RECORDS_START;
    let empty_files = empty_files.bytes();
    let mut options = old_package(files);
    options.records.insert(0, OldRecord::Options { count: 1 });
    let first_name_at = options.records_at() + 8;
    let options = options.bytes();
    vec![
        ("languages over everything", languages_over_everything),
        ("options in no language", no_language),
        (
            "the place of an empty file",
            with_word_at(&empty_files, lengths_at + 12, 0x5a5a_5a5a),
        ),
        (
            "the size of an empty file",
            with_word_at(&empty_files, lengths_at + 24, 0x5a5a_5a5a),
        ),
        (
            "the name of an option",
            with_word_at(&options, first_name_at + 4, 0x5a5a_5a5a),
        ),
    ]
}

#[test]
fn damage_in_a_symbian_package_is_named() {
    const REQUIREMENT: &str = "Damage In A Symbian Package Is Named";
    let scanner = Scanner::named("symbian-damage");
    let files = two_files(300);
    let old = old_package(&files);
    let old_bytes = old.bytes();
    let fields_bytes = package_of_fields(&files).bytes();
    let mut too_small_a_size = old_bytes.clone();
    let stated = u32::try_from(files[0].len()).unwrap().to_le_bytes();
    let at = too_small_a_size
        .windows(4)
        .position(|window| window == stated)
        .unwrap();
    too_small_a_size[at] ^= 1;

    for (case, damaged) in [
        (
            "an older package cut short",
            without_its_last(&old_bytes, 400),
        ),
        (
            "a broken compressed file",
            with_one_byte_changed(&old_bytes, &zlib_stream(&files[0])),
        ),
        ("a stated size that does not hold", too_small_a_size),
        (
            "a package of fields cut short",
            without_its_last(&fields_bytes, 40),
        ),
        (
            "a broken compressed field",
            with_one_byte_changed(&fields_bytes, &zlib_stream(&files[0])),
        ),
    ] {
        let native = scanner.native(&damaged, &[]);
        assert!(
            native.named.iter().any(|named| named == DAMAGED),
            "{REQUIREMENT}: {case}: {native:?}"
        );
        assert_ne!(native.verdict, "clean", "{REQUIREMENT}: {case}");
    }

    for (case, damaged) in tables_that_hold_no_table(&old, &files) {
        let native = scanner.native(&damaged, &[]);
        assert!(
            native.named.iter().any(|named| named == DAMAGED),
            "{REQUIREMENT}: {case}: {native:?}"
        );
    }

    let (_image, library) = library(&scanner);
    let small = two_files(20);
    for (form, bytes, identifier) in [
        ("older", old_package(&small).bytes(), 8..12),
        ("of fields", package_of_fields(&small).bytes(), 0..4),
    ] {
        assert!(!is_lost_silently(&library, &bytes), "{REQUIREMENT}: {form}");
        let changed: Vec<(usize, u8)> = silently_lost_changes(&library, &bytes, 0)
            .into_iter()
            .filter(|(at, _)| !identifier.contains(at))
            .collect();
        let cut: Vec<usize> = (identifier.end.max(SHORTEST_OBJECT_SCANNED)..bytes.len())
            .filter(|length| is_lost_silently(&library, &bytes[..*length]))
            .collect();
        assert!(
            changed.is_empty() && cut.is_empty(),
            "{REQUIREMENT}: {form}: changed {changed:?}, cut {cut:?}"
        );
    }
}

#[test]
fn a_file_of_a_symbian_package_longer_than_the_largest_file_names_that_limit() {
    const REQUIREMENT: &str =
        "A File Of A Symbian Package Longer Than The Largest File Names That Limit";
    let scanner = Scanner::named("symbian-long");
    let files = [vec![0; 2 << 20], marked(2, 200, SECOND_MARK)];
    let settings = ["--limits.file-size=1MiB"];
    for (form, bytes) in [
        ("older", old_package(&files).bytes()),
        ("of fields", package_of_fields(&files).bytes()),
    ] {
        let native = scanner.native(&bytes, &settings);
        assert!(
            native.named.iter().any(|named| named == "file-size"),
            "{REQUIREMENT}: {form}: {native:?}"
        );
        assert_ne!(native.verdict, "clean", "{REQUIREMENT}: {form}");
        assert_eq!(
            native.detections,
            [SECOND],
            "{REQUIREMENT}: {form}: {native:?}"
        );
    }
}

fn whole_packages_of_rarer_shapes() -> Vec<(&'static str, OldSymbianPackage)> {
    let long = |seed| unlike_anything(seed, 30_000);
    let mut twelve_languages = old_package(&[long(21), long(22), long(23)]);
    twelve_languages.languages = 12;
    let mut a_language_of_its_own = old_package(&[long(24)]);
    a_language_of_its_own
        .records
        .push(OldRecord::FileForEachLanguage {
            contents: vec![long(25)],
        });
    a_language_of_its_own
        .records
        .push(OldRecord::file(&long(26)));
    let mut capabilities = old_package(&[long(27)]);
    capabilities.capabilities = vec![(0x1000_0001, 1), (0x1000_0002, 2), (0x1000_0003, 2)];
    let mut whole = vec![
        ("twelve languages", twelve_languages),
        ("a file for each of one language", a_language_of_its_own),
        ("three capabilities", capabilities),
    ];
    for packing in PACKINGS {
        let mut certificates = old_package(&[long(28)]);
        certificates.packing = packing;
        certificates.certificates = Some(Certificates {
            bytes_before: 3,
            bytes: [vec![0xd5, 0x07], unlike_anything(29, 700)].concat(),
        });
        let mut tiny = old_package(&[b"a".to_vec(), b"abcde".to_vec()]);
        tiny.packing = packing;
        tiny.records.push(OldRecord::If {
            condition: vec![7, 0, 0, 0],
        });
        tiny.records.push(OldRecord::EndIf);
        let mut tiny_for_a_language = tiny.clone();
        tiny_for_a_language
            .records
            .push(OldRecord::FileForEachLanguage {
                contents: vec![b"abcde".to_vec()],
            });
        let mut conditions = old_package(&[long(30)]);
        conditions.packing = packing;
        conditions.records.push(OldRecord::If {
            condition: (0..10u32).flat_map(u32::to_le_bytes).collect(),
        });
        conditions.records.push(OldRecord::Else);
        conditions.records.push(OldRecord::EndIf);
        whole.extend([
            ("certificates behind three bytes of padding", certificates),
            ("files of a few bytes", tiny),
            (
                "a file of a few bytes for each language",
                tiny_for_a_language,
            ),
            ("a condition", conditions),
        ]);
    }
    whole
}

#[test]
fn a_whole_symbian_package_with_nothing_detected_is_clean() {
    const REQUIREMENT: &str = "A Whole Symbian Package With Nothing Detected Is Clean";
    let scanner = Scanner::named("symbian-clean");
    let files = [unlike_anything(7, 20_000), unlike_anything(8, 300)];
    let mut packages = vec![("of fields", package_of_fields(&files).bytes())];
    for packing in PACKINGS {
        for edition in [Edition::First, Edition::Later] {
            let mut package = old_package(&files);
            package.packing = packing;
            package.edition = edition;
            packages.push(("older", package.bytes()));
        }
    }
    for (form, bytes) in &packages {
        let native = scanner.native(bytes, &[]);
        assert_eq!(native.verdict, "clean", "{REQUIREMENT}: {form}: {native:?}");
        assert!(native.named.is_empty(), "{REQUIREMENT}: {form}: {native:?}");
    }

    let text = "\u{e9}\u{4e2d}a ".encode_utf16().flat_map(u16::to_le_bytes);
    let text: Vec<u8> = text.cycle().take(1026).collect();
    for (case, name, is_a_name) in [
        ("1,024 bytes of text", text[..1024].to_vec(), true),
        ("1,026 bytes of text", text, false),
        (
            "300 bytes that are no text",
            unlike_anything(11, 300),
            false,
        ),
        ("text of one byte a character", b"C:\\a file".to_vec(), true),
    ] {
        let mut package = old_package(&files);
        package.target_name = name;
        let native = scanner.native(&package.bytes(), &[]);
        let expected: &[&str] = if is_a_name { &[] } else { &[DAMAGED] };
        assert_eq!(
            native.named, expected,
            "{REQUIREMENT}: a name of {case}: {native:?}"
        );
    }

    for (case, package) in whole_packages_of_rarer_shapes() {
        let native = scanner.native(&package.bytes(), &[]);
        assert_eq!(native.verdict, "clean", "{REQUIREMENT}: {case}: {native:?}");
        assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");
    }

    let off = Scanner::configured("symbian-off", &[("daily.cfg", SIS_OFF)]);
    for (form, bytes) in &packages {
        let native = off.native(bytes, &[]);
        assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}: {native:?}");
        assert!(
            native.named.iter().any(|named| named == "sis-file"),
            "{REQUIREMENT}: {form}: {native:?}"
        );
        assert_eq!(off.below(bytes, &[]), [], "{REQUIREMENT}: {form}");
    }
}
