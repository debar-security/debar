#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR\n";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const BLOCK: usize = 512;

fn databases(
    test: &str,
    container_signatures: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
    if !container_signatures.is_empty() {
        files.push(("local.cdb", container_signatures));
    }
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn text_holding(body: &[u8], tag: &str, repeated: usize) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..repeated {
        text.extend_from_slice(format!("line {line} of {tag}, words and words\n").as_bytes());
    }
    text.extend_from_slice(body);
    text.push(b'\n');
    text
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn members(found: &[Value]) -> Vec<&Value> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect()
}

fn hashes(objects: &[&Value]) -> Vec<String> {
    objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.dedup();
    names
}

#[test]
fn a_tars_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A TAR's Files Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("tar-files", "");
    let first = text_holding(b"MEMBERBODY", "the first file", 30);
    let unknown = text_holding(b"nothing", "an entry of an unknown type", 30);
    let last = text_holding(b"INNERBODYTEXT", "the last file", 30);
    let archive = tar_archive(&[
        Entry::file("first.txt", &first),
        Entry::of_type("folder/", b'5', b""),
        Entry::of_type("link", b'2', b""),
        Entry::of_type(
            "././@LongLink",
            b'L',
            b"a/very/long/name/for/the/next/file.txt\0",
        ),
        Entry::of_type("odd", b'Z', &unknown),
        Entry::file("a/very/long/name", &last),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_POSIX_TAR", "{REQUIREMENT}");
    let files = members(&found);
    assert_eq!(
        hashes(&files),
        [sha256(&first), sha256(&unknown), sha256(&last)],
        "{REQUIREMENT}"
    );
    for file in &files {
        assert_eq!(file["depth"], 1, "{REQUIREMENT}");
    }
    assert_eq!(
        distinct(files[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(files[2]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn each_tar_entry_is_tested_against_container_signatures_by_its_name_size_and_position() {
    const REQUIREMENT: &str =
        "Each TAR Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let signatures = format!(
        "\
Test.Entry:CL_TYPE_POSIX_TAR:*:^dir/evil\\.exe$:{size}:{size}:0:2:*:
Test.FirstPosition:CL_TYPE_POSIX_TAR:*:evil:*:*:*:1:*:
Test.AnyContainer:*:*:^readme\\.txt$:23:23:*:1:*:
Test.AsZip:CL_TYPE_ZIP:*:evil:*:*:*:*:*:
"
    );
    let (directory, compiled) = databases("tar-container-signatures", &signatures);
    let archive = tar_archive(&[
        Entry::file("readme.txt", b"a readme to come first\n"),
        Entry::of_type("dir/", b'5', b""),
        Entry::file("dir/evil.exe", evil),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut names = distinct(&found[0]);
    names.sort();
    assert_eq!(
        names,
        ["Test.AnyContainer.UNOFFICIAL", "Test.Entry.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_tar_header_whose_checksum_is_wrong_is_passed_over() {
    const REQUIREMENT: &str = "A TAR Header Whose Checksum Is Wrong Is Passed Over";
    let (directory, compiled) = databases("tar-wrong-checksum", "");
    let passed_over = text_holding(b"MEMBERBODY", "a file behind a wrong checksum", 5);
    let after = text_holding(b"INNERBODYTEXT", "the file after it", 5);
    assert!(passed_over.len() <= BLOCK);
    let archive = tar_archive(&[
        Entry::file("first.txt", b"the first file, read as usual\n"),
        Entry::file("wrong.txt", &passed_over).with_a_wrong_checksum(),
        Entry::file("after.txt", &after),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(b"the first file, read as usual\n"), sha256(&after)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        found[0]["limits"],
        serde_json::json!(["damaged-structure"]),
        "{REQUIREMENT}: damaged-structure is named among the limits reached"
    );
    let whole = tar_archive(&[
        Entry::file("first.txt", b"the first file, read as usual\n"),
        Entry::file("after.txt", &after),
    ]);
    let found = objects(&directory, &compiled.image, &whole, &[]);
    assert_eq!(
        found[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}: a TAR whose checksums hold names no limit"
    );
}

#[test]
fn a_standard_tar_stops_at_a_header_without_its_magic() {
    const REQUIREMENT: &str = "A Standard TAR Stops At A Header Without Its Magic";
    let (directory, compiled) = databases("tar-without-magic", "");
    let first = text_holding(b"MEMBERBODY", "the file before", 5);
    let archive = tar_archive(&[
        Entry::file("first.txt", &first),
        Entry::file("second.txt", b"never reached as a file\n").without_magic(),
        Entry::file(
            "third.txt",
            &text_holding(b"INNERBODYTEXT", "never reached", 5),
        ),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(hashes(&members(&found)), [sha256(&first)], "{REQUIREMENT}");
}

#[test]
fn a_tar_file_cut_short_by_the_end_of_the_archive_is_scanned_with_zeros_after_it() {
    const REQUIREMENT: &str =
        "A TAR File Cut Short By The End Of The Archive Is Scanned With Zeros After It";
    let (directory, compiled) = databases("tar-cut-short", "");
    let held = text_holding(b"MEMBERBODY", "a file the archive cuts short", 10);
    let entry = Entry::file("cut.txt", &held).declaring(held.len() + 5_000);
    let archive = [entry.header(), held.clone()].concat();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut expected = held;
    expected.resize(expected.len() + BLOCK, 0);
    let file = members(&found);
    assert_eq!(hashes(&file), [sha256(&expected)], "{REQUIREMENT}");
    assert_eq!(
        distinct(file[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_tar_file_over_a_size_limit_is_cut_to_the_whole_512_byte_blocks_within_it() {
    const REQUIREMENT: &str =
        "A TAR File Over A Size Limit Is Cut To The Whole 512-Byte Blocks Within It";
    let (directory, compiled) = databases("tar-over-limit", "");
    let mut large = text_holding(b"MEMBERBODY", "the start of a large file", 30);
    large.extend_from_slice(&text_holding(b"INNERBODYTEXT", "the rest of it", 800));
    let archive = tar_archive(&[Entry::file("large.txt", &large)]);
    let room = 45_000 - archive.len();
    let kept = room / BLOCK * BLOCK;

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-scan-size", "45000", "--alert-exceeds-max"],
    );

    let file = members(&found);
    assert_eq!(hashes(&file), [sha256(&large[..kept])], "{REQUIREMENT}");
    assert_eq!(
        distinct(file[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(
        detections(&found[0]).contains(&MAX_SCAN_SIZE.to_owned()),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_file_starting_with_a_tar_header_without_the_standard_magic_is_typed_as_an_old_tar() {
    const REQUIREMENT: &str =
        "A File Starting With A TAR Header Without The Standard Magic Is Typed As An Old TAR";
    let (directory, compiled) = databases("tar-old", "");
    let inside = text_holding(b"MEMBERBODY", "a file of an old archive", 5);
    let archive = tar_archive(&[Entry::file("old.txt", &inside).without_magic()]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_OLD_TAR", "{REQUIREMENT}");
    assert_eq!(hashes(&members(&found)), [sha256(&inside)], "{REQUIREMENT}");
}
