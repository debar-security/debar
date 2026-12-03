#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};

use acceptance::seven_zip_archive::{
    Archive, Branches, Entry, Folder, Method, seven_zip_archive, stored_lzma2,
};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
1:*:377abcaf271c:7zip-SFX:CL_TYPE_ANY:CL_TYPE_7ZSFX
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const MAX_FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const INNER: &str = "Test.Inner.UNOFFICIAL";

fn databases(test: &str, container_signatures: &str) -> (PathBuf, CompiledImage) {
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

fn with_branches(body: &[u8], tag: &str) -> Vec<u8> {
    let mut contents = text_holding(body, tag, 20);
    for call in 0u8..64 {
        contents.extend_from_slice(&[0xe8, call, 0x10, 0x00, 0x00, 0x90]);
        contents.extend_from_slice(&[call, 0x20, 0x00, 0xeb]);
    }
    contents
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn children_of<'f>(found: &'f [Value], parent: &Value) -> Vec<&'f Value> {
    found
        .iter()
        .filter(|object| object["parent"] == parent["id"])
        .collect()
}

fn members(found: &[Value]) -> Vec<&Value> {
    children_of(found, &found[0])
}

fn hashes(objects: &[&Value]) -> Vec<String> {
    objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names.dedup();
    names
}

fn three_files(folders: &[Folder], solid: bool) -> (Archive, [Vec<u8>; 3]) {
    let first = text_holding(b"MEMBERBODY", "the first file", 60);
    let second = text_holding(b"INNERBODYTEXT", "the second file", 60);
    let third = text_holding(b"MEMBERBODY", "the third file", 60);
    let folder = |index: usize| if solid { 0 } else { index };
    let archive = Archive::new(
        folders,
        vec![
            Entry::file("a.txt", &first, folder(0)),
            Entry::file("b.txt", &second, folder(1)),
            Entry::file("c.txt", &third, folder(2)),
        ],
    );
    (archive, [first, second, third])
}

#[test]
fn a_7z_archives_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A 7z Archive's Files Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("7z-files", "");
    let first = text_holding(b"MEMBERBODY", "the first file", 60);
    let second = text_holding(b"INNERBODYTEXT", "the second file", 60);
    let solid = Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::directory("d"),
            Entry::empty_file("e.txt"),
            Entry::file("d/b.txt", &second, 0),
        ],
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&solid).bytes,
        &[],
    );

    assert_eq!(found[0]["type"], "CL_TYPE_7Z", "{REQUIREMENT}");
    let files = members(&found);
    assert_eq!(
        hashes(&files),
        [sha256(&first), sha256(&second)],
        "{REQUIREMENT}"
    );
    assert_eq!(files[0]["depth"], 1, "{REQUIREMENT}");
    assert_eq!(distinct(files[0]), [MEMBER], "{REQUIREMENT}");
    assert_eq!(distinct(files[1]), [INNER], "{REQUIREMENT}");

    let contents = [
        with_branches(b"MEMBERBODY", "a stored file"),
        with_branches(b"MEMBERBODY", "an LZMA file"),
        with_branches(b"MEMBERBODY", "an LZMA2 file"),
        with_branches(b"MEMBERBODY", "an x86 file"),
        with_branches(b"MEMBERBODY", "an ARM file"),
    ];
    let folders = [
        Folder::of(Method::Copy),
        Folder::of(Method::Lzma),
        Folder::of(Method::Lzma2),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma2, Branches::Arm),
    ];
    let entries = contents
        .iter()
        .enumerate()
        .map(|(index, contents)| Entry::file(&format!("{index}.bin"), contents, index))
        .collect();
    let methods = Archive::new(&folders, entries).with_an_encoded_header(Method::Lzma2);

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&methods).bytes,
        &[],
    );

    assert_eq!(
        hashes(&members(&found)),
        contents.iter().map(|c| sha256(c)).collect::<Vec<_>>(),
        "{REQUIREMENT}"
    );
}

#[test]
fn each_7z_entry_is_tested_against_container_signatures_by_its_name_size_and_position() {
    const REQUIREMENT: &str =
        "Each 7z Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let signatures = format!(
        "\
Test.Entry:CL_TYPE_7Z:*:^d/evil\\.exe$:0:{size}:0:3:*:
Test.Empty:CL_TYPE_7Z:*:^e\\.txt$:0:0:*:2:*:
Test.LowBytes:CL_TYPE_7Z:*:^x$:*:*:*:4:*:
Test.Directory:*:*:^d$:*:*:*:*:*:
Test.AsZip:CL_TYPE_ZIP:*:evil:*:*:*:*:*:
"
    );
    let (directory, compiled) = databases("7z-container-signatures", &signatures);
    let archive = Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![
            Entry::file("readme.txt", b"a readme to come first\n", 0),
            Entry::directory("d"),
            Entry::empty_file("e.txt"),
            Entry::file("d/evil.exe", evil, 0),
            Entry::file("x\u{100}y.txt", b"a name cut at its second unit\n", 0),
        ],
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&archive).bytes,
        &[],
    );

    assert_eq!(
        distinct(&found[0]),
        [
            "Test.Empty.UNOFFICIAL",
            "Test.Entry.UNOFFICIAL",
            "Test.LowBytes.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );

    let (directory, compiled) = databases(
        "7z-container-signatures-unnamed",
        "Test.Unnamed:CL_TYPE_7Z:*:^$:*:*:*:0:*:\n",
    );
    let unnamed = Archive::new(
        &[Folder::of(Method::Copy)],
        vec![Entry::file("never.txt", b"a file without a name\n", 0)],
    )
    .without_names();

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&unnamed).bytes,
        &[],
    );

    assert_eq!(
        distinct(&found[0]),
        ["Test.Unnamed.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_7z_archive_after_other_bytes_is_scanned_from_its_signature() {
    const REQUIREMENT: &str = "A 7z Archive After Other Bytes Is Scanned From Its Signature";
    let (directory, compiled) = databases("7z-after-other-bytes", "");
    let inside = text_holding(b"MEMBERBODY", "a file of an archive after a stub", 30);
    let archive = seven_zip_archive(&Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![Entry::file("a.txt", &inside, 0)],
    ))
    .bytes;
    let mut stub: Vec<u8> = (0..4096u32)
        .map(|at| u8::try_from((at * 7 + 3) % 251).unwrap())
        .collect();
    stub.extend_from_slice(&archive);

    let found = objects(&directory, &compiled.image, &stub, &[]);

    let embedded = members(&found);
    assert_eq!(hashes(&embedded), [sha256(&archive)], "{REQUIREMENT}");
    assert_eq!(embedded[0]["type"], "CL_TYPE_7Z", "{REQUIREMENT}");
    let files = children_of(&found, embedded[0]);
    assert_eq!(hashes(&files), [sha256(&inside)], "{REQUIREMENT}");
    assert_eq!(distinct(files[0]), [MEMBER], "{REQUIREMENT}");
}

#[test]
fn a_7z_archive_whose_header_cannot_be_read_has_no_entry_tested_or_scanned() {
    const REQUIREMENT: &str =
        "A 7z Archive Whose Header Cannot Be Read Has No Entry Tested Or Scanned";
    let (directory, compiled) = databases(
        "7z-unreadable-header",
        "Test.Entry:CL_TYPE_7Z:*:^a\\.txt$:*:*:*:*:*:\n",
    );
    let (archive, contents) = three_files(&[Folder::of(Method::Lzma2)], true);
    let written = seven_zip_archive(&archive);
    let every_file: Vec<String> = contents.iter().map(|c| sha256(c)).collect();
    let scanned = |bytes: &[u8]| {
        let found = objects(&directory, &compiled.image, bytes, &[]);
        (hashes(&members(&found)), distinct(&found[0]))
    };

    let mut wrong_check = written.bytes.clone();
    wrong_check[written.header.start + 3] ^= 0x55;
    let mut cut = written.bytes.clone();
    cut.truncate(cut.len() - 10);
    let mut version = written.bytes.clone();
    version[6] = 1;
    for (damage, bytes) in [
        ("a wrong check", wrong_check),
        ("cut short", cut),
        ("version 1", version),
    ] {
        assert_eq!(
            scanned(&bytes),
            (Vec::new(), Vec::new()),
            "{REQUIREMENT}: {damage}"
        );
    }

    let mut start_check = written.bytes.clone();
    start_check[8] ^= 0x55;
    let mut zeros = written.bytes.clone();
    zeros[8..32].fill(0);
    for (start, bytes) in [("a wrong start check", start_check), ("zeros", zeros)] {
        assert_eq!(
            scanned(&bytes),
            (every_file.clone(), vec!["Test.Entry.UNOFFICIAL".to_owned()]),
            "{REQUIREMENT}: {start}"
        );
    }
}

#[test]
fn a_7z_folder_that_fails_to_decode_has_its_first_file_unscanned_and_the_rest_cut_from_what_was_decoded()
 {
    const REQUIREMENT: &str = "A 7z Folder That Fails To Decode Has Its First File Unscanned And The Rest Cut From What Was Decoded";
    let (directory, compiled) = databases("7z-failed-folder", "");
    let scanned = |archive: &Archive| {
        let found = objects(
            &directory,
            &compiled.image,
            &seven_zip_archive(archive).bytes,
            &[],
        );
        hashes(&members(&found))
    };
    let (_, contents) = three_files(&[], true);
    let [first, second, third] = &contents;
    let cut_in_the_third = first.len() + second.len() + 100;
    let cut_folder = Folder::of(Method::Lzma2Stored {
        cut_after: Some(cut_in_the_third),
    });
    let (checked, _) = three_files(&[cut_folder], true);
    let mut third_as_decoded = third[..100].to_vec();
    third_as_decoded.resize(third.len(), 0);

    assert_eq!(scanned(&checked), [sha256(second)], "{REQUIREMENT}");
    assert_eq!(
        scanned(&checked.without_file_checks()),
        [sha256(second), sha256(&third_as_decoded)],
        "{REQUIREMENT}: without checks"
    );

    let (unsupported, _) = three_files(&[Folder::of(Method::Deflate)], true);
    assert_eq!(scanned(&unsupported), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(
        scanned(&unsupported.without_file_checks()),
        [
            sha256(&vec![0; second.len()]),
            sha256(&vec![0; third.len()])
        ],
        "{REQUIREMENT}: an unsupported method without checks"
    );

    let (stored, _) = three_files(&[Folder::of(Method::Copy)], true);
    let mut written = seven_zip_archive(&stored);
    let second_at = written.packed[0].start + first.len() + 10;
    written.bytes[second_at] ^= 0x55;
    let found = objects(&directory, &compiled.image, &written.bytes, &[]);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(first), sha256(third)],
        "{REQUIREMENT}: a file whose own check fails"
    );
    assert_eq!(
        stored_lzma2(b"x", None).last(),
        Some(&0),
        "{REQUIREMENT}: a stored stream ends with its end mark"
    );
}

#[test]
fn an_encrypted_7z_file_is_not_scanned_and_it_and_every_later_entry_are_tested_as_encrypted() {
    const REQUIREMENT: &str =
        "An Encrypted 7z File Is Not Scanned, And It And Every Later Entry Are Tested As Encrypted";
    let signatures = "\
Test.PlainFirst:CL_TYPE_7Z:*:^a\\.txt$:*:*:0:0:*:
Test.EncryptedSecond:CL_TYPE_7Z:*:^b\\.txt$:*:*:1:1:*:
Test.EncryptedThird:CL_TYPE_7Z:*:^c\\.txt$:*:*:1:2:*:
";
    let (directory, compiled) = databases("7z-encrypted", signatures);
    let (archive, [first, _, third]) = three_files(
        &[
            Folder::of(Method::Lzma2),
            Folder::of(Method::Aes),
            Folder::of(Method::Lzma2),
        ],
        false,
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&archive).bytes,
        &[],
    );

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first), sha256(&third)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(&found[0]),
        [
            "Test.EncryptedSecond.UNOFFICIAL",
            "Test.EncryptedThird.UNOFFICIAL",
            "Test.PlainFirst.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );

    let hidden = archive.with_an_encoded_header(Method::Aes);
    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&hidden).bytes,
        &[],
    );
    assert!(members(&found).is_empty(), "{REQUIREMENT}");
    assert!(distinct(&found[0]).is_empty(), "{REQUIREMENT}");
}

#[test]
fn a_7z_file_over_a_size_limit_is_skipped_without_its_entry_test() {
    const REQUIREMENT: &str = "A 7z File Over A Size Limit Is Skipped Without Its Entry Test";
    let (directory, compiled) = databases(
        "7z-over-limit",
        "Test.Big:CL_TYPE_7Z:*:^big\\.txt$:*:*:*:*:*:\n",
    );
    let first = text_holding(b"MEMBERBODY", "a small first file", 10);
    let big = text_holding(b"MEMBERBODY", "a big file", 400);
    let last = text_holding(b"INNERBODYTEXT", "a small last file", 10);
    let archive = seven_zip_archive(&Archive::new(
        &[
            Folder::of(Method::Lzma2),
            Folder::of(Method::Lzma2),
            Folder::of(Method::Lzma2),
        ],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::file("big.txt", &big, 1),
            Entry::file("c.txt", &last, 2),
        ],
    ))
    .bytes;
    assert!(big.len() > 10_000);

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-file-size", "10000", "--alert-exceeds-max"],
    );

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first), sha256(&last)],
        "{REQUIREMENT}"
    );
    let reported = distinct(&found[0]);
    assert!(
        !reported.contains(&"Test.Big.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}"
    );
    assert!(
        reported.contains(&MAX_FILE_SIZE.to_owned()),
        "{REQUIREMENT}"
    );

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-files", "2", "--alert-exceeds-max"],
    );

    assert_eq!(hashes(&members(&found)), [sha256(&first)], "{REQUIREMENT}");
    assert!(
        found
            .iter()
            .any(|object| distinct(object).contains(&MAX_FILES.to_owned())),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_7z_folder_declaring_more_than_1_gib_has_none_of_its_files_scanned() {
    const REQUIREMENT: &str = "A 7z Folder Declaring More Than 1 GiB Has None Of Its Files Scanned";
    let (directory, compiled) = databases(
        "7z-over-a-gibibyte",
        "Test.Declared:CL_TYPE_7Z:*:^a\\.txt$:*:*:*:1:*:\n",
    );
    let other = text_holding(b"INNERBODYTEXT", "a file of another folder", 30);
    let declared = text_holding(b"MEMBERBODY", "a file of a folder declaring 2 GiB", 30);
    let declaring = Archive::new(
        &[Folder::of(Method::Lzma2), Folder::of(Method::Lzma2)],
        vec![
            Entry::file("c.txt", &other, 0),
            Entry::file("a.txt", &declared, 1),
        ],
    )
    .declaring_for_folder(1, 2 << 30);

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&declaring).bytes,
        &[],
    );

    assert_eq!(hashes(&members(&found)), [sha256(&other)], "{REQUIREMENT}");
    assert_eq!(
        distinct(&found[0]),
        ["Test.Declared.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        found[0]["limits"],
        serde_json::json!(["decoded-folder-size"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_solid_7z_folder_is_decoded_forward_once_to_hand_out_its_files() {
    const REQUIREMENT: &str = "A Solid 7z Folder Is Decoded Forward Once To Hand Out Its Files";
    const FILES: usize = 1_000;
    const FILE_BYTES: usize = 99 * 1024;
    let (directory, compiled) = databases("7z-large-solid-folder", "");
    let files: Vec<Vec<u8>> = (0..FILES)
        .map(|index| {
            let mut contents = format!("file {index} ").into_bytes();
            contents.resize(FILE_BYTES - b"MEMBERBODY".len(), b'.');
            contents.extend_from_slice(b"MEMBERBODY");
            contents
        })
        .collect();
    let archive = Archive::new(
        &[Folder::of(Method::Copy)],
        files
            .iter()
            .enumerate()
            .map(|(index, contents)| Entry::file(&format!("{index}.txt"), contents, 0))
            .collect(),
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&archive).bytes,
        &[],
    );

    let scanned = members(&found);
    assert_eq!(scanned.len(), FILES, "{REQUIREMENT}");
    assert!(
        scanned.iter().all(|file| distinct(file) == [MEMBER]),
        "{REQUIREMENT}"
    );
    assert_eq!(found[0]["limits"], serde_json::json!([]), "{REQUIREMENT}");
}

#[test]
fn a_7z_folder_debar_does_not_decode_has_none_of_its_files_scanned_and_names_unsupported_compression()
 {
    const REQUIREMENT: &str = "A 7z Folder Debar Does Not Decode Has None Of Its Files Scanned And Names Unsupported Compression";
    let (directory, compiled) = databases(
        "7z-not-decoded",
        "Test.NotDecoded:CL_TYPE_7Z:*:^a\\.txt$:*:*:*:1:*:\n",
    );
    let other = text_holding(b"INNERBODYTEXT", "a file of another folder", 30);
    let not_decoded = text_holding(b"MEMBERBODY", "a file of a PPMd folder", 30);
    let archive = Archive::new(
        &[Folder::of(Method::Lzma2), Folder::of(Method::Ppmd)],
        vec![
            Entry::file("c.txt", &other, 0),
            Entry::file("a.txt", &not_decoded, 1),
        ],
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&archive).bytes,
        &[],
    );

    assert_eq!(hashes(&members(&found)), [sha256(&other)], "{REQUIREMENT}");
    assert_eq!(
        distinct(&found[0]),
        ["Test.NotDecoded.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        found[0]["limits"],
        serde_json::json!(["unsupported-compression"]),
        "{REQUIREMENT}"
    );
}
