#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/rar_archive.rs"]
mod rar_archive;

use std::path::{Path, PathBuf};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use md5::Md5;
use rar_archive::{Archive, Entry, Format, Host, block_of_an_unknown_kind, rar_archive};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const MAX_FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
const AT_LEAST_THE_LARGEST_LINE_NUMBER: &str = "4294967295-0";
const RAR4_MAIN_HEADER_RESERVED_AT: usize = 7 + 7;
const SEARCH_WINDOW: usize = 2 * 1024 * 1024;
const MARKER_LENGTH: usize = 7;
const THE_LAST_MARKER_START_READ: usize = 2_097_136;

fn databases(test: &str, container_signatures: &str) -> (PathBuf, CompiledImage) {
    databases_holding(test, container_signatures, &[])
}

fn databases_trusting(test: &str, trusted: &[u8]) -> (PathBuf, CompiledImage) {
    let false_positive = format!(
        "{}:{}:Test.Trusted\n",
        lowercase_hex(&Md5::digest(trusted)),
        trusted.len()
    );
    databases_holding(test, "", &[("local.fp", &false_positive)])
}

fn databases_holding(
    test: &str,
    container_signatures: &str,
    more: &[(&str, &str)],
) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
    if !container_signatures.is_empty() {
        files.push(("local.cdb", container_signatures));
    }
    files.extend_from_slice(more);
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects_named(
    directory: &Path,
    image: &Path,
    name: &str,
    contents: &[u8],
    options: &[&str],
) -> Vec<Value> {
    let input = directory.join(name);
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    objects_named(directory, image, "input", contents, options)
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
    names.sort();
    names.dedup();
    names
}

fn limits(object: &Value) -> Vec<String> {
    object["limits"].as_array().map_or_else(Vec::new, |limits| {
        limits
            .iter()
            .map(|limit| limit.as_str().unwrap().to_owned())
            .collect()
    })
}

fn debar_scan(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Value {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let output = std::process::Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--matching.every-match=true")
        .args(settings)
        .arg(&input)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn every_detection(found: &[Value]) -> Vec<String> {
    found.iter().flat_map(detections).collect()
}

fn position_of(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap()
}

#[test]
fn a_rars_stored_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A RAR's Stored Files Are Scanned As Objects Of Their Own";
    a_stored_file_refused_for_depth_ends_the_walk();
    let first = text_holding(b"MEMBERBODY", "the first file", 7);
    let linked = text_holding(b"MEMBERBODY", "the target of a link", 3);
    let declared_shorter = text_holding(b"nothing", "a file declaring fewer bytes", 6);
    let last = text_holding(b"INNERBODYTEXT", "the last file", 9);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-stored-files", "");
        let shorter_by = 20;
        let mut archive = rar_archive(
            format,
            &[
                Entry::file("first.txt", &first),
                Entry::directory("folder"),
                Entry::file("link", &linked).symbolic_link(),
                Entry::file("shorter.txt", &declared_shorter)
                    .declaring(u64::try_from(declared_shorter.len() - shorter_by).unwrap()),
                Entry::file("last.txt", &last),
            ],
        );
        let damaged_at = position_of(&archive, b"line 1 of the last file");
        archive[damaged_at] = b'L';
        let mut damaged_last = last.clone();
        damaged_last[position_of(&last, b"line 1 of")] = b'L';

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(found[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT}");
        let files = members(&found);
        assert_eq!(
            hashes(&files),
            [
                sha256(&first),
                sha256(&declared_shorter[..declared_shorter.len() - shorter_by]),
                sha256(&damaged_last)
            ],
            "{REQUIREMENT} {format:?}"
        );
        for file in &files {
            assert_eq!(file["depth"], 1, "{REQUIREMENT} {format:?}");
        }
        assert_eq!(
            distinct(files[0]),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            distinct(files[2]),
            ["Test.Inner.UNOFFICIAL"],
            "{REQUIREMENT} {format:?}"
        );
        assert!(limits(&found[0]).is_empty(), "{REQUIREMENT} {format:?}");
    }
}

fn naming_entries(format: Format) -> (Vec<Entry>, String) {
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let unknown = b"a file of unknown size\n";
    let unknown_packed = unknown.len();
    let cut = b"a file whose name is cut\n";
    let cut_name = match format {
        Format::Rar4 => Entry::file("cafe.txt", cut).with_unicode_name("caf\u{e9}.txt"),
        Format::Rar5 => Entry::file("caf\u{e9}.txt", cut),
    };
    let mut entries = vec![
        Entry::file("dir\\photo.exe", evil).from(Host::Windows),
        Entry::directory("folder"),
        cut_name,
        Entry::file("secret.txt", b"an encrypted file\n").encrypted(),
        Entry::file("unknown.bin", unknown).of_unknown_size(),
        Entry::file(&"n".repeat(1_100), b"a file with a very long name\n"),
    ];
    let separated = match format {
        Format::Rar4 => "dir/photo\\.exe",
        Format::Rar5 => "dir_photo\\.exe",
    };
    let mut lines = format!(
        "\
Test.Separator:CL_TYPE_RAR:*:^{separated}$:{size}:{size}:0:1:*:
Test.Folder:CL_TYPE_RAR:*:^folder$:*:*:0:2:*:
Test.Cut:CL_TYPE_RAR:*:^caf$:*:*:0:3:*:
Test.Encrypted:CL_TYPE_RAR:*:^secret\\.txt$:*:*:1:4:*:
Test.Unknown:CL_TYPE_RAR:*:^unknown\\.bin$:{unknown_packed}:{AT_LEAST_THE_LARGEST_LINE_NUMBER}:0:5:*:
Test.Long:CL_TYPE_RAR:*:^(n{{255}}){{4}}n{{3}}$:*:*:0:6:*:
Test.AsZip:CL_TYPE_ZIP:*:photo:*:*:*:*:*:
"
    );
    if format == Format::Rar5 {
        entries.push(Entry::file("u\\v.txt", b"a later file\n").from(Host::Unix));
        entries.push(Entry::file("v.txt", b"a later file\n").with_version(3));
        lines.push_str(
            "\
Test.UnixSeparator:CL_TYPE_RAR:*:^u\\\\v\\.txt$:*:*:0:7:*:
Test.Version:CL_TYPE_RAR:*:^v\\.txt;3$:*:*:0:8:*:
",
        );
    }
    (entries, lines)
}

#[test]
fn each_rar_entry_is_tested_against_container_signatures_by_its_name_sizes_encryption_and_position()
{
    const REQUIREMENT: &str = "Each RAR Entry Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position";
    for format in Format::ALL {
        let (entries, lines) = naming_entries(format);
        let (directory, compiled) = databases("rar-container-signatures", &lines);
        let archive = rar_archive(format, &entries);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let mut expected = vec![
            "Test.Cut.UNOFFICIAL",
            "Test.Encrypted.UNOFFICIAL",
            "Test.Folder.UNOFFICIAL",
            "Test.Long.UNOFFICIAL",
            "Test.Separator.UNOFFICIAL",
            "Test.Unknown.UNOFFICIAL",
        ];
        if format == Format::Rar5 {
            expected.extend(["Test.UnixSeparator.UNOFFICIAL", "Test.Version.UNOFFICIAL"]);
            expected.sort_unstable();
        }
        assert_eq!(distinct(&found[0]), expected, "{REQUIREMENT} {format:?}");
    }

    let early = text_holding(b"nothing", "a file before the main header", 3);
    let after = b"a file after the main header\n";
    for format in Format::ALL {
        let (directory, compiled) = databases(
            "rar-before-the-main-header",
            "Test.Early:CL_TYPE_RAR:*:^early\\.txt$:*:*:*:*:*:\nTest.After:CL_TYPE_RAR:*:^after\\.txt$:*:*:0:1:*:\n",
        );
        let archive = Archive::new(format, &[Entry::file("after.txt", after)])
            .with_a_file_before_its_main_header(Entry::file("early.txt", &early))
            .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            distinct(&found[0]),
            ["Test.After.UNOFFICIAL"],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            hashes(&members(&found)),
            [sha256(after)],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} {format:?}"
        );
    }
}

fn a_stored_file_refused_for_depth_ends_the_walk() {
    const REQUIREMENT: &str = "A RAR's Stored Files Are Scanned As Objects Of Their Own";
    let first = text_holding(b"nothing", "the first file", 3);
    let second = text_holding(b"nothing", "the second file", 3);
    let (directory, compiled) = databases(
        "rar-member-depth",
        "Test.First:CL_TYPE_RAR:*:^first\\.txt$:*:*:*:*:*:\nTest.Second:CL_TYPE_RAR:*:^second\\.txt$:*:*:*:*:*:\n",
    );
    for format in Format::ALL {
        let archive = rar_archive(
            format,
            &[
                Entry::file("first.txt", &first),
                Entry::file("second.txt", &second),
            ],
        );
        for (deepest, second_tested) in [("2", true), ("1", false)] {
            let found = objects(
                &directory,
                &compiled.image,
                &archive,
                &["--max-recursion", deepest],
            );

            let tested = distinct(&found[0]);
            assert!(
                tested.contains(&"Test.First.UNOFFICIAL".to_owned())
                    && tested.contains(&"Test.Second.UNOFFICIAL".to_owned()) == second_tested,
                "{REQUIREMENT} {format:?} at --max-recursion {deepest}: {tested:?}"
            );
            assert!(
                second_tested || limits(&found[0]).contains(&"recursion".to_owned()),
                "{REQUIREMENT} {format:?} at --max-recursion {deepest}"
            );
        }
    }
}

fn a_comment_refused_for_scan_size_ends_the_walk(comment: &[u8], file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    const COMMENT_OBJECT_LENGTH: usize = 32;
    let (directory, compiled) = databases(
        "rar-comment-scan-size",
        "Test.Named:CL_TYPE_RAR:*:^file\\.txt$:*:*:*:*:*:\n",
    );
    for format in Format::ALL {
        let archive = Archive::new(format, &[Entry::file("file.txt", file)])
            .with_comment(comment)
            .bytes();
        for (room, tested) in [
            (archive.len() + COMMENT_OBJECT_LENGTH, true),
            (archive.len() + COMMENT_OBJECT_LENGTH - 1, false),
        ] {
            let found = objects(
                &directory,
                &compiled.image,
                &archive,
                &["--max-scan-size", &room.to_string()],
            );

            assert_eq!(
                distinct(&found[0]).contains(&"Test.Named.UNOFFICIAL".to_owned()),
                tested,
                "{REQUIREMENT} {format:?} scan size {room}"
            );
            assert!(
                limits(&found[0]).contains(&"scan-size".to_owned()),
                "{REQUIREMENT} {format:?} scan size {room}"
            );
        }
    }
}

fn a_comment_refused_for_depth_ends_the_walk(comment: &[u8], file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) = databases(
        "rar-comment-depth",
        "Test.Named:CL_TYPE_RAR:*:^file\\.txt$:*:*:*:*:*:\n",
    );
    for format in Format::ALL {
        for (with_a_comment, tested) in [(false, true), (true, false)] {
            let mut archive = Archive::new(format, &[Entry::file("file.txt", file)]);
            if with_a_comment {
                archive = archive.with_comment(comment);
            }

            let found = objects(
                &directory,
                &compiled.image,
                &archive.bytes(),
                &["--max-recursion", "1"],
            );

            assert_eq!(
                distinct(&found[0]).contains(&"Test.Named.UNOFFICIAL".to_owned()),
                tested,
                "{REQUIREMENT} {format:?} comment {with_a_comment}"
            );
            assert!(
                limits(&found[0]).contains(&"recursion".to_owned()),
                "{REQUIREMENT} {format:?} comment {with_a_comment}"
            );
        }
    }
}

fn a_dropped_comment_is_scanned_only_with_unproved_extra_content(comment: &[u8], file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-comment-damaged", "");
        let mut damaged = Archive::new(format, &[Entry::file("file.txt", file)])
            .with_comment(comment)
            .bytes();
        let in_the_comment = position_of(&damaged, b"words past");
        damaged[in_the_comment] = b'W';

        let left_out = objects(&directory, &compiled.image, &damaged, &[]);
        let found = objects(
            &directory,
            &compiled.image,
            &damaged,
            &["--unproved-extra-content"],
        );

        let damaged_text = b"a comment holding INNERBODYTEXT\0";
        assert_eq!(
            hashes(&members(&left_out)),
            [sha256(file)],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            hashes(&members(&found)),
            [sha256(file), sha256(damaged_text)],
            "{REQUIREMENT} {format:?}"
        );
        for reported in [&left_out, &found] {
            assert_eq!(
                limits(&reported[0]),
                ["damaged-structure"],
                "{REQUIREMENT} {format:?}"
            );
        }
    }
}

fn a_comment_is_withheld_when_an_opening_header_is_broken(comment: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let text = b"a comment holding INNERBODYTEXT\0";
    let (directory, compiled) = databases("rar-comment-opening-broken", "");
    let mut rar5_file_without_its_fields = vec![2, 2, 0];
    let mut crc = flate2::Crc::new();
    crc.update(&rar5_file_without_its_fields);
    let mut fields_run_out = crc.sum().to_le_bytes().to_vec();
    fields_run_out.append(&mut rar5_file_without_its_fields);
    for (format, case, after_the_comment, withheld) in [
        (
            Format::Rar4,
            "header size below 7",
            vec![0, 0, 0x74, 0, 0, 0, 0],
            true,
        ),
        (Format::Rar5, "block size 0", vec![0; 7], true),
        (
            Format::Rar5,
            "cut by the end of the file",
            vec![0; 3],
            false,
        ),
        (
            Format::Rar4,
            "cut by the end of the file within its first 7 bytes",
            vec![0, 0, 0x74],
            true,
        ),
        (
            Format::Rar5,
            "fields run out",
            fields_run_out.clone(),
            false,
        ),
    ] {
        let mut archive = Archive::new(format, &[])
            .with_comment(comment)
            .without_an_end()
            .bytes();
        archive.extend(after_the_comment);

        let found = objects(
            &directory,
            &compiled.image,
            &archive,
            &["--unproved-extra-content"],
        );
        let without_unproved_content = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(text)],
            "{REQUIREMENT} {format:?} {case}"
        );
        let left_out_as_extra_content = members(&without_unproved_content).is_empty();
        assert_eq!(
            left_out_as_extra_content, withheld,
            "{REQUIREMENT} {format:?} {case}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} {format:?} {case}"
        );
    }
}

fn rar5_comment_text_is_converted_as_names_are(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) = databases("rar-comment-outside-ascii", "");
    let outside_ascii = Archive::new(Format::Rar5, &[Entry::file("file.txt", file)])
        .with_comment("notes: café INNERBODYTEXT".as_bytes())
        .bytes();
    let found = objects(&directory, &compiled.image, &outside_ascii, &[]);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(b"notes: caf\0"), sha256(file)],
        "{REQUIREMENT}"
    );

    let mut long = "notes: café ".to_owned();
    long.push_str(&"words and words ".repeat(100));
    long.push_str("INNERBODYTEXT ");
    while long.len() <= 65_535 {
        long.push_str("more words ");
    }
    long.push('\u{fffe}');
    let marked_past_the_cap = Archive::new(Format::Rar5, &[Entry::file("file.txt", file)])
        .with_comment(long.as_bytes())
        .bytes();
    let found = objects(&directory, &compiled.image, &marked_past_the_cap, &[]);
    let mut text = long.replace('é', "_").replace('\u{fffe}', "").into_bytes();
    text.truncate(65_535);
    text.push(0);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&text), sha256(file)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(members(&found)[0]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let mapped = Archive::new(Format::Rar5, &[Entry::file("file.txt", file)])
        .with_comment("notes: café\u{fffe}\u{e0e9} INNERBODYTEXT".as_bytes())
        .bytes();
    let found = objects(&directory, &compiled.image, &mapped, &[]);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(b"notes: caf_\xe9 INNERBODYTEXT\0"), sha256(file)],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_rars_comment_is_scanned_before_its_entries() {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let comment = b"a comment holding INNERBODYTEXT\0and words past its zero byte";
    let file = text_holding(b"MEMBERBODY", "the file after the comment", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-comment", "");
        let archive = Archive::new(format, &[Entry::file("file.txt", &file)])
            .with_comment(comment)
            .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let text = b"a comment holding INNERBODYTEXT\0";
        assert_eq!(
            hashes(&members(&found)),
            [sha256(text), sha256(&file)],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            distinct(members(&found)[0]),
            ["Test.Inner.UNOFFICIAL"],
            "{REQUIREMENT} {format:?}"
        );

        let short = Archive::new(format, &[Entry::file("file.txt", &file)])
            .with_comment(b"abcd")
            .bytes();
        let found = objects(&directory, &compiled.image, &short, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&file)],
            "{REQUIREMENT} {format:?}"
        );
    }

    a_dropped_comment_is_scanned_only_with_unproved_extra_content(comment, &file);

    let (directory, compiled) = databases("rar-comment-old-style", "");
    let old_style = Archive::new(Format::Rar4, &[Entry::file("file.txt", &file)])
        .with_old_style_comment(comment)
        .bytes();
    let found = objects(&directory, &compiled.image, &old_style, &[]);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(b"a comment holding INNERBODYTEXT\0"), sha256(&file)],
        "{REQUIREMENT}"
    );
    assert!(limits(&found[0]).is_empty(), "{REQUIREMENT}");

    let mut broken_main_header = old_style;
    broken_main_header[RAR4_MAIN_HEADER_RESERVED_AT] ^= 0xff;
    let found = objects(&directory, &compiled.image, &broken_main_header, &[]);
    assert_eq!(hashes(&members(&found)), [sha256(&file)], "{REQUIREMENT}");
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{REQUIREMENT}");
    let found = objects(
        &directory,
        &compiled.image,
        &broken_main_header,
        &["--unproved-extra-content"],
    );
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&file), sha256(b"a comment holding INNERBODYTEXT\0")],
        "{REQUIREMENT}"
    );
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{REQUIREMENT}");

    rar5_comment_text_is_converted_as_names_are(&file);
    a_comment_is_withheld_when_an_opening_header_is_broken(comment);
    a_comment_refused_for_depth_ends_the_walk(comment, &file);
    a_comment_refused_for_scan_size_ends_the_walk(comment, &file);

    let (directory, compiled) = databases("rar-comment-no-room", "");
    for format in Format::ALL {
        let archive = Archive::new(format, &[Entry::file("file.txt", &file)])
            .with_comment(comment)
            .bytes();
        let held = debar_scan(&directory, &compiled.image, &archive, &[]);
        let none_held = debar_scan(
            &directory,
            &compiled.image,
            &archive,
            &["--memory.produced-bytes=0B"],
        );
        assert!(
            none_held.get("error").is_none(),
            "{REQUIREMENT} {none_held}"
        );
        assert_eq!(none_held["verdict"], held["verdict"], "{REQUIREMENT}");
        assert_eq!(none_held["detections"], held["detections"], "{REQUIREMENT}");
    }
}

#[test]
fn a_rar_file_debar_does_not_decode_yet_is_tested_and_reported_as_not_wholly_scanned() {
    const REQUIREMENT: &str =
        "A RAR File Debar Does Not Decode Yet Is Tested And Reported As Not Wholly Scanned";
    let after = text_holding(b"MEMBERBODY", "the stored file after it", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases(
            "rar-undecoded",
            "Test.Packed:CL_TYPE_RAR:*:^packed\\.bin$:*:*:0:1:*:\n",
        );
        let archive = rar_archive(
            format,
            &[
                Entry::file("packed.bin", b"bytes that stand for compressed data")
                    .compressed()
                    .declaring(4_000),
                Entry::file("after.txt", &after),
            ],
        );

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&after)],
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.Packed.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            limits(&found[0]),
            ["undecoded-compression"],
            "{REQUIREMENT} {format:?}"
        );
    }
    a_trusted_rar_holding_a_compressed_file_is_clean();
}

fn a_trusted_rar_holding_a_compressed_file_is_clean() {
    const REQUIREMENT: &str =
        "A RAR File Debar Does Not Decode Yet Is Tested And Reported As Not Wholly Scanned";
    for format in Format::ALL {
        let archive = rar_archive(
            format,
            &[Entry::file("packed.bin", b"bytes that stand for compressed data").compressed()],
        );
        let (directory, compiled) = databases("rar-untrusted-undecoded", "");
        let untrusted = debar_scan(&directory, &compiled.image, &archive, &[]);
        let (directory, compiled) = databases_trusting("rar-trusted-undecoded", &archive);
        let trusted = debar_scan(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            untrusted["verdict"], "incomplete",
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(trusted["verdict"], "clean", "{REQUIREMENT} {format:?}");
    }
}

#[test]
fn an_encrypted_rar_file_is_tested_and_not_scanned() {
    const REQUIREMENT: &str = "An Encrypted RAR File Is Tested And Not Scanned";
    let secret = text_holding(b"INNERBODYTEXT", "an encrypted file", 5);
    let after = text_holding(b"MEMBERBODY", "the file after it", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases(
            "rar-encrypted",
            "Test.Secret:CL_TYPE_RAR:*:^secret\\.txt$:*:*:1:1:*:\nTest.Any:CL_TYPE_RAR:*:*:*:*:*:*:*:\n",
        );
        let entries = [
            Entry::file("secret.txt", &secret).encrypted(),
            Entry::file("after.txt", &after),
        ];
        let archive = rar_archive(format, &entries);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&after)],
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.Secret.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(limits(&found[0]), ["encrypted"], "{REQUIREMENT} {format:?}");

        let hidden = Archive::new(format, &entries)
            .with_encrypted_headers()
            .bytes();
        let found = objects(&directory, &compiled.image, &hidden, &[]);

        assert!(members(&found).is_empty(), "{REQUIREMENT} {format:?}");
        assert!(
            !distinct(&found[0]).contains(&"Test.Any.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(limits(&found[0]), ["encrypted"], "{REQUIREMENT} {format:?}");

        let split_volume = Archive::new(
            format,
            &[
                Entry::file("secret.txt", &secret)
                    .encrypted()
                    .continued_after(),
                Entry::file("after.txt", &after),
            ],
        )
        .marked_as_a_volume()
        .bytes();
        let left_out_for_extra_files = |settings: &[&str]| {
            debar_scan(&directory, &compiled.image, &split_volume, settings)["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["kind"] == "extra-not-scanned" && finding["limit"] == "extra-files"
                })
        };
        assert!(
            !left_out_for_extra_files(&[]),
            "{REQUIREMENT} {format:?} split"
        );
        assert!(
            left_out_for_extra_files(&["--limits.extra-files=0"]),
            "{REQUIREMENT} {format:?} split, no extra files"
        );
    }

    let (directory, compiled) = databases(
        "rar-encrypted-unknown-version",
        "Test.Clear:CL_TYPE_RAR:*:^secret\\.txt$:*:*:0:1:*:\nTest.Flagged:CL_TYPE_RAR:*:^secret\\.txt$:*:*:1:1:*:\n",
    );
    let archive = rar_archive(
        Format::Rar5,
        &[Entry::file("secret.txt", &secret).encrypted_by_an_unknown_version()],
    );
    let found = objects(&directory, &compiled.image, &archive, &[]);
    let tested = distinct(&found[0]);
    assert!(
        tested.contains(&"Test.Clear.UNOFFICIAL".to_owned())
            && !tested.contains(&"Test.Flagged.UNOFFICIAL".to_owned()),
        "{REQUIREMENT} unknown version {tested:?}"
    );
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&secret)],
        "{REQUIREMENT} unknown version"
    );
    assert_eq!(
        limits(&found[0]),
        ["encrypted"],
        "{REQUIREMENT} unknown version"
    );
}

fn entries_past_a_split_entry_in_a_volume_are_extra_content() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let after = text_holding(b"MEMBERBODY", "a file after a skipped split file", 4);
    for format in Format::ALL {
        for skipped in [
            Entry::directory("folder").continued_after(),
            Entry::file("big.bin", b"declared larger than allowed")
                .declaring(1_000_000)
                .continued_after(),
            Entry::file("secret.bin", b"encrypted bytes")
                .encrypted()
                .continued_after(),
        ] {
            let (directory, compiled) = databases(
                "rar-volume-skipped",
                "Test.Split:CL_TYPE_RAR:*:^(folder|big\\.bin|secret\\.bin)$:*:*:*:1:*:\nTest.After:CL_TYPE_RAR:*:^(after\\.txt|later\\.bin|huge\\.bin)$:*:*:*:*:*:\n",
            );
            let volume = Archive::new(
                format,
                &[
                    skipped.clone(),
                    Entry::file("after.txt", &after),
                    Entry::file("later.bin", b"encrypted bytes").encrypted(),
                    Entry::file("huge.bin", b"declared larger").declaring(1_000_000),
                ],
            )
            .marked_as_a_volume()
            .bytes();

            let found = objects(
                &directory,
                &compiled.image,
                &volume,
                &["--max-file-size", "100000", "--alert-exceeds-max"],
            );

            assert_eq!(
                hashes(&members(&found)),
                [sha256(&after), sha256(b"declared larger")],
                "{REQUIREMENT} {format:?} {skipped:?}"
            );
            let reported = every_detection(&found);
            let alerts_of_its_own = skipped.declared_size.is_some();
            assert!(
                reported.contains(&"Test.Split.UNOFFICIAL".to_owned())
                    && !reported.contains(&"Test.After.UNOFFICIAL".to_owned())
                    && (alerts_of_its_own
                        || !reported.iter().any(|name| name.starts_with("Heuristics."))),
                "{REQUIREMENT} {format:?} {skipped:?} {reported:?}"
            );
            let named: &[&str] = if skipped.encrypted {
                &["encrypted", "missing-volume"]
            } else if skipped.declared_size.is_some() {
                &["file-size", "missing-volume"]
            } else {
                &["missing-volume"]
            };
            let reached = limits(&found[0]);
            assert!(
                named
                    .iter()
                    .all(|limit| reached.contains(&(*limit).to_owned())),
                "{REQUIREMENT} {format:?} {skipped:?} {reached:?}"
            );

            let native = debar_scan(
                &directory,
                &compiled.image,
                &volume,
                &["--limits.file-size=100KiB"],
            );
            let encrypted_left_out = native["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["kind"] == "extra-not-scanned" && finding["limit"] == "encrypted"
                });
            assert!(encrypted_left_out, "{REQUIREMENT} {format:?} {native}");
        }
    }
}

#[test]
fn a_rar_split_across_volumes_is_read_as_the_one_volume_scanned() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let continued = text_holding(b"nothing", "the end of a file begun earlier", 4);
    let whole = text_holding(b"MEMBERBODY", "a file wholly in this volume", 4);
    let begun = text_holding(b"nothing", "the start of a file", 4);
    let rest = text_holding(b"INNERBODYTEXT", "the rest of that file", 4);
    for format in Format::ALL {
        let (directory, compiled) = databases(
            "rar-volumes",
            "Test.Begun:CL_TYPE_RAR:*:^begun\\.txt$:*:*:0:3:*:\nTest.Continued:CL_TYPE_RAR:*:^continued\\.txt$:*:*:0:1:*:\n",
        );
        let first = rar_archive(
            format,
            &[
                Entry::file("continued.txt", &continued).continued_from_before(),
                Entry::file("whole.txt", &whole),
                Entry::file("begun.txt", &begun).continued_after(),
            ],
        );
        let next = rar_archive(
            format,
            &[Entry::file("begun.txt", &rest).continued_from_before()],
        );
        write_file(&directory.join("set.part2.rar"), &next).unwrap();

        let found = objects_named(&directory, &compiled.image, "set.part1.rar", &first, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&whole)],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            distinct(&found[0]),
            [
                "Test.Begun.UNOFFICIAL",
                "Test.Continued.UNOFFICIAL",
                "Test.Member.UNOFFICIAL"
            ],
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            !every_detection(&found).contains(&"Test.Inner.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            limits(&found[0]),
            ["missing-volume"],
            "{REQUIREMENT} {format:?}"
        );
    }

    entries_past_a_split_entry_in_a_volume_are_extra_content();
    entries_past_a_split_file_in_a_volume_are_tested_and_scanned();
    every_entry_continued_from_an_earlier_volume_but_a_link_names_a_missing_volume();
    a_link_a_size_limit_refuses_names_no_missing_volume();
}

fn a_link_a_size_limit_refuses_names_no_missing_volume() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let (directory, compiled) = databases(
        "rar-volume-refused-link",
        "Test.Never:CL_TYPE_RAR:*:^never$:*:*:*:*:*:\n",
    );
    for format in Format::ALL {
        let link = Entry::file("link", b"target.txt")
            .from(Host::Unix)
            .symbolic_link()
            .declaring(1_000_000)
            .continued_after();
        let volume = Archive::new(format, std::slice::from_ref(&link))
            .marked_as_a_volume()
            .bytes();

        let found = objects(
            &directory,
            &compiled.image,
            &volume,
            &["--max-file-size", "100000"],
        );

        let reached = limits(&found[0]);
        assert!(
            reached.contains(&"file-size".to_owned())
                && !reached.contains(&"missing-volume".to_owned()),
            "{REQUIREMENT} {format:?} {link:?} {reached:?}"
        );
    }
}

fn every_entry_continued_from_an_earlier_volume_but_a_link_names_a_missing_volume() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let (directory, compiled) = databases(
        "rar-volume-continued",
        "Test.Never:CL_TYPE_RAR:*:^never$:*:*:*:*:*:\n",
    );
    for format in Format::ALL {
        for (continued, also_named) in [
            (Entry::directory("folder").continued_from_before(), None),
            (
                Entry::file("secret.bin", b"encrypted bytes")
                    .encrypted()
                    .continued_from_before(),
                Some("encrypted"),
            ),
            (
                Entry::file("big.bin", b"declared larger than allowed")
                    .declaring(1_000_000)
                    .continued_from_before(),
                Some("file-size"),
            ),
        ] {
            let archive = rar_archive(format, std::slice::from_ref(&continued));

            let found = objects(
                &directory,
                &compiled.image,
                &archive,
                &["--max-file-size", "100000"],
            );

            let reached = limits(&found[0]);
            assert!(
                reached.contains(&"missing-volume".to_owned())
                    && also_named.is_none_or(|limit| reached.contains(&limit.to_owned())),
                "{REQUIREMENT} {format:?} {continued:?} {reached:?}"
            );
        }
    }
}

fn entries_past_a_split_file_in_a_volume_are_tested_and_scanned() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let after = text_holding(b"MEMBERBODY", "a file after a split file", 4);
    for format in Format::ALL {
        for (split, holds_content) in [
            (
                Entry::file("begun.txt", b"the start of a file").continued_after(),
                true,
            ),
            (
                Entry::file("packed.bin", b"the start of a packed file")
                    .compressed()
                    .continued_after(),
                true,
            ),
            (
                Entry::file("link", b"target.txt")
                    .from(Host::Unix)
                    .symbolic_link()
                    .continued_after(),
                false,
            ),
        ] {
            let (directory, compiled) = databases(
                "rar-volume-extracted",
                "Test.After:CL_TYPE_RAR:*:^after\\.txt$:*:*:*:2:*:\n",
            );
            let volume = Archive::new(format, &[split.clone(), Entry::file("after.txt", &after)])
                .marked_as_a_volume()
                .bytes();

            let found = objects(&directory, &compiled.image, &volume, &[]);

            assert_eq!(
                hashes(&members(&found)),
                [sha256(&after)],
                "{REQUIREMENT} {format:?} {split:?}"
            );
            assert_eq!(
                distinct(&found[0]),
                ["Test.After.UNOFFICIAL", "Test.Member.UNOFFICIAL"],
                "{REQUIREMENT} {format:?} {split:?}"
            );
            assert_eq!(
                limits(&found[0]).contains(&"missing-volume".to_owned()),
                holds_content,
                "{REQUIREMENT} {format:?} {split:?}"
            );
        }
    }
}

#[test]
fn a_rar_ends_at_a_header_it_cannot_read() {
    const REQUIREMENT: &str = "A RAR Ends At A Header It Cannot Read";
    let first = text_holding(b"MEMBERBODY", "the file before the damage", 6);
    let never = text_holding(b"INNERBODYTEXT", "a file after the damage", 6);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-unreadable-header", "");
        let mut archive = Archive::new(format, &[Entry::file("first.txt", &first)])
            .without_an_end()
            .bytes();
        let first_header =
            Archive::new(format, &[Entry::file("first.txt", &first)]).entry_offsets()[0];
        archive[first_header] ^= 0xff;
        let refused: &[u8] = match format {
            Format::Rar4 => &[0, 0, 0x74, 0, 0x80, 3, 0],
            Format::Rar5 => &[0, 0, 0, 0, 0, 0, 0],
        };
        archive.extend_from_slice(refused);
        archive.extend(
            Archive::new(format, &[Entry::file("never.txt", &never)]).bytes()[match format {
                Format::Rar4 => 7 + 13,
                Format::Rar5 => {
                    let main = Archive::new(format, &[]).without_an_end().bytes();
                    main.len()
                }
            }..]
                .to_vec(),
        );

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first)],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} {format:?}"
        );

        let whole = rar_archive(format, &[Entry::file("cut.txt", &first)]);
        let cut_at = position_of(&whole, b"MEMBERBODY") + 10;
        let found = objects(&directory, &compiled.image, &whole[..cut_at], &[]);

        let cut_length = cut_at - position_of(&whole, b"line 0 of");
        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first[..cut_length])],
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} {format:?}"
        );

        a_header_whose_data_runs_past_the_end_names_the_damage(format, &directory, &compiled);

        a_size_with_its_top_bit_set_is_tested_as_stored_and_scanned_as_0(format);

        an_archive_that_ends_before_its_main_header_names_the_damage(format, &directory, &compiled);

        let mut failing = rar_archive(
            format,
            &[
                Entry::file("first.txt", &first),
                Entry::file("second.txt", &never),
            ],
        );
        let second_header = Archive::new(
            format,
            &[
                Entry::file("first.txt", &first),
                Entry::file("second.txt", &never),
            ],
        )
        .entry_offsets()[1];
        failing[second_header] ^= 0xff;
        let found = objects(&directory, &compiled.image, &failing, &[]);
        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first), sha256(&never)],
            "{REQUIREMENT} {format:?} checksum"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} {format:?} checksum"
        );
    }
}

fn a_main_header_shorter_than_its_fixed_fields_names_the_damage(
    directory: &Path,
    compiled: &CompiledImage,
) {
    const REQUIREMENT: &str = "A RAR Ends At A Header It Cannot Read";
    const MARKER_AND_MAIN_HEADER: usize = 7 + 13;
    let body = text_holding(b"MEMBERBODY", "a file after a short main header", 4);
    let whole = rar_archive(Format::Rar4, &[Entry::file("file.txt", &body)]);
    for (declared_size, read) in [(7u8, true), (6, false)] {
        let fields = [0x73, 0, 0, declared_size, 0];
        let mut crc = flate2::Crc::new();
        crc.update(&fields);
        let low_crc = u16::try_from(crc.sum() & 0xffff).unwrap();
        let mut archive = whole[..MARKER_LENGTH].to_vec();
        archive.extend(low_crc.to_le_bytes());
        archive.extend(fields);
        archive.extend_from_slice(&whole[MARKER_AND_MAIN_HEADER..]);

        let found = objects(directory, &compiled.image, &archive, &[]);

        let scanned = if read { vec![sha256(&body)] } else { vec![] };
        assert_eq!(
            hashes(&members(&found)),
            scanned,
            "{REQUIREMENT} main header of {declared_size} bytes"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} main header of {declared_size} bytes"
        );
    }
}

fn an_archive_that_ends_before_its_main_header_names_the_damage(
    format: Format,
    directory: &Path,
    compiled: &CompiledImage,
) {
    const REQUIREMENT: &str = "A RAR Ends At A Header It Cannot Read";
    if format == Format::Rar4 {
        a_main_header_shorter_than_its_fixed_fields_names_the_damage(directory, compiled);
    }
    let whole = rar_archive(format, &[]);
    let marker_alone = &whole[..MARKER_LENGTH + usize::from(format == Format::Rar5)];
    let found = objects(directory, &compiled.image, marker_alone, &[]);
    assert!(
        members(&found).is_empty(),
        "{REQUIREMENT} {format:?} marker alone"
    );
    assert_eq!(
        limits(&found[0]),
        ["damaged-structure"],
        "{REQUIREMENT} {format:?} marker alone"
    );

    let empty = rar_archive(format, &[]);
    let end_block = &empty[Archive::new(format, &[]).without_an_end().bytes().len()..];
    let ended_before_the_main_header = [marker_alone, end_block].concat();
    let found = objects(
        directory,
        &compiled.image,
        &ended_before_the_main_header,
        &[],
    );
    assert_eq!(
        limits(&found[0]),
        ["damaged-structure"],
        "{REQUIREMENT} {format:?} end before the main header"
    );
}

fn a_header_whose_data_runs_past_the_end_names_the_damage(
    format: Format,
    directory: &Path,
    compiled: &CompiledImage,
) {
    const REQUIREMENT: &str = "A RAR Ends At A Header It Cannot Read";
    let body = text_holding(b"MEMBERBODY", "a file", 6);
    for (case, entry) in [
        ("compressed", Entry::file("packed.txt", &body).compressed()),
        ("service data", Entry::service("ACL", &body)),
    ] {
        let whole = rar_archive(format, &[entry]);
        let cut_at = position_of(&whole, b"MEMBERBODY");
        let found = objects(directory, &compiled.image, &whole[..cut_at], &[]);
        assert!(
            limits(&found[0]).contains(&"damaged-structure".to_owned()),
            "{REQUIREMENT} {format:?} {case}: {:?}",
            limits(&found[0])
        );
    }
}

fn a_size_with_its_top_bit_set_is_tested_as_stored_and_scanned_as_0(format: Format) {
    const REQUIREMENT: &str = "A RAR Ends At A Header It Cannot Read";
    let body = text_holding(b"MEMBERBODY", "a file", 6);
    let (directory, compiled) = databases(
        "rar-top-bit-size",
        "Test.Huge:CL_TYPE_RAR:*:^huge\\.txt$:*:1-0:*:*:*:\nTest.Empty:CL_TYPE_RAR:*:^huge\\.txt$:*:0:*:*:*:\n",
    );
    let archive = rar_archive(format, &[Entry::file("huge.txt", &body).declaring(1 << 63)]);
    let found = objects(&directory, &compiled.image, &archive, &[]);
    let detected = distinct(&found[0]);
    assert!(
        detected.contains(&"Test.Huge.UNOFFICIAL".to_owned())
            && !detected.contains(&"Test.Empty.UNOFFICIAL".to_owned()),
        "{REQUIREMENT} {format:?} top bit: {detected:?}"
    );
    assert!(
        limits(&found[0]).contains(&"damaged-structure".to_owned()),
        "{REQUIREMENT} {format:?} top bit: {:?}",
        limits(&found[0])
    );
    assert!(
        !hashes(&members(&found)).contains(&sha256(&body)),
        "{REQUIREMENT} {format:?} top bit"
    );
}

#[test]
fn a_rar_file_a_size_limit_refuses_is_skipped_and_the_files_after_it_are_scanned() {
    const REQUIREMENT: &str =
        "A RAR File A Size Limit Refuses Is Skipped And The Files After It Are Scanned";
    let small = text_holding(b"MEMBERBODY", "a file that fits", 5);
    let large = text_holding(b"nothing", "a file that does not", 400);
    let after = text_holding(b"INNERBODYTEXT", "the file after it", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases(
            "rar-size-limit",
            "Test.Large:CL_TYPE_RAR:*:^large\\.txt$:*:*:0:2:*:\n",
        );
        let archive = rar_archive(
            format,
            &[
                Entry::file("small.txt", &small),
                Entry::file("large.txt", &large),
                Entry::file("unknown.txt", &small).of_unknown_size(),
                Entry::file("after.txt", &after),
            ],
        );
        let allowed = (archive.len() + small.len() + after.len() + 100).to_string();

        let found = objects(
            &directory,
            &compiled.image,
            &archive,
            &["--max-scan-size", &allowed, "--alert-exceeds-max"],
        );

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&small), sha256(&after)],
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.Large.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            every_detection(&found).contains(&MAX_SCAN_SIZE.to_owned()),
            "{REQUIREMENT} {format:?}"
        );
    }
}

#[test]
fn a_rar_ends_at_the_file_count_limit() {
    const REQUIREMENT: &str = "A RAR Ends At The File-Count Limit";
    let first = text_holding(b"MEMBERBODY", "the first file", 5);
    let second = text_holding(b"nothing", "the second file", 5);
    let third = text_holding(b"nothing", "the third file", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases(
            "rar-file-count",
            "Test.Second:CL_TYPE_RAR:*:^second\\.txt$:*:*:0:2:*:\nTest.Third:CL_TYPE_RAR:*:^third\\.txt$:*:*:0:3:*:\n",
        );
        let archive = rar_archive(
            format,
            &[
                Entry::file("first.txt", &first),
                Entry::file("second.txt", &second),
                Entry::file("third.txt", &third),
            ],
        );

        let found = objects(
            &directory,
            &compiled.image,
            &archive,
            &["--max-files", "2", "--alert-exceeds-max"],
        );

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first)],
            "{REQUIREMENT} {format:?}"
        );
        let tested = distinct(&found[0]);
        assert!(
            tested.contains(&"Test.Second.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            !tested.contains(&"Test.Third.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            every_detection(&found).contains(&MAX_FILES.to_owned()),
            "{REQUIREMENT} {format:?}"
        );
    }
}

#[test]
fn a_rars_alternate_data_streams_and_other_service_data_are_named_and_not_scanned() {
    const REQUIREMENT: &str =
        "A RAR's Alternate Data Streams And Other Service Data Are Named And Not Scanned";
    let file = b"a file with service data\n";
    let service_data = text_holding(b"INNERBODYTEXT", "service data", 3);
    let after = text_holding(b"MEMBERBODY", "a file after the service data", 3);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-service-data", "");
        for (service, named) in [
            ("STM", vec!["alternate-data-stream"]),
            ("ACL", vec!["service-data"]),
            ("CMT", vec!["service-data"]),
            ("RR", vec![]),
        ] {
            let archive = rar_archive(
                format,
                &[
                    Entry::file("file.txt", file),
                    Entry::service(service, &service_data),
                    Entry::file("after.txt", &after),
                ],
            );

            let found = objects(&directory, &compiled.image, &archive, &[]);

            assert_eq!(
                hashes(&members(&found)),
                [sha256(file), sha256(&after)],
                "{REQUIREMENT} {format:?} {service}"
            );
            let in_members: Vec<String> =
                members(&found).into_iter().flat_map(detections).collect();
            assert_eq!(
                in_members,
                ["Test.Member.UNOFFICIAL"],
                "{REQUIREMENT} {format:?} {service}"
            );
            assert_eq!(
                limits(&found[0]),
                named,
                "{REQUIREMENT} {format:?} {service}"
            );
        }

        let mut unknown = Archive::new(format, &[Entry::file("file.txt", file)])
            .without_an_end()
            .bytes();
        unknown.extend(block_of_an_unknown_kind(format, &service_data));
        unknown.extend(
            Archive::new(format, &[Entry::file("after.txt", &after)]).bytes()[match format {
                Format::Rar4 => 7 + 13,
                Format::Rar5 => Archive::new(format, &[]).without_an_end().bytes().len(),
            }..]
                .to_vec(),
        );
        let found = objects(&directory, &compiled.image, &unknown, &[]);
        assert_eq!(
            hashes(&members(&found)),
            [sha256(file), sha256(&after)],
            "{REQUIREMENT} {format:?} unknown kind"
        );
        assert_eq!(
            limits(&found[0]),
            ["service-data"],
            "{REQUIREMENT} {format:?} unknown kind"
        );
    }

    a_comment_in_a_later_main_header_is_named(&service_data, file, &after);
}

fn a_comment_in_a_later_main_header_is_named(comment: &[u8], file: &[u8], after: &[u8]) {
    const REQUIREMENT: &str =
        "A RAR's Alternate Data Streams And Other Service Data Are Named And Not Scanned";
    const MARKER_AND_MAIN_HEADER: usize = 7 + 13;
    const COMMENT_IN_THE_MAIN_HEADER: usize = 13;
    let (directory, compiled) = databases("rar-later-main-comment", "");
    let after_block = Archive::new(Format::Rar4, &[Entry::file("after.txt", after)]).bytes()
        [MARKER_AND_MAIN_HEADER..]
        .to_vec();
    for (case, comment, named) in [
        ("readable", comment, vec!["service-data"]),
        ("empty", &b""[..], vec![]),
        ("refused", comment, vec!["damaged-structure"]),
    ] {
        let mut later_main = Archive::new(Format::Rar4, &[])
            .with_old_style_comment(comment)
            .without_an_end()
            .bytes()[7..]
            .to_vec();
        if case == "refused" {
            later_main[COMMENT_IN_THE_MAIN_HEADER] ^= 0xff;
        }
        let mut archive = Archive::new(Format::Rar4, &[Entry::file("file.txt", file)])
            .without_an_end()
            .bytes();
        archive.extend(later_main);
        archive.extend_from_slice(&after_block);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(file), sha256(after)],
            "{REQUIREMENT} {case}"
        );
        assert_eq!(limits(&found[0]), named, "{REQUIREMENT} {case}");
    }
}

#[test]
fn a_rar_is_read_from_its_marker() {
    const REQUIREMENT: &str = "A RAR Is Read From Its Marker";
    let file = text_holding(b"MEMBERBODY", "a file after a prefix", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-marker", "");
        let archive = rar_archive(format, &[Entry::file("file.txt", &file)]);
        let mut prefixed = b"Rar!xyz".to_vec();
        prefixed.extend([b'.'; 30]);
        prefixed.extend_from_slice(&archive);

        let found = objects(&directory, &compiled.image, &prefixed, &[]);

        assert_eq!(found[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT}");
        assert_eq!(
            hashes(&members(&found)),
            [sha256(&file)],
            "{REQUIREMENT} {format:?}"
        );

        let mut too_early = b"Rar!".to_vec();
        too_early.extend_from_slice(&archive);
        let found = objects(&directory, &compiled.image, &too_early, &[]);

        assert!(members(&found).is_empty(), "{REQUIREMENT} {format:?}");
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} {format:?}"
        );
    }
    let (directory, compiled) = databases("rar-marker-window", "");
    let archive = rar_archive(Format::Rar4, &[Entry::file("file.txt", &file)]);
    for (marker_at, found_in_the_window) in [
        (THE_LAST_MARKER_START_READ, true),
        (THE_LAST_MARKER_START_READ + 1, true),
        (SEARCH_WINDOW - MARKER_LENGTH, true),
        (SEARCH_WINDOW - MARKER_LENGTH + 1, false),
    ] {
        let mut searched = b"Rar!".to_vec();
        searched.resize(marker_at, b'.');
        searched.extend_from_slice(&archive);
        let found = objects(&directory, &compiled.image, &searched, &[]);
        let expected: Vec<String> = if found_in_the_window {
            vec![sha256(&file)]
        } else {
            Vec::new()
        };
        assert_eq!(
            hashes(&members(&found)),
            expected,
            "{REQUIREMENT} {marker_at}"
        );
        let named: Vec<String> = if found_in_the_window {
            Vec::new()
        } else {
            vec!["damaged-structure".to_owned()]
        };
        assert_eq!(limits(&found[0]), named, "{REQUIREMENT} {marker_at}");
    }

    let (directory, compiled) = databases("rar-marker-later-format", "");
    for later in [&b"Rar!\x1a\x07\x01\x01"[..], b"Rar!\x1a\x07\x02\x00"] {
        let mut archive = later.to_vec();
        archive.extend([b'.'; 40]);
        let found = objects(&directory, &compiled.image, &archive, &[]);
        assert!(members(&found).is_empty(), "{REQUIREMENT}");
        assert_eq!(
            debar_scan(&directory, &compiled.image, &archive, &[])["verdict"],
            "incomplete",
            "{REQUIREMENT}"
        );
        assert!(
            limits(&found[0]).contains(&"undecoded-compression".to_owned()),
            "{REQUIREMENT}"
        );
    }

    for shorter_than_a_marker in [&b"Rar!\x1a\x07"[..], b"Rar!\x1a\x07\x01"] {
        let (directory, compiled) = databases("rar-marker-short", "");
        let found = objects(&directory, &compiled.image, shorter_than_a_marker, &[]);

        assert!(members(&found).is_empty(), "{REQUIREMENT}");
        assert_eq!(found[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT}");
    }
}

const MOST_TYPES_THE_REFERENCE_FINDS_AT_OFFSETS: usize = 10;
const FOUND_ONLY_IN_THE_RAR5_ARCHIVE: &str = "Test.Inner.UNOFFICIAL";

fn outside_the_archive_at(
    found: &[Value],
    archive_sha256: &str,
) -> Vec<(String, String, Vec<String>)> {
    let mut left_out: Vec<&Value> = found
        .iter()
        .filter(|object| object["sha256"] == archive_sha256)
        .map(|object| &object["id"])
        .collect();
    while let Some(below) = found
        .iter()
        .find(|object| left_out.contains(&&object["parent"]) && !left_out.contains(&&object["id"]))
    {
        left_out.push(&below["id"]);
    }
    let mut kept: Vec<(String, String, Vec<String>)> = found
        .iter()
        .filter(|object| !left_out.contains(&&object["id"]))
        .map(|object| {
            let held = if object["parent"].is_null() {
                "the carrier".to_owned()
            } else {
                object["sha256"].to_string()
            };
            let found_by_the_reference = distinct(object)
                .into_iter()
                .filter(|name| name != FOUND_ONLY_IN_THE_RAR5_ARCHIVE)
                .collect();
            (held, object["type"].to_string(), found_by_the_reference)
        })
        .collect();
    kept.sort();
    kept
}

fn a_rar5_archive_takes_no_place_among_the_types_found_in_its_carrier() {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let (directory, compiled) = databases("rar-self-extractor-at-the-cap", "");
    let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    carrier.extend((0u8..=255).cycle().take(600));
    let rar5 = rar_archive(
        Format::Rar5,
        &[Entry::file(
            "inside.txt",
            &text_holding(b"INNERBODYTEXT", "a file only Debar finds", 3),
        )],
    );
    let found_by_the_reference: Vec<u8> = (0..MOST_TYPES_THE_REFERENCE_FINDS_AT_OFFSETS)
        .flat_map(|archive| {
            let file = text_holding(b"MEMBERBODY", &format!("archive {archive}"), 3);
            rar_archive(Format::Rar4, &[Entry::file("member.txt", &file)])
        })
        .collect();
    let without = [carrier.as_slice(), &found_by_the_reference].concat();
    let with = [carrier.as_slice(), &rar5, &found_by_the_reference].concat();
    let rar5_sha256 = sha256(&with[carrier.len()..]);

    let found_without = objects(&directory, &compiled.image, &without, &[]);
    let found_with = objects(&directory, &compiled.image, &with, &[]);

    assert_eq!(
        members(&found_without).len(),
        MOST_TYPES_THE_REFERENCE_FINDS_AT_OFFSETS,
        "{REQUIREMENT}"
    );
    assert!(
        members(&found_with)
            .iter()
            .any(|member| member["sha256"] == rar5_sha256.as_str()),
        "{REQUIREMENT}"
    );
    assert_eq!(
        found_with[0]["type"], found_without[0]["type"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        outside_the_archive_at(&found_with, &rar5_sha256),
        outside_the_archive_at(&found_without, &rar5_sha256),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_rar_archive_inside_another_file_is_scanned_from_its_marker() {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let file = text_holding(b"INNERBODYTEXT", "a file inside a self-extractor", 5);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-self-extractor", "");
        let archive = rar_archive(format, &[Entry::file("inside.txt", &file)]);
        let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
        carrier.extend((0u8..=255).cycle().take(600));
        let marker_at = carrier.len();
        carrier.extend_from_slice(&archive);

        let found = objects(&directory, &compiled.image, &carrier, &[]);

        assert_ne!(found[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT} {format:?}");
        let inner = members(&found);
        assert_eq!(inner.len(), 1, "{REQUIREMENT} {format:?}");
        assert_eq!(
            inner[0]["sha256"],
            sha256(&carrier[marker_at..]),
            "{REQUIREMENT} {format:?}"
        );
        assert_eq!(inner[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT} {format:?}");
        let files: Vec<&Value> = found
            .iter()
            .filter(|object| object["parent"] == inner[0]["id"])
            .collect();
        assert_eq!(hashes(&files), [sha256(&file)], "{REQUIREMENT} {format:?}");
        assert_eq!(
            distinct(files[0]),
            ["Test.Inner.UNOFFICIAL"],
            "{REQUIREMENT} {format:?}"
        );
    }
    a_rar5_archive_takes_no_place_among_the_types_found_in_its_carrier();
}
