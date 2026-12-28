#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "builders/rar_archive.rs"]
mod rar_archive;
#[path = "builders/rar_of_each_version.rs"]
mod rar_of_each_version;

use std::collections::BTreeSet;
use std::path::Path;

use acceptance::produced_bytes::{
    NONE_HELD, first_difference, seen_by_signatures, seen_by_signatures_with,
};
use acceptance::tar_archive::{Entry as TarEntry, tar_archive};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use md5::Md5;
use rar_archive::{
    Archive, Checksum, Entry, EntryKind, Format, Host, block_of_an_unknown_kind, rar_archive, vint,
};
use rar_of_each_version::PackedBy;
use rar5_compression::{
    Block, FilterKind, Token, compressed, compressed_blocks,
    compressed_blocks_failing_the_header_check_of, literals, tokens_for, with_one_valid_bit_fewer,
};
use serde_json::{Value, json};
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
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const AT_LEAST_THE_LARGEST_LINE_NUMBER: &str = "4294967295-0";
const RAR4_MAIN_HEADER_RESERVED_AT: usize = 7 + 7;
const RAR4_COMMENT_AT: usize = 7 + 13;
const COMMENT_HOLDING_THE_BODY: &[u8] = b"a comment holding INNERBODYTEXT";
const ITS_BLAKE2SP: [u8; 32] = [
    0x54, 0x7b, 0x91, 0xf7, 0x15, 0xe2, 0x33, 0x06, 0x54, 0x86, 0xcc, 0xf7, 0x6b, 0xf5, 0x41, 0xde,
    0xb6, 0x49, 0x07, 0x7f, 0x63, 0xe5, 0x6e, 0x11, 0x90, 0x35, 0x72, 0x12, 0x08, 0xb2, 0x3a, 0x72,
];
const RAR4_COMMENT_METHOD_AT: usize = RAR4_COMMENT_AT + 25;
const RAR7_HEADER_WITH_RAR5_DISTANCES: u64 = 0x10_0000;
const SEARCH_WINDOW: usize = 2 * 1024 * 1024;
const MARKER_LENGTH: usize = 7;
const THE_LAST_MARKER_START_READ: usize = 2_097_136;

fn databases(
    test: &str,
    container_signatures: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases_holding(test, container_signatures, &[])
}

fn databases_trusting(test: &str, trusted: &[u8]) -> (acceptance::ScratchDirectory, CompiledImage) {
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
) -> (acceptance::ScratchDirectory, CompiledImage) {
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

fn limit_set(object: &Value) -> BTreeSet<String> {
    let reached = limits(object);
    let set: BTreeSet<String> = reached.iter().cloned().collect();
    assert_eq!(set.len(), reached.len(), "a limit named twice: {reached:?}");
    set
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
    a_stored_file_of_five_bytes_or_fewer_is_not_an_object(REQUIREMENT);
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

const FIVE_BYTE_ENTRY_SIGNATURE: &str = "Test.Five:CL_TYPE_RAR:*:^five\\.bin$:*:*:*:*:*:\n";

fn a_stored_file_of_five_bytes_or_fewer_is_not_an_object(requirement: &str) {
    let (directory, compiled) = databases("rar-stored-five-bytes", FIVE_BYTE_ENTRY_SIGNATURE);
    for format in Format::ALL {
        let archive = rar_archive(
            format,
            &[
                Entry::file("five.bin", b"SMAL5"),
                Entry::file("six.bin", b"SMALL6"),
                Entry::file("cut.bin", b"SMALL6").declaring(5),
            ],
        );

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(b"SMALL6")],
            "{requirement} {format:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.Five.UNOFFICIAL".to_owned()),
            "{requirement} {format:?}"
        );
        assert!(limits(&found[0]).is_empty(), "{requirement} {format:?}");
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
Test.Mapped:CL_TYPE_RAR:*:^ab$:*:*:0:*:*:
Test.MappedCut:CL_TYPE_RAR:*:^a$:*:*:0:*:*:
Test.LongMapped:CL_TYPE_RAR:*:^(m{{255}}){{4}}m{{3}}$:*:*:0:*:*:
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
    let mapped_name = "a\u{fffe}b";
    let long_mapped_name = format!("{}\u{fffe}", "m".repeat(1_100));
    let mapped_body = b"a file whose name holds the mapping mark\n";
    entries.extend(match format {
        Format::Rar4 => [
            Entry::file("mapped", mapped_body).with_unicode_name(mapped_name),
            Entry::file("long-mapped", mapped_body).with_unicode_name(&long_mapped_name),
        ],
        Format::Rar5 => [
            Entry::file(mapped_name, mapped_body),
            Entry::file(&long_mapped_name, mapped_body),
        ],
    });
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
            "Test.LongMapped.UNOFFICIAL",
            "Test.Mapped.UNOFFICIAL",
            "Test.Separator.UNOFFICIAL",
            "Test.Unknown.UNOFFICIAL",
        ];
        if format == Format::Rar5 {
            expected.extend(["Test.UnixSeparator.UNOFFICIAL", "Test.Version.UNOFFICIAL"]);
        }
        expected.sort_unstable();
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
            Format::Rar5,
            "size field not ended within the 7 bytes read",
            vec![0, 0, 0, 0, 0x80, 0x80, 0x80],
            true,
        ),
        (
            Format::Rar5,
            "valid size running past the end of the file",
            vec![0, 0, 0, 0, 0x7f, 0, 0],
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

fn a_rar4_comment_is_converted_from_the_characters_it_is_stored_in(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) = databases("rar4-comment-characters", "");
    for (comment, wide, text) in [
        (
            b"notes: caf\xe9 INNERBODYTEXT.".to_vec(),
            false,
            &b"notes: caf\xe9 INNERBODYTEXT\0"[..],
        ),
        (
            b"notes: caf\xe9 INNERBODYTEXT\0".to_vec(),
            false,
            b"notes: caf\xe9 INNERBODYTEXT\0",
        ),
        (
            in_utf_16("notes INNERBODYTEXT\0and more"),
            true,
            b"notes INNERBODYTEXT\0",
        ),
        (
            in_utf_16("notes INNERBODYTEXT caf\u{e9}s"),
            true,
            b"notes INNERBODYTEXT caf\0",
        ),
        (
            in_utf_16("notes: caf\u{e9}\u{fffe}\u{e0e9} INNERBODYTEXT"),
            true,
            b"notes: caf_\xe9 INNERBODYTEXT\0",
        ),
    ] {
        let archive = Archive::new(Format::Rar4, &[Entry::file("file.txt", file)]);
        let old_style = (!wide).then(|| {
            archive.clone().with_packed_old_style_comment(
                &comment,
                rar3_compression::compressed(&comment),
                u16::try_from(comment.len()).unwrap(),
            )
        });
        for commented in [
            archive.clone().with_comment(&comment),
            archive.with_packed_comment(&comment, rar3_compression::compressed(&comment)),
        ]
        .into_iter()
        .chain(old_style)
        {
            let archive = if wide {
                marked_as_utf_16(&commented)
            } else {
                commented.bytes()
            };
            let found = objects(&directory, &compiled.image, &archive, &[]);
            assert_eq!(
                hashes(&members(&found)),
                [sha256(text), sha256(file)],
                "{REQUIREMENT} {}",
                String::from_utf8_lossy(text)
            );
            assert!(limits(&found[0]).is_empty(), "{REQUIREMENT}");
        }
    }
}

fn databases_finding_an_object_of_the_comment(
    test: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let starts = format!(
        "Test.Starts:0:0:{}\n",
        lowercase_hex(COMMENT_HOLDING_THE_BODY)
    );
    databases_holding(test, "", &[("starts.ndb", &starts)])
}

fn a_comment_is_checked_against_the_blake2sp_hash_its_header_lists(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) = databases_finding_an_object_of_the_comment("rar-comment-blake2sp");
    let mut another = ITS_BLAKE2SP;
    another[0] ^= 1;
    let text = sha256(&[COMMENT_HOLDING_THE_BODY, b"\0"].concat());
    for packed in [None, Some(compressed(COMMENT_HOLDING_THE_BODY))] {
        for (checksum, holds) in [
            (Checksum::Blake2sp(ITS_BLAKE2SP), true),
            (Checksum::Blake2spBesideAnotherCrc(ITS_BLAKE2SP), true),
            (Checksum::HashOfAnotherType, true),
            (Checksum::Blake2sp(another), false),
            (Checksum::Blake2spBesideAnotherCrc(another), false),
        ] {
            let mut header = Entry::named(b"CMT", COMMENT_HOLDING_THE_BODY);
            if let Some(packed) = &packed {
                header = header.packed_as(packed.clone());
            }
            header.checksum = checksum;
            let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", file)])
                .with_comment_header(header)
                .bytes();
            let found = objects(&directory, &compiled.image, &archive, &[]);
            let native = debar_scan(&directory, &compiled.image, &archive, &[]);
            assert!(
                native["detections"].to_string().contains("Test.Starts"),
                "{REQUIREMENT} {checksum:?} {native}"
            );
            if holds {
                assert_eq!(
                    hashes(&members(&found)),
                    [text.clone(), sha256(file)],
                    "{REQUIREMENT} {checksum:?}"
                );
                assert!(limits(&found[0]).is_empty(), "{REQUIREMENT}");
                assert!(everything_named(&native).is_empty(), "{REQUIREMENT}");
                continue;
            }
            assert_eq!(hashes(&members(&found)), [sha256(file)], "{REQUIREMENT}");
            assert_eq!(limits(&found[0]), ["damaged-structure"], "{REQUIREMENT}");
            assert_eq!(
                everything_named(&native),
                ["damaged-structure"],
                "{REQUIREMENT}"
            );
            let unproved = objects(
                &directory,
                &compiled.image,
                &archive,
                &["--unproved-extra-content"],
            );
            assert_eq!(
                hashes(&members(&unproved)),
                [sha256(file), text.clone()],
                "{REQUIREMENT}"
            );
        }
    }
}

fn a_comment_before_a_file_whose_header_holds_one_is_left_to_a_scan(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) =
        databases_finding_an_object_of_the_comment("rar-comment-beside-a-files");
    let archive = Archive::new(Format::Rar4, &[Entry::file("file.txt", file)]);
    let block = comment_block(b"of the file");
    for commented in [
        archive.clone().with_comment(COMMENT_HOLDING_THE_BODY),
        archive.with_old_style_comment(COMMENT_HOLDING_THE_BODY),
    ] {
        let archive = with_a_comment_block_in_the_first_files_header(&commented, &block);
        let reported = objects(&directory, &compiled.image, &archive, &[]);
        assert_eq!(hashes(&members(&reported)), [sha256(file)], "{REQUIREMENT}");
        assert_eq!(limits(&reported[0]), ["damaged-structure"], "{REQUIREMENT}");
        let native = debar_scan(&directory, &compiled.image, &archive, &[]);
        assert!(
            native["detections"].to_string().contains("Test.Starts"),
            "{REQUIREMENT} {native}"
        );
        assert!(
            everything_named(&native).is_empty(),
            "{REQUIREMENT} {native}"
        );
        let mut broken_before_it = archive;
        broken_before_it[RAR4_MAIN_HEADER_RESERVED_AT] ^= 0xff;
        let native = debar_scan(&directory, &compiled.image, &broken_before_it, &[]);
        assert!(
            !native["detections"].to_string().contains("Test.Starts"),
            "{REQUIREMENT} {native}"
        );
        assert!(
            everything_named(&native).contains(&"damaged-structure".to_owned()),
            "{REQUIREMENT} {native}"
        );
    }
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
    a_rar4_comment_is_converted_from_the_characters_it_is_stored_in(&file);
    a_comment_is_checked_against_the_blake2sp_hash_its_header_lists(&file);
    a_comment_before_a_file_whose_header_holds_one_is_left_to_a_scan(&file);
    a_comment_is_withheld_when_an_opening_header_is_broken(comment);
    a_comment_refused_for_depth_ends_the_walk(comment, &file);
    a_comment_refused_for_scan_size_ends_the_walk(comment, &file);
    a_rar4_comment_of_a_method_byte_outside_the_methods_is_refused(comment, &file);

    let mapped = "notes: caf\u{e9}\u{fffe}\u{e0e9} INNERBODYTEXT".as_bytes();
    let mapped_text = b"notes: caf_\xe9 INNERBODYTEXT\0";
    the_comment_is_the_same_object_whatever_memory_produced_bytes_holds(
        &file,
        &[
            (Format::Rar4, comment, text_of(comment)),
            (Format::Rar5, comment, text_of(comment)),
            (Format::Rar5, mapped, mapped_text),
        ],
    );
}

fn a_rar4_comment_of_a_method_byte_outside_the_methods_is_refused(comment: &[u8], file: &[u8]) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) = databases("rar4-comment-method-byte", "");
    let text = text_of(comment);
    let without_its_zero = &text[..text.len() - 1];
    let archive = Archive::new(Format::Rar4, &[Entry::file("file.txt", file)])
        .with_packed_comment(
            without_its_zero,
            rar3_compression::compressed(without_its_zero),
        )
        .bytes();
    let accepted = objects(&directory, &compiled.image, &archive, &[]);
    assert_eq!(
        hashes(&members(&accepted)),
        [sha256(text), sha256(file)],
        "{REQUIREMENT}"
    );
    for method_byte in [0x00, 0x2f, 0x36, 0xff] {
        let mut refused = archive.clone();
        refused[RAR4_COMMENT_METHOD_AT] = method_byte;
        with_its_rar4_header_checksum_written_again(&mut refused, RAR4_COMMENT_AT);

        let found = objects(&directory, &compiled.image, &refused, &[]);
        let unproved = objects(
            &directory,
            &compiled.image,
            &refused,
            &["--unproved-extra-content"],
        );

        assert_eq!(
            hashes(&members(&found)),
            [sha256(file)],
            "{REQUIREMENT} method byte {method_byte:#x}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{REQUIREMENT} method byte {method_byte:#x}"
        );
        assert!(
            hashes(&members(&unproved)).contains(&sha256(text)),
            "{REQUIREMENT} method byte {method_byte:#x}"
        );
    }
}

fn with_its_rar4_header_checksum_written_again(archive: &mut [u8], block_at: usize) {
    let header_size = usize::from(u16::from_le_bytes([
        archive[block_at + 5],
        archive[block_at + 6],
    ]));
    let mut crc = flate2::Crc::new();
    crc.update(&archive[block_at + 2..block_at + header_size]);
    let low = u16::try_from(crc.sum() & 0xffff).unwrap();
    archive[block_at..block_at + 2].copy_from_slice(&low.to_le_bytes());
}

fn text_of(comment: &[u8]) -> &[u8] {
    &comment[..=position_of(comment, b"\0")]
}

fn the_comment_is_the_same_object_whatever_memory_produced_bytes_holds(
    file: &[u8],
    comments: &[(Format, &[u8], &[u8])],
) {
    const REQUIREMENT: &str = "A RAR's Comment Is Scanned Before Its Entries";
    let (directory, compiled) = databases("rar-comment-no-room", "");
    let input = directory.join("commented.rar");
    for (format, comment, text) in comments {
        let archive = Archive::new(*format, &[Entry::file("file.txt", file)])
            .with_comment(comment)
            .bytes();
        write_file(&input, &archive).unwrap();
        let objects_seen = |held: &str| -> Vec<(Value, Vec<Value>)> {
            let setting = format!("--memory.produced-bytes={held}");
            seen_by_signatures_with(&compiled.image, &input, &[&setting])
                .unwrap()
                .iter()
                .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
                .map(|line| {
                    let reads = line["reads"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|read| read["sha256"].clone())
                        .collect();
                    (line["length"].clone(), reads)
                })
                .collect()
        };

        let held = objects_seen("16MiB");
        let none_held = objects_seen("0B");

        assert_eq!(
            held.first(),
            Some(&(json!(text.len()), vec![json!(sha256(text))])),
            "{REQUIREMENT} {format:?} {held:?}"
        );
        assert_eq!(none_held, held, "{REQUIREMENT} {format:?}");
    }
}

const RAR5_DECODED: &str =
    "A RAR 5 Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own";

fn rar5(entries: &[Entry]) -> Vec<u8> {
    rar_archive(Format::Rar5, entries)
}

fn delta_of_one_channel(differences: &[u8]) -> Vec<u8> {
    let mut previous = 0u8;
    differences
        .iter()
        .map(|difference| {
            previous = previous.wrapping_sub(*difference);
            previous
        })
        .collect()
}

#[test]
fn a_rar_2_9_to_4_x_archives_compressed_files_are_decoded_and_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A RAR 2.9 To 4.x Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own";
    let first = text_holding(b"MEMBERBODY", "the first compressed file", 40);
    let stored = [1u8, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233];
    let mut filtered_tokens = rar3_compression::literals(b"lead");
    filtered_tokens.push(rar3_compression::Token::Filter(
        rar3_compression::FilterRecord::new_program(
            rar3_compression::StandardFilter::Delta.program(),
            0,
            12,
        )
        .with_registers(&[(0, 1)]),
    ));
    filtered_tokens.extend(rar3_compression::literals(&stored));
    filtered_tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
    let mut filtered = b"lead".to_vec();
    filtered.extend(delta_of_one_channel(&stored));
    let mut stream = rar3_compression::Stream::new();
    stream.block(&rar3_compression::Block::of(filtered_tokens));
    let filtered_packed = stream.take_bytes();
    stream.tokens(&[rar3_compression::Token::Match {
        length: 16,
        distance: 16,
    }]);
    let solid = [b"lead".as_slice(), &stored].concat();
    let solid_packed = stream.take_bytes();
    let comment = text_holding(b"INNERBODYTEXT", "a packed comment", 3);
    let (directory, compiled) = databases(
        "rar3-decoded",
        "Test.Packed:CL_TYPE_RAR:*:^first\\.txt$:*:*:0:1:*:\n",
    );
    let mut entries = vec![
        Entry::file("first.txt", &first)
            .packed_as(rar3_compression::compressed(&first))
            .with_a_rar4_window_of(6),
        Entry::file("filtered.bin", &filtered).packed_as(filtered_packed),
        Entry::file("solid.bin", &solid)
            .packed_as(solid_packed)
            .solid(),
    ];
    let (ppmd_entries, ppmd_members) = ppmd_files();
    entries.extend(ppmd_entries);
    let archive = Archive::new(Format::Rar4, &entries)
        .with_packed_comment(&comment, rar3_compression::compressed(&comment))
        .bytes();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut comment_object = comment.clone();
    comment_object.push(0);
    let mut expected = vec![
        sha256(&comment_object),
        sha256(&first),
        sha256(&filtered),
        sha256(&solid),
    ];
    expected.extend(ppmd_members.iter().map(|member| sha256(member)));
    assert_eq!(hashes(&members(&found)), expected, "{REQUIREMENT}");
    assert!(
        distinct(&found[0]).contains(&"Test.Packed.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}"
    );
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{REQUIREMENT}");

    a_ppmd_model_that_does_not_fit_memory_decoder_is_named_for_each_file_that_continues_it(
        REQUIREMENT,
    );
}

fn ppmd_files() -> (Vec<Entry>, Vec<Vec<u8>>) {
    let mut encoder = rar3_ppmd_encoding::PpmdEncoder::new();
    let (ppmd_packed, ppmd) = lz_then_ppmd(&mut encoder);
    let between = b"a stored file between them".to_vec();
    let successor = b"the solid file after it continues the PPMd model".to_vec();
    let mut symbols = encoder.text(&successor);
    symbols.extend(encoder.end_of_file());
    let successor_packed = encoder.block(rar3_ppmd_encoding::PpmdHeader::continuing(), &symbols);
    let restart = b"a file that is not solid continues the PPMd model too".to_vec();
    let mut symbols = encoder.text(&restart);
    symbols.extend(encoder.end_of_file());
    let restart_packed = encoder.block(rar3_ppmd_encoding::PpmdHeader::continuing(), &symbols);
    let before_the_fault = b"decoded before a PPMd error".to_vec();
    let mut symbols = encoder.text(&before_the_fault);
    symbols.push(rar3_ppmd_encoding::PpmdSymbol::EscapePastTheRoot);
    let faulty_packed = encoder.block(rar3_ppmd_encoding::PpmdHeader::continuing(), &symbols);
    encoder.model_restarted(2, 0);
    let after_the_fault = b"continuing the fresh model the error left".to_vec();
    let mut symbols = encoder.text(&after_the_fault);
    symbols.extend(encoder.end_of_file());
    let after_packed = encoder.block(rar3_ppmd_encoding::PpmdHeader::continuing(), &symbols);
    let mut order_one = rar3_ppmd_encoding::PpmdHeader::reset(1, 0).bytes();
    order_one.extend([0; 4]);
    let entries = vec![
        Entry::file("ppmd.txt", &ppmd).packed_as(ppmd_packed),
        Entry::file("between.txt", &between),
        Entry::file("successor.txt", &successor)
            .packed_as(successor_packed)
            .solid(),
        Entry::file("restart.txt", &restart).packed_as(restart_packed),
        Entry::file("faulty.txt", &before_the_fault)
            .packed_as(faulty_packed)
            .declaring(1000),
        Entry::file("after.txt", &after_the_fault).packed_as(after_packed),
        Entry::file("order-one.txt", b"never decoded").packed_as(order_one),
    ];
    let members = vec![
        ppmd,
        between,
        successor,
        restart,
        before_the_fault,
        after_the_fault,
    ];
    (entries, members)
}

fn lz_then_ppmd(encoder: &mut rar3_ppmd_encoding::PpmdEncoder) -> (Vec<u8>, Vec<u8>) {
    let mut expected = b"before PPMd, ".to_vec();
    let mut tokens = rar3_compression::literals(&expected);
    tokens.push(rar3_compression::Token::NewTablesNext);
    encoder.model_restarted(6, 0);
    let inside = b"inside PPMd: MEMBERBODY repeated, ";
    let mut symbols = encoder.text(inside);
    expected.extend_from_slice(inside);
    symbols.extend(encoder.run(8));
    expected.extend([b' '; 8]);
    symbols.extend(encoder.matched(40, 12));
    for _ in 0..40 {
        expected.push(expected[expected.len() - 12]);
    }
    symbols.extend(encoder.text(b"\x02"));
    symbols.extend(encoder.escaped(&[9]));
    expected.extend([2, 2]);
    let differences = [3u8, 1, 4, 1, 5, 9, 2, 6];
    let record = rar3_compression::FilterRecord::new_program(
        rar3_compression::StandardFilter::Delta.program(),
        0,
        8,
    )
    .with_registers(&[(0, 1)]);
    symbols.extend(encoder.filter(&record.bytes()));
    symbols.extend(encoder.text(&differences));
    expected.extend(delta_of_one_channel(&differences));
    symbols.extend(encoder.back_to_lz());
    let mut last = rar3_compression::literals(b", after PPMd");
    expected.extend_from_slice(b", after PPMd");
    last.push(rar3_compression::Token::EndOfFile { new_tables: true });
    let mut stream = rar3_compression::Stream::new();
    stream.block(&rar3_compression::Block::of(tokens));
    stream
        .table_header_bytes(&encoder.block(rar3_ppmd_encoding::PpmdHeader::reset(6, 0), &symbols));
    stream.block(&rar3_compression::Block::of(last));
    (stream.take_bytes(), expected)
}

fn a_ppmd_model_that_does_not_fit_memory_decoder_is_named_for_each_file_that_continues_it(
    requirement: &str,
) {
    let mut encoder = rar3_ppmd_encoding::PpmdEncoder::new();
    let mut blocks = Vec::new();
    let large = b"a model of eight megabytes, more than memory.decoder holds".to_vec();
    let continued = b"a file that is not solid continuing the model not held".to_vec();
    let fresh = b"a file that starts a model of one megabyte afresh".to_vec();
    for (contents, header) in [
        (&large, rar3_ppmd_encoding::PpmdHeader::reset(6, 7)),
        (&continued, rar3_ppmd_encoding::PpmdHeader::continuing()),
        (&fresh, rar3_ppmd_encoding::PpmdHeader::reset(6, 0)),
    ] {
        let mut symbols = encoder.text(contents);
        symbols.extend(encoder.end_of_file());
        blocks.push(encoder.block(header, &symbols));
    }
    let solid = b"a solid file after the model not held".to_vec();
    let archive = Archive::new(
        Format::Rar4,
        &[
            Entry::file("large.txt", &large).packed_as(blocks[0].clone()),
            Entry::file("solid.txt", &solid)
                .packed_as(rar3_compression::compressed(&solid))
                .solid(),
            Entry::file("between.txt", b"a stored file between them"),
            Entry::file("continued.txt", &continued).packed_as(blocks[1].clone()),
            Entry::file("fresh.txt", &fresh).packed_as(blocks[2].clone()),
        ],
    )
    .bytes();
    let (directory, compiled) = databases("rar3-ppmd-model-not-held", "");
    let input = directory.join("ppmd-model-not-held.rar");
    write_file(&input, &archive).unwrap();

    let lines =
        seen_by_signatures_with(&compiled.image, &input, &["--memory.decoder=4MiB"]).unwrap();

    let [.., report, _ending] = lines.as_slice() else {
        panic!("{requirement}: the scan printed no report");
    };
    assert_eq!(
        report["limits"],
        json!(["LargestDecoderHistory"]),
        "{requirement}"
    );
    let matched: BTreeSet<u64> = lines
        .iter()
        .filter(|line| line["sight"] == "matched" && line["depth"] == json!(1))
        .filter_map(|line| line["length"].as_u64())
        .collect();
    let length_of = |bytes: &[u8]| u64::try_from(bytes.len()).unwrap();
    assert_eq!(
        matched,
        BTreeSet::from([length_of(b"a stored file between them"), length_of(&fresh)]),
        "{requirement}: {lines:?}"
    );
}

#[test]
fn an_old_style_comment_left_empty_by_its_last_write_is_named_and_scanned_only_as_unproved_extra_content()
 {
    let head = b"a packed comment MEMBERBODY ".to_vec();
    let kept = b"INNERBODYTEXT kept";
    let mut previous = 0u8;
    let differences: Vec<u8> = kept
        .iter()
        .map(|byte| {
            let difference = previous.wrapping_sub(*byte);
            previous = *byte;
            difference
        })
        .collect();
    let mut tokens = rar3_compression::literals(&head);
    tokens.push(rar3_compression::Token::Filter(
        rar3_compression::FilterRecord::new_program(
            rar3_compression::StandardFilter::Delta.program(),
            0,
            u32::try_from(kept.len()).unwrap(),
        )
        .with_registers(&[(0, 1)]),
    ));
    tokens.extend(rar3_compression::literals(&differences));
    tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
    let mut decoded = head;
    decoded.extend(delta_of_one_channel(&differences));
    let declared = u16::try_from(decoded.len() + 1).unwrap();
    let mut stream = rar3_compression::Stream::new();
    stream.block(&rar3_compression::Block::of(tokens));
    let file = text_holding(b"INNERBODYTEXT", "the file after the comment", 2);
    let archive = Archive::new(Format::Rar4, &[Entry::file("file.txt", &file)])
        .with_packed_old_style_comment(&decoded, stream.take_bytes(), declared)
        .bytes();
    let (directory, compiled) = databases("rar3-emptied-old-comment", "");

    let left_out = objects(&directory, &compiled.image, &archive, &[]);
    let unproved = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--unproved-extra-content"],
    );

    assert_eq!(hashes(&members(&left_out)), [sha256(&file)]);
    assert!(
        hashes(&members(&unproved)).contains(&sha256(&[kept.as_slice(), b"\0"].concat())),
        "{unproved:#?}"
    );
    for reported in [&left_out, &unproved] {
        assert_eq!(limits(&reported[0]), ["damaged-structure"]);
    }
}

#[test]
fn a_rar_5_archives_compressed_files_are_decoded_and_scanned_as_objects_of_their_own() {
    let first = text_holding(b"MEMBERBODY", "the first compressed file", 40);
    let mut filtered_stored = b"lead".to_vec();
    filtered_stored.extend([0xe8, 0x10, 0, 0, 0, 0x90, 0x90, 0x90]);
    filtered_stored.extend_from_slice(b"tail");
    let mut filtered_tokens = vec![Token::Filter {
        start: 4,
        length: 8,
        kind: FilterKind::E8,
    }];
    filtered_tokens.extend(literals(&filtered_stored));
    let mut filtered = b"lead".to_vec();
    filtered.extend([0xe8, 0x0b, 0, 0, 0, 0x90, 0x90, 0x90]);
    filtered.extend_from_slice(b"tail");
    let longer = text_holding(b"nothing", "a file declaring fewer bytes", 10);
    let crossing_stored = b"0123456789abcdef".to_vec();
    let mut crossing_tokens = vec![Token::Filter {
        start: 8,
        length: 8,
        kind: FilterKind::Delta { channels: 1 },
    }];
    crossing_tokens.extend(literals(&crossing_stored));
    let mut crossing = crossing_stored[..8].to_vec();
    crossing.extend(delta_of_one_channel(&crossing_stored[8..]));
    let solid_copy = crossing_stored.clone();
    let (directory, compiled) = databases(
        "rar5-decoded",
        "Test.Packed:CL_TYPE_RAR:*:^first\\.txt$:*:*:0:1:*:\n",
    );
    let archive = rar5(&[
        Entry::file("first.txt", &first).packed_as(compressed(&first)),
        Entry::file("filtered.bin", &filtered)
            .packed_as(compressed_blocks(&[Block::of(filtered_tokens)]))
            .declaring(20),
        Entry::file("longer.txt", &longer)
            .packed_as(compressed(&longer))
            .declaring(30),
        Entry::file("crossing.bin", &crossing)
            .packed_as(compressed_blocks(&[Block::of(crossing_tokens)]))
            .declaring(10),
        Entry::file("solid.txt", &solid_copy)
            .packed_as(compressed_blocks(&[Block::of(vec![Token::Match {
                length: 16,
                distance: 16,
            }])
            .reusing_the_tables()]))
            .solid(),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let files = members(&found);
    assert_eq!(
        hashes(&files),
        [
            sha256(&first),
            sha256(&filtered),
            sha256(&longer[..30]),
            sha256(&crossing),
            sha256(&solid_copy),
        ],
        "{RAR5_DECODED}"
    );
    for file in &files {
        assert_eq!(file["depth"], 1, "{RAR5_DECODED}");
    }
    assert_eq!(
        distinct(files[0]),
        ["Test.Member.UNOFFICIAL"],
        "{RAR5_DECODED}"
    );
    assert!(
        distinct(&found[0]).contains(&"Test.Packed.UNOFFICIAL".to_owned()),
        "{RAR5_DECODED}"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{RAR5_DECODED} {:?}",
        limits(&found[0])
    );
    a_solid_file_after_one_a_size_limit_refuses_is_decoded_from_the_state_before_it();
    filtered_bytes_a_rar_5_file_cannot_hold_are_named_as_damage();
    a_rar_5_file_cut_short_is_scanned_as_far_as_it_decodes();
    a_rar_5_file_whose_next_block_header_fails_is_not_an_object();
    a_rar_5_file_whose_next_block_header_fails_after_its_first_release_keeps_what_was_released();
    a_rar_5_file_read_otherwise_than_its_blocks_and_filters_declare_is_named();
    a_rar_5_file_whose_stream_passes_its_declared_size_stops_at_a_release_and_names_unread_data();
    a_non_solid_rar_5_file_reads_the_window_bytes_the_files_before_it_left();
    a_release_forced_by_waiting_filters_does_not_stop_a_file_past_its_declared_size();
    releases_fall_where_the_stream_schedules_them();
    a_rar_5_file_decoding_to_five_bytes_or_fewer_is_not_an_object();
    bytes_a_rar_5_file_held_back_open_the_next_solid_file();
    bytes_held_across_the_smaller_window_open_a_grown_solid_window_with_zeros();
    a_rar_5_file_is_decoded_whatever_its_method_number();
    a_rar_5_file_spill_space_refuses_is_skipped_and_the_files_after_it_are_scanned();
    a_filter_starting_at_or_past_a_files_end_leaves_it_whole();
    a_rar_5_window_beyond_memory_decoder_is_not_scanned_nor_the_solid_chain_it_starts();
    compressed_rar_5_comments_are_decoded_scanned_and_refused();
}

fn compressed_rar_5_comments_are_decoded_scanned_and_refused() {
    a_compressed_rar_5_comment_is_scanned();
    a_damaged_compressed_comment_scans_what_it_decoded_unless_its_checksum_fails();
    a_large_compressed_comment_is_held_as_its_text();
    an_empty_compressed_comment_is_not_an_object();
    a_cut_compressed_comment_is_checked_over_what_its_decoder_writes();
    a_compressed_comment_beyond_memory_decoder_is_not_scanned();
    a_compressed_comment_of_a_method_above_5_is_refused();
    a_comment_flagged_as_a_directory_leaves_the_archive_unopened();
    a_comment_flagged_as_a_directory_opens_the_archive_when_it_opens_no_window();
    a_comment_flagged_as_a_directory_stops_the_archive_only_for_a_method_it_would_decode();
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap()
}

fn a_solid_file_after_one_a_size_limit_refuses_is_decoded_from_the_state_before_it() {
    let first = b"0123456789".to_vec();
    let refused = text_holding(b"nothing", "a file too large", 400);
    let (directory, compiled) = databases("rar5-solid-after-refused", "");
    let archive = rar5(&[
        Entry::file("first.bin", &first)
            .packed_as(compressed_blocks(&[Block::of(literals(&first))])),
        Entry::file("refused.txt", &refused)
            .packed_as(compressed(&refused))
            .solid(),
        Entry::file("after.bin", &first)
            .packed_as(compressed_blocks(&[Block::of(vec![Token::Match {
                length: 10,
                distance: 10,
            }])
            .reusing_the_tables()]))
            .solid(),
    ]);

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-file-size", "6000"],
    );

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first), sha256(&first)],
        "{RAR5_DECODED}"
    );
}

fn filtered_bytes_a_rar_5_file_cannot_hold_are_named_as_damage() {
    let stored = text_holding(b"MEMBERBODY", "bytes before the filter", 1);
    let start = u32::try_from(stored.len()).unwrap();
    let after = text_holding(b"INNERBODYTEXT", "the stored file after it", 1);
    let (directory, compiled) = databases("rar5-filtered-bytes-lost", "");
    let mut lead_and_run = stored.clone();
    lead_and_run.push(b'x');
    let long_run = 0x6_0000;
    lead_and_run.resize(stored.len() + 1 + long_run, b'x');
    let mut run_tokens = literals(&stored);
    run_tokens.push(Token::Literal(b'x'));
    run_tokens.extend((0..long_run / 0x100).map(|_| Token::Match {
        length: 0x100,
        distance: 1,
    }));
    for (case, filter, tokens, declared) in [
        (
            "a block of an unknown filter type",
            Token::Filter {
                start,
                length: 8,
                kind: FilterKind::Unknown(6),
            },
            literals(&[stored.as_slice(), b"left out"].concat()),
            [stored.as_slice(), b"left out"].concat(),
        ),
        (
            "a block the file never completes",
            Token::Filter {
                start,
                length: 64,
                kind: FilterKind::Delta { channels: 1 },
            },
            literals(&[stored.as_slice(), b"held back"].concat()),
            [stored.as_slice(), b"held back"].concat(),
        ),
        (
            "a block longer than the window",
            Token::Filter {
                start,
                length: 0x5_0000,
                kind: FilterKind::Delta { channels: 1 },
            },
            run_tokens.clone(),
            lead_and_run.clone(),
        ),
    ] {
        let mut filtered_tokens = vec![filter];
        filtered_tokens.extend(tokens);
        let archive = rar5(&[
            Entry::file("filtered.bin", &declared)
                .packed_as(compressed_blocks(&[Block::of(filtered_tokens)])),
            Entry::file("after.txt", &after),
        ]);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&stored), sha256(&after)],
            "{RAR5_DECODED} {case}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} {case}"
        );
    }
}

fn a_rar_5_file_cut_short_is_scanned_as_far_as_it_decodes() {
    let mut contents = text_holding(b"MEMBERBODY", "a file cut short", 0);
    contents
        .extend((0..4000u32).map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 24).unwrap()));
    let packed = compressed_blocks(&[Block::of(literals(&contents))]);
    let (directory, compiled) = databases("rar5-cut-short", "");
    let whole = rar5(&[Entry::file("cut.bin", &contents).packed_as(packed.clone())]);
    let cut = whole.len() - packed.len() / 2;

    let found = objects(&directory, &compiled.image, &whole[..cut], &[]);

    let files = members(&found);
    assert_eq!(files.len(), 1, "{RAR5_DECODED}");
    let mut decoded_as_far_as_it_goes = contents[..1901].to_vec();
    decoded_as_far_as_it_goes.extend([20, 0]);
    assert_eq!(
        hashes(&files),
        [sha256(&decoded_as_far_as_it_goes)],
        "{RAR5_DECODED}"
    );
    assert_eq!(
        distinct(files[0]),
        ["Test.Member.UNOFFICIAL"],
        "{RAR5_DECODED}"
    );
    assert!(
        limits(&found[0]).contains(&"damaged-structure".to_owned()),
        "{RAR5_DECODED}"
    );
}

fn a_rar_5_file_whose_next_block_header_fails_is_not_an_object() {
    let first = text_holding(b"MEMBERBODY", "the first block", 3);
    let second = text_holding(b"nothing", "the second block", 3);
    let packed = with_a_bad_second_block_header(&first, &second);
    let after = text_holding(b"INNERBODYTEXT", "the stored file after it", 3);
    let contents = [first, second].concat();
    let (directory, compiled) = databases("rar5-bad-block-header", "");
    let archive = rar5(&[
        Entry::file("broken.txt", &contents).packed_as(packed),
        Entry::file("after.txt", &after),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(hashes(&members(&found)), [sha256(&after)], "{RAR5_DECODED}");
    assert!(
        limits(&found[0]).contains(&"damaged-structure".to_owned()),
        "{RAR5_DECODED}"
    );
}

const SMALLEST_WINDOW: usize = 0x4_0000;
const WRITTEN_AT_THE_LATEST_WITHIN: usize = 4100;

fn with_a_bad_second_block_header(first: &[u8], second: &[u8]) -> Vec<u8> {
    compressed_blocks_failing_the_header_check_of(
        &[
            Block::of(literals(first)).not_last(),
            Block::of(literals(second)),
        ],
        1,
    )
}

fn a_rar_5_file_whose_next_block_header_fails_after_its_first_release_keeps_what_was_released() {
    let first_release = SMALLEST_WINDOW - WRITTEN_AT_THE_LATEST_WITHIN;
    let mut first = text_holding(b"MEMBERBODY", "a file released before its damage", 1);
    first.extend((0..first_release + 2000 - first.len()).map(|at| b"abcdefghij"[at % 10]));
    let second = text_holding(b"nothing", "the second block", 3);
    let (directory, compiled) = databases("rar5-bad-block-header-after-a-release", "");
    let archive = rar5(&[
        Entry::file("broken.txt", &[first.as_slice(), &second].concat())
            .packed_as(with_a_bad_second_block_header(&first, &second)),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first[..first_release])],
        "{RAR5_DECODED}"
    );
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{RAR5_DECODED}");
}

const PERIOD: &[u8; 23] = b"a period of the stream ";

fn periodic(from: usize, to: usize) -> Vec<u8> {
    (from..to).map(|at| PERIOD[at % PERIOD.len()]).collect()
}

fn periodic_tokens(from: usize, to: usize) -> Vec<Token> {
    let literal_end = to.min(from.max(PERIOD.len()));
    let mut tokens = literals(&periodic(from, literal_end));
    let mut at = literal_end;
    while at < to {
        let length = (to - at).min(4000);
        if length < 2 {
            tokens.extend(literals(&periodic(at, to)));
            break;
        }
        tokens.push(Token::Match {
            length,
            distance: 23,
        });
        at += length;
    }
    tokens
}

fn delta_filter_of(start: usize, length: u32) -> Token {
    Token::Filter {
        start: u32::try_from(start).unwrap(),
        length,
        kind: FilterKind::Delta { channels: 1 },
    }
}

fn delta_applied(bytes: &[u8], blocks: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut applied = bytes.to_vec();
    for block in blocks {
        applied.splice(block.clone(), delta_of_one_channel(&bytes[block.clone()]));
    }
    applied
}

fn releases_fall_where_the_stream_schedules_them() {
    a_stream_a_solid_file_starts_first_releases_a_whole_window_on();
    a_grown_solid_window_releases_a_whole_larger_window_past_the_last_release();
    a_grown_window_above_4_mib_releases_4_mib_past_the_last_release();
    a_window_grown_over_held_bytes_moves_a_border_lying_across_a_smaller_window();
    a_release_due_at_a_block_end_waits_for_the_next_block_header_and_tables();
}

fn a_stream_a_solid_file_starts_first_releases_a_whole_window_on() {
    let four_mib = 0x40_0000;
    let contents = periodic(0, four_mib + 0x200);
    let mut tokens = vec![delta_filter_of(four_mib + 100, 16)];
    tokens.extend(literals(&contents[..10]));
    tokens.push(delta_filter_of(0, 16));
    tokens.extend(periodic_tokens(10, contents.len()));
    let later_block = four_mib + 100..four_mib + 116;
    let (directory, compiled) = databases("rar5-first-decoded-solid-border", "");
    for (solid, blocks) in [
        (true, vec![later_block.clone()]),
        (false, vec![10..26, later_block.clone()]),
    ] {
        let expected = delta_applied(&contents, &blocks);
        let entry = Entry::file("first.bin", &expected)
            .packed_as(compressed_blocks(&[Block::of(tokens.clone())]))
            .with_a_dictionary_of(6);
        let archive = rar5(&[if solid { entry.solid() } else { entry }]);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&expected)],
            "{RAR5_DECODED} solid {solid}"
        );
        assert!(
            limits(&found[0]).is_empty(),
            "{RAR5_DECODED} {:?}",
            limits(&found[0])
        );
    }
}

fn a_grown_solid_window_releases_a_whole_larger_window_past_the_last_release() {
    grown_solid_window_releases(SMALLEST_WINDOW, 0, 2, false);
}

fn a_grown_window_above_4_mib_releases_4_mib_past_the_last_release() {
    grown_solid_window_releases(0x80_0000, 6, 7, true);
}

fn a_window_grown_over_held_bytes_moves_a_border_lying_across_a_smaller_window() {
    let smaller = SMALLEST_WINDOW;
    let end = smaller + 0x200;
    let contents = periodic(0, end);
    let mut first_tokens = vec![delta_filter_of(100, 1000)];
    first_tokens.extend(literals(&contents[..200]));
    let mut grown_tokens = vec![
        delta_filter_of(smaller + 0x100 - 200, 16),
        delta_filter_of(5, 16),
    ];
    grown_tokens.extend(periodic_tokens(200, end));
    let block = smaller + 0x100..smaller + 0x110;
    let grown = delta_applied(&contents, std::slice::from_ref(&block));
    let (directory, compiled) = databases("rar5-window-grown-over-held-bytes", "");
    let archive = rar5(&[
        Entry::file("first.bin", &contents[..200])
            .packed_as(compressed_blocks(&[Block::of(first_tokens)])),
        Entry::file("grown.bin", &grown[100..])
            .packed_as(compressed_blocks(&[Block::of(grown_tokens)]))
            .with_a_dictionary_of(2)
            .solid(),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&contents[..100]), sha256(&grown[100..])],
        "{RAR5_DECODED}"
    );
}

fn grown_solid_window_releases(
    smaller: usize,
    smaller_dictionary: u64,
    larger_dictionary: u64,
    released_before_the_larger_window: bool,
) {
    let next_release = smaller.min(0x40_0000);
    let contents = periodic(0, 100 + next_release + 0x200);
    let mut tokens = vec![
        delta_filter_of(next_release + 0x100, 16),
        delta_filter_of(5, 16),
    ];
    tokens.extend(periodic_tokens(100, contents.len()));
    let later_block = 100 + next_release + 0x100..100 + next_release + 0x110;
    let blocks = if released_before_the_larger_window {
        vec![105..121, later_block]
    } else {
        vec![later_block]
    };
    let grown = delta_applied(&contents, &blocks);
    let (directory, compiled) = databases("rar5-grown-window-release", "");
    let archive = rar5(&[
        Entry::file("first.bin", &contents[..100])
            .packed_as(compressed(&contents[..100]))
            .with_a_dictionary_of(smaller_dictionary),
        Entry::file("grown.bin", &grown[100..])
            .packed_as(compressed_blocks(&[Block::of(tokens)]))
            .with_a_dictionary_of(larger_dictionary)
            .solid(),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&contents[..100]), sha256(&grown[100..])],
        "{RAR5_DECODED} growing from {smaller} bytes"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{RAR5_DECODED} {:?}",
        limits(&found[0])
    );
}

fn a_release_due_at_a_block_end_waits_for_the_next_block_header_and_tables() {
    const OWN_BYTES: &[u8] = b"the second file's own bytes";
    let due_at = SMALLEST_WINDOW - 4;
    let mut first_tokens = periodic_tokens(0, SMALLEST_WINDOW - WRITTEN_AT_THE_LATEST_WITHIN - 1);
    first_tokens.push(Token::Match {
        length: WRITTEN_AT_THE_LATEST_WITHIN - 3,
        distance: 23,
    });
    let first_block = Block::of(first_tokens).not_last();
    let whole = compressed_blocks(&[
        first_block.clone(),
        Block::of(literals(&periodic(due_at, SMALLEST_WINDOW))),
    ]);
    let second_header = compressed_blocks(&[first_block]).len();
    let mut damaged = whole.clone();
    damaged[second_header + 1] ^= 0xff;
    let contents = periodic(0, SMALLEST_WINDOW);
    let (directory, compiled) = databases("rar5-release-due-at-a-block-end", "");
    for (case, packed, expected) in [
        (
            "a damaged next block header",
            damaged,
            vec![[periodic(0, due_at).as_slice(), OWN_BYTES].concat()],
        ),
        (
            "a whole next block header",
            whole,
            vec![contents.clone(), OWN_BYTES.to_vec()],
        ),
    ] {
        let archive = rar5(&[
            Entry::file("first.bin", &contents).packed_as(packed),
            Entry::file("second.bin", expected.last().unwrap())
                .packed_as(compressed_blocks(&[Block::of(literals(OWN_BYTES))]))
                .solid(),
        ]);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let expected_hashes: Vec<String> = expected.iter().map(|bytes| sha256(bytes)).collect();
        assert_eq!(
            hashes(&members(&found)),
            expected_hashes,
            "{RAR5_DECODED} {case}"
        );
    }
}

fn a_rar_5_file_read_otherwise_than_its_blocks_and_filters_declare_is_named() {
    let contents = text_holding(b"MEMBERBODY", "a stream read otherwise than declared", 2);
    let mut trailing = compressed(&contents);
    trailing.extend_from_slice(b"packed data after the last block");
    let mut oversized = vec![Token::Filter {
        start: 4,
        length: 0x40_0001,
        kind: FilterKind::Unknown(7),
    }];
    oversized.extend(literals(&contents));
    let (directory, compiled) = databases("rar5-read-otherwise-than-declared", "");
    for (case, packed) in [
        ("packed data after the last block", trailing),
        (
            "a block declared shorter than its symbols",
            with_one_valid_bit_fewer(compressed(&contents)),
        ),
        (
            "a filter declared longer than 4 MiB",
            compressed_blocks(&[Block::of(oversized)]),
        ),
    ] {
        let archive = rar5(&[Entry::file("declared.txt", &contents).packed_as(packed)]);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&contents)],
            "{RAR5_DECODED} {case}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} {case}"
        );
    }
}

fn a_rar_5_file_whose_stream_passes_its_declared_size_stops_at_a_release_and_names_unread_data() {
    let first_release = SMALLEST_WINDOW - WRITTEN_AT_THE_LATEST_WITHIN;
    let mut contents = text_holding(b"MEMBERBODY", "a stream longer than declared", 1);
    contents.extend((0..first_release + 0x100 - contents.len()).map(|at| b"klmnopqrst"[at % 10]));
    let (directory, compiled) = databases("rar5-stopped-past-the-declared-size", "");
    let archive = rar5(&[Entry::file("longer.bin", &contents)
        .packed_as(compressed_blocks(&[Block::of(literals(&contents))]))
        .declaring(100)]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&contents[..100])],
        "{RAR5_DECODED}"
    );
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{RAR5_DECODED}");
}

fn bytes_a_rar_5_file_held_back_open_the_next_solid_file() {
    let first = text_holding(b"MEMBERBODY", "a file whose last block is held back", 2);
    let held_from = first.len() - 16;
    let mut tokens = vec![Token::Filter {
        start: u32::try_from(held_from).unwrap(),
        length: 64,
        kind: FilterKind::Delta { channels: 1 },
    }];
    tokens.extend(literals(&first));
    let mut second = first[held_from..].to_vec();
    second.extend_from_slice(b"its own bytes");
    let (directory, compiled) = databases("rar5-held-back-into-the-next-solid-file", "");
    let archive = rar5(&[
        Entry::file("first.bin", &first).packed_as(compressed_blocks(&[Block::of(tokens)])),
        Entry::file("second.bin", &second)
            .packed_as(compressed_blocks(&[Block::of(literals(b"its own bytes"))]))
            .solid(),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first[..held_from]), sha256(&second)],
        "{RAR5_DECODED}"
    );
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{RAR5_DECODED}");
}

fn bytes_held_across_the_smaller_window_open_a_grown_solid_window_with_zeros() {
    let smaller = 0x4_0000;
    let first: Vec<u8> = (0..smaller + 50)
        .map(|offset: usize| b"held across the window "[offset % 23])
        .collect();
    let mut tokens = vec![Token::Filter {
        start: u32::try_from(smaller - 100).unwrap(),
        length: 1000,
        kind: FilterKind::Delta { channels: 1 },
    }];
    tokens.extend(literals(&first));
    let mut grown = vec![0; 150];
    grown.extend_from_slice(&first[50..]);
    grown.extend_from_slice(b"WXYZ");
    let (directory, compiled) = databases("rar5-held-into-a-grown-window", "");
    let archive = rar5(&[
        Entry::file("first.bin", &first).packed_as(compressed_blocks(&[Block::of(tokens)])),
        Entry::file("grown.bin", &grown)
            .packed_as(compressed_blocks(&[Block::of(literals(b"WXYZ"))]))
            .with_a_dictionary_of(2)
            .solid(),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first[..smaller - 100]), sha256(&grown)],
        "{RAR5_DECODED}"
    );
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{RAR5_DECODED}");
}

fn a_rar_5_file_is_decoded_whatever_its_method_number() {
    let contents = text_holding(b"MEMBERBODY", "a file of each method", 5);
    let (directory, compiled) = databases("rar5-each-method", "");
    let entries: Vec<Entry> = (1..=7)
        .map(|method| {
            Entry::file(&format!("method-{method}.txt"), &contents)
                .packed_as(compressed(&contents))
                .by_method(method)
        })
        .collect();

    let found = objects(&directory, &compiled.image, &rar5(&entries), &[]);

    assert_eq!(
        hashes(&members(&found)),
        vec![sha256(&contents); 7],
        "{RAR5_DECODED}"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{RAR5_DECODED} {:?}",
        limits(&found[0])
    );
}

fn a_rar_5_file_spill_space_refuses_is_skipped_and_the_files_after_it_are_scanned() {
    let refused = text_holding(
        b"INNERBODYTEXT",
        "a file whose decoded bytes are refused",
        5,
    );
    let after = text_holding(b"MEMBERBODY", "a stored file after it", 5);
    let (directory, compiled) = databases(
        "rar5-spill-space-refused",
        "Test.After:CL_TYPE_RAR:*:^after\\.txt$:*:*:*:*:*:\n",
    );
    let archive = rar5(&[
        Entry::file("refused.txt", &refused).packed_as(compressed(&refused)),
        Entry::file("after.txt", &after),
    ]);
    let names = |scanned: &Value| -> Vec<String> {
        let mut names: Vec<String> = scanned["detections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|detection| detection["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };

    let kept = debar_scan(&directory, &compiled.image, &archive, &[]);
    let spilled = debar_scan(
        &directory,
        &compiled.image,
        &archive,
        &["--memory.produced-bytes=0B", "--spill.space=16MiB"],
    );

    assert_eq!(
        names(&kept),
        [
            "Test.After.UNOFFICIAL",
            "Test.Inner.UNOFFICIAL",
            "Test.Member.UNOFFICIAL"
        ],
        "{RAR5_DECODED} {kept}"
    );
    assert_eq!(
        names(&spilled),
        ["Test.After.UNOFFICIAL", "Test.Member.UNOFFICIAL"],
        "{RAR5_DECODED} {spilled}"
    );
    assert!(
        spilled["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["limit"] == "spill-space"),
        "{RAR5_DECODED} {spilled}"
    );
}

fn a_filter_starting_at_or_past_a_files_end_leaves_it_whole() {
    let first = b"0123456789abcdef".to_vec();
    let second = b"WXYZwxyz".to_vec();
    let (directory, compiled) = databases("rar5-filter-past-the-end", "");
    for start in [16, 17] {
        let mut tokens = vec![Token::Filter {
            start,
            length: 8,
            kind: FilterKind::Delta { channels: 1 },
        }];
        tokens.extend(literals(&first));
        let archive = rar5(&[
            Entry::file("first.bin", &first).packed_as(compressed_blocks(&[Block::of(tokens)])),
            Entry::file("second.bin", &second)
                .packed_as(compressed_blocks(&[Block::of(literals(&second))]))
                .solid(),
        ]);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first), sha256(&second)],
            "{RAR5_DECODED} {start}"
        );
        assert!(
            limits(&found[0]).is_empty(),
            "{RAR5_DECODED} {start} {:?}",
            limits(&found[0])
        );
    }
}

fn a_damaged_compressed_comment_scans_what_it_decoded_unless_its_checksum_fails() {
    let comment = text_holding(b"nothing", "MEMBERBODY opens a comment cut short", 40);
    let file = text_holding(b"INNERBODYTEXT", "the file after the comment", 2);
    let mut packed = compressed_blocks(&[Block::of(literals(&comment))]);
    packed.truncate(packed.len() / 2);
    let (directory, compiled) = databases("rar5-damaged-compressed-comment", "");
    for checksummed in [false, true] {
        let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)]);
        let archive = if checksummed {
            archive.with_packed_comment(&comment, packed.clone())
        } else {
            archive.with_packed_comment_without_a_checksum(&comment, packed.clone())
        }
        .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let scanned = members(&found);
        let after = scanned.last().unwrap();
        assert_eq!(after["sha256"], json!(sha256(&file)), "{RAR5_DECODED}");
        assert_eq!(
            scanned.len(),
            if checksummed { 1 } else { 2 },
            "{RAR5_DECODED} checksummed {checksummed}"
        );
        if !checksummed {
            assert_eq!(
                distinct(scanned[0]),
                ["Test.Member.UNOFFICIAL"],
                "{RAR5_DECODED}"
            );
        }
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} checksummed {checksummed}"
        );

        let unproved = objects(
            &directory,
            &compiled.image,
            &archive,
            &["--unproved-extra-content"],
        );
        let unproved_objects = members(&unproved);
        assert_eq!(
            unproved_objects.len(),
            2,
            "{RAR5_DECODED} checksummed {checksummed}"
        );
        assert!(
            unproved_objects
                .iter()
                .any(|object| distinct(object) == ["Test.Member.UNOFFICIAL"]),
            "{RAR5_DECODED} checksummed {checksummed}"
        );
        assert_eq!(
            limits(&unproved[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} checksummed {checksummed}"
        );
    }
}

fn a_large_compressed_comment_is_held_as_its_text() {
    let mut comment = b"MEMBERBODY on a short visible line\n\0".to_vec();
    let visible = comment.len() - 1;
    comment.extend(std::iter::repeat_n(b'x', 4 * 1024 * 1024));
    let file = text_holding(b"INNERBODYTEXT", "the file after the comment", 2);
    let (directory, compiled) = databases("rar5-large-compressed-comment", "");
    let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_packed_comment(&comment, compressed(&comment))
        .bytes();

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &[
            "--max-file-size",
            "65536",
            "--max-scan-size",
            "65536",
            "--max-recursion",
            "2",
        ],
    );

    let mut text = comment[..visible].to_vec();
    text.push(0);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&text), sha256(&file)],
        "{RAR5_DECODED}"
    );

    let (lengths, named) = matched_at_depth_one(
        &directory,
        &compiled.image,
        &archive,
        "--memory.produced-bytes=64KiB",
    );
    assert_eq!(
        lengths,
        [length_of(&text), length_of(&file)],
        "{RAR5_DECODED} holding 64 KiB"
    );
    assert_eq!(
        named,
        json!(["ExtraSize"]),
        "{RAR5_DECODED} holding 64 KiB: the rest of the comment does not fit"
    );
}

fn matched_at_depth_one(
    directory: &Path,
    image: &Path,
    archive: &[u8],
    setting: &str,
) -> (Vec<u64>, Value) {
    let input = directory.join("matched.rar");
    write_file(&input, archive).unwrap();
    let lines = seen_by_signatures_with(image, &input, &[setting]).unwrap();
    let lengths = lines
        .iter()
        .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
        .map(|line| line["length"].as_u64().unwrap())
        .collect();
    let [.., report, _ending] = lines.as_slice() else {
        panic!("{RAR5_DECODED}: the scan printed no report");
    };
    (lengths, report["limits"].clone())
}

fn a_rar_5_file_decoding_to_five_bytes_or_fewer_is_not_an_object() {
    let (directory, compiled) = databases("rar5-decoded-five-bytes", FIVE_BYTE_ENTRY_SIGNATURE);
    let archive = rar5(&[
        Entry::file("five.bin", b"SMAL5").packed_as(compressed(b"SMAL5")),
        Entry::file("six.bin", b"SMALL6").packed_as(compressed(b"SMALL6")),
        Entry::file("cut.bin", b"SMALL6")
            .packed_as(compressed(b"SMALL6"))
            .declaring(5),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(b"SMALL6")],
        "{RAR5_DECODED}"
    );
    assert!(
        distinct(&found[0]).contains(&"Test.Five.UNOFFICIAL".to_owned()),
        "{RAR5_DECODED}"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{RAR5_DECODED} {:?}",
        limits(&found[0])
    );
}

fn a_release_forced_by_waiting_filters_does_not_stop_a_file_past_its_declared_size() {
    let first: Vec<u8> = (0..80u8).map(|at| b'A' + at % 26).collect();
    let mut tokens = literals(&first[..30]);
    tokens.extend((0..=8192).map(|_| Token::Filter {
        start: 0,
        length: 0,
        kind: FilterKind::Delta { channels: 1 },
    }));
    tokens.extend(literals(&first[30..]));
    let (directory, compiled) = databases("rar5-forced-release-past-the-declared-size", "");
    let archive = rar5(&[
        Entry::file("first.bin", &first[..10]).packed_as(compressed_blocks(&[Block::of(tokens)])),
        Entry::file("second.bin", &first[60..])
            .packed_as(compressed_blocks(&[Block::of(vec![Token::Match {
                length: 20,
                distance: 20,
            }])]))
            .solid(),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first[..10]), sha256(&first[60..])],
        "{RAR5_DECODED}"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{RAR5_DECODED} {:?}",
        limits(&found[0])
    );

    let mut before_the_damage = literals(&first[..30]);
    before_the_damage.extend((0..=8192).map(|_| Token::Filter {
        start: 0,
        length: 0,
        kind: FilterKind::Delta { channels: 1 },
    }));
    let packed = compressed_blocks_failing_the_header_check_of(
        &[
            Block::of(before_the_damage).not_last(),
            Block::of(literals(&first[30..])),
        ],
        1,
    );
    let damaged = rar5(&[Entry::file("first.bin", &first).packed_as(packed)]);

    let found = objects(&directory, &compiled.image, &damaged, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first[..30])],
        "{RAR5_DECODED} forced release kept before a bad block header"
    );
    assert_eq!(
        limits(&found[0]),
        ["damaged-structure"],
        "{RAR5_DECODED} forced release kept before a bad block header"
    );
}

fn a_non_solid_rar_5_file_reads_the_window_bytes_the_files_before_it_left() {
    let first = vec![b'Q'; 300];
    let reaching_back = vec![b'Q'; 10];
    let (directory, compiled) = databases("rar5-non-solid-window-bytes", "");
    let archive = rar5(&[
        Entry::file("first.bin", &first).packed_as(compressed(&first)),
        Entry::file("second.bin", &reaching_back).packed_as(compressed_blocks(&[Block::of(vec![
            Token::Match {
                length: 10,
                distance: u64::try_from(SMALLEST_WINDOW - 100).unwrap(),
            },
        ])])),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first), sha256(&reaching_back)],
        "{RAR5_DECODED}"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{RAR5_DECODED} {:?}",
        limits(&found[0])
    );
}

fn a_rar_5_window_beyond_memory_decoder_is_not_scanned_nor_the_solid_chain_it_starts() {
    let large = text_holding(b"MEMBERBODY", "a file with a large window", 5);
    let stored = text_holding(b"MEMBERBODY", "a stored file between solid ones", 9);
    let solid = text_holding(b"MEMBERBODY", "a solid file with a window that fits", 6);
    let restart = text_holding(b"MEMBERBODY", "the next file that is not solid", 7);
    let restart_solid = text_holding(b"MEMBERBODY", "a solid file after the restart", 8);
    let (directory, compiled) = databases(
        "rar5-window-beyond-memory-decoder",
        "Test.Large:CL_TYPE_RAR:*:^large\\.txt$:*:*:*:*:*:\n",
    );
    let archive = rar5(&[
        Entry::file("large.txt", &large)
            .packed_as(compressed(&large))
            .with_a_dictionary_of(3),
        Entry::file("stored.txt", &stored),
        Entry::file("solid.txt", &solid)
            .packed_as(compressed(&solid))
            .with_a_dictionary_of(1)
            .solid(),
        Entry::file("restart.txt", &restart).packed_as(compressed(&restart)),
        Entry::file("restart-solid.txt", &restart_solid)
            .packed_as(compressed(&restart_solid))
            .solid(),
    ]);

    let input = directory.join("large-window.rar");
    write_file(&input, &archive).unwrap();
    let seen = |held: &str| {
        let lines = seen_by_signatures_with(&compiled.image, &input, &[held]).unwrap();
        let files: Vec<u64> = lines
            .iter()
            .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
            .map(|line| line["length"].as_u64().unwrap())
            .collect();
        let [.., report, _ending] = lines.as_slice() else {
            panic!("{RAR5_DECODED}: the scan printed no report");
        };
        let large_tested = lines
            .iter()
            .any(|line| line["sight"] == "alert" && line["name"] == "Test.Large.UNOFFICIAL");
        (files, report["limits"].clone(), large_tested)
    };

    let (held_files, held_limits, held_tested) = seen("--memory.decoder=2MiB");
    let (refused_files, refused_limits, refused_tested) = seen("--memory.decoder=512KiB");
    assert!(held_tested && refused_tested, "{RAR5_DECODED}");

    let length = |bytes: &[u8]| u64::try_from(bytes.len()).unwrap();
    assert_eq!(
        held_files,
        [
            length(&large),
            length(&stored),
            length(&solid),
            length(&restart),
            length(&restart_solid)
        ],
        "{RAR5_DECODED}"
    );
    assert_eq!(held_limits, json!([]), "{RAR5_DECODED}");
    assert_eq!(
        refused_files,
        [length(&stored), length(&restart), length(&restart_solid)],
        "{RAR5_DECODED}"
    );
    assert_eq!(
        refused_limits,
        json!(["LargestDecoderHistory"]),
        "{RAR5_DECODED}"
    );
}

fn a_compressed_rar_5_comment_is_scanned() {
    let comment = text_holding(b"MEMBERBODY", "a compressed comment", 2);
    let file = text_holding(b"INNERBODYTEXT", "the file", 2);
    let (directory, compiled) = databases("rar5-compressed-comment", "");
    let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_packed_comment(
            &comment,
            compressed_blocks(&[Block::of(tokens_for(&comment))]),
        )
        .bytes();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut comment_object = comment.clone();
    comment_object.push(0);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&comment_object), sha256(&file)],
        "{RAR5_DECODED}"
    );

    let mut other_text = comment.clone();
    other_text[0] ^= 0x20;
    let mismatched = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_packed_comment(
            &other_text,
            compressed_blocks(&[Block::of(tokens_for(&comment))]),
        )
        .bytes();

    let found = objects(&directory, &compiled.image, &mismatched, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&file)],
        "{RAR5_DECODED} bad checksum"
    );
    assert_eq!(
        limits(&found[0]),
        ["damaged-structure"],
        "{RAR5_DECODED} bad checksum"
    );
}

fn a_comment_flagged_as_a_directory_leaves_the_archive_unopened() {
    let file = text_holding(b"nothing", "the file", 2);
    let (directory, compiled) = databases(
        "rar5-comment-flagged-as-a-directory",
        "Test.File:CL_TYPE_RAR:*:^file\\.txt$:*:*:*:*:*:\n",
    );
    let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_comment_flagged_as_a_directory(b"a stored comment flagged as a directory")
        .bytes();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert!(members(&found).is_empty(), "{RAR5_DECODED}");
    assert!(distinct(&found[0]).is_empty(), "{RAR5_DECODED}");
    assert!(
        limits(&found[0]).contains(&"damaged-structure".to_owned()),
        "{RAR5_DECODED}"
    );
}

fn a_comment_flagged_as_a_directory_stops_the_archive_only_for_a_method_it_would_decode() {
    let file = text_holding(b"INNERBODYTEXT", "the file", 2);
    let (directory, compiled) = databases(
        "rar5-comment-flagged-as-a-directory-by-method",
        "Test.File:CL_TYPE_RAR:*:^file\\.txt$:*:*:*:*:*:\n",
    );
    for (method, scanned) in [(5, vec![]), (6, vec![sha256(&file)])] {
        let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
            .with_comment_flagged_as_a_directory_by_method(
                b"a comment flagged as a directory",
                method,
            )
            .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            scanned,
            "{RAR5_DECODED} method {method}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} method {method}"
        );
        assert_eq!(
            distinct(&found[0]).contains(&"Test.File.UNOFFICIAL".to_owned()),
            method > 5,
            "{RAR5_DECODED} method {method}"
        );
    }
    let continued = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_empty_comment_flagged_as_a_directory_continued_after()
        .bytes();

    let found = objects(&directory, &compiled.image, &continued, &[]);

    assert!(members(&found).is_empty(), "{RAR5_DECODED} continued");
    assert!(
        !distinct(&found[0]).contains(&"Test.File.UNOFFICIAL".to_owned()),
        "{RAR5_DECODED} continued"
    );
    assert_eq!(
        limits(&found[0]),
        ["damaged-structure"],
        "{RAR5_DECODED} continued"
    );
}

fn a_comment_flagged_as_a_directory_opens_the_archive_when_it_opens_no_window() {
    let file = text_holding(b"INNERBODYTEXT", "the file", 2);
    let (directory, compiled) = databases(
        "rar5-comment-flagged-as-a-directory-opening",
        "Test.File:CL_TYPE_RAR:*:^file\\.txt$:*:*:*:*:*:\n",
    );
    let empty = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_comment_flagged_as_a_directory(b"")
        .bytes();
    let mut broken_main_header = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_comment_flagged_as_a_directory(b"a stored comment flagged as a directory")
        .bytes();
    broken_main_header[RAR5_MARKER_LENGTH] ^= 0xff;
    let flagged = b"a stored comment flagged as a directory";
    let mut broken_first_file_header =
        Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
            .with_comment_flagged_as_a_directory(flagged)
            .bytes();
    let first_file_header_at = Archive::new(Format::Rar5, &[])
        .with_comment_flagged_as_a_directory(flagged)
        .without_an_end()
        .bytes()
        .len();
    broken_first_file_header[first_file_header_at] ^= 0xff;
    for (case, archive, named) in [
        ("with no data", empty, Vec::<String>::new()),
        (
            "after a broken main header",
            broken_main_header,
            vec!["damaged-structure".to_owned()],
        ),
        (
            "before a broken first file header",
            broken_first_file_header,
            vec!["damaged-structure".to_owned()],
        ),
    ] {
        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&file)],
            "{RAR5_DECODED} {case}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.File.UNOFFICIAL".to_owned()),
            "{RAR5_DECODED} {case}"
        );
        assert_eq!(limits(&found[0]), named, "{RAR5_DECODED} {case}");
    }
}

fn an_empty_compressed_comment_is_not_an_object() {
    let file = text_holding(b"INNERBODYTEXT", "the file", 2);
    let (directory, compiled) = databases("rar5-empty-compressed-comment", "");
    for (case, checked, named) in [
        ("checked over nothing", b"".as_slice(), Vec::<String>::new()),
        (
            "checked over text it does not write",
            b"MEMBERBODY a comment declared empty".as_slice(),
            vec!["damaged-structure".to_owned()],
        ),
    ] {
        let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
            .with_comment_header(
                Entry::named(b"CMT", checked)
                    .declaring(0)
                    .packed_as(compressed(checked)),
            )
            .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&file)],
            "{RAR5_DECODED} {case}"
        );
        assert_eq!(limits(&found[0]), named, "{RAR5_DECODED} {case}");
    }
}

fn a_cut_compressed_comment_is_checked_over_what_its_decoder_writes() {
    const COMMENT: &[u8] = b"MEMBERBODY comment text that runs on to its end";
    const LITERALS_BEFORE_THE_CUT: usize = 18;
    let packed = compressed_blocks(&[Block::of(literals(COMMENT))]);
    assert!(
        packed.ends_with(COMMENT),
        "each literal's code is the byte it stands for"
    );
    let cut = packed[..packed.len() - (COMMENT.len() - LITERALS_BEFORE_THE_CUT)].to_vec();
    let spelled = &COMMENT[..LITERALS_BEFORE_THE_CUT];
    let mut written = spelled.to_vec();
    written.push(0);
    let file = text_holding(b"INNERBODYTEXT", "the file after the comment", 2);
    let (directory, compiled) = databases("rar5-cut-compressed-comment-checked", "");
    for (checked, declared, scanned) in [
        (written.as_slice(), COMMENT.len(), true),
        (spelled, COMMENT.len(), false),
        (spelled, LITERALS_BEFORE_THE_CUT, true),
        (written.as_slice(), LITERALS_BEFORE_THE_CUT + 1, true),
    ] {
        let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
            .with_comment_header(
                Entry::named(b"CMT", checked)
                    .declaring(u64::try_from(declared).unwrap())
                    .packed_as(cut.clone()),
            )
            .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let case = format!("checked over {} bytes, declaring {declared}", checked.len());
        let expected = if scanned {
            vec![sha256(&written), sha256(&file)]
        } else {
            vec![sha256(&file)]
        };
        assert_eq!(hashes(&members(&found)), expected, "{RAR5_DECODED} {case}");
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} {case}"
        );
    }
}

fn a_compressed_comment_beyond_memory_decoder_is_not_scanned() {
    let comment = text_holding(b"MEMBERBODY", "a compressed comment", 2);
    let file = text_holding(b"INNERBODYTEXT", "the file", 2);
    let (directory, compiled) = databases("rar5-compressed-comment-beyond-memory-decoder", "");
    let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
        .with_packed_comment(&comment, compressed(&comment))
        .bytes();

    let (lengths, named) = matched_at_depth_one(
        &directory,
        &compiled.image,
        &archive,
        "--memory.decoder=128KiB",
    );

    assert_eq!(lengths, [length_of(&file)], "{RAR5_DECODED}");
    assert_eq!(named, json!(["LargestDecoderHistory"]), "{RAR5_DECODED}");

    let (lengths, named) = matched_at_depth_one(
        &directory,
        &compiled.image,
        &archive,
        "--memory.decoder=256KiB",
    );

    assert_eq!(
        lengths,
        [length_of(&comment) + 1, length_of(&file)],
        "{RAR5_DECODED}"
    );
    assert_eq!(named, json!([]), "{RAR5_DECODED}");
}

fn a_compressed_comment_of_a_method_above_5_is_refused() {
    let comment = text_holding(b"MEMBERBODY", "a compressed comment", 2);
    let mut comment_object = comment.clone();
    comment_object.push(0);
    let file = text_holding(b"INNERBODYTEXT", "the file", 2);
    let (directory, compiled) = databases("rar5-compressed-comment-of-method-6-or-7", "");
    for method in [6, 7] {
        let archive = Archive::new(Format::Rar5, &[Entry::file("file.txt", &file)])
            .with_comment_header(
                Entry::named(b"CMT", &comment)
                    .packed_as(compressed(&comment))
                    .by_method(method),
            )
            .bytes();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&file)],
            "{RAR5_DECODED} method {method}"
        );
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure"],
            "{RAR5_DECODED} method {method}"
        );

        let unproved = objects(
            &directory,
            &compiled.image,
            &archive,
            &["--unproved-extra-content"],
        );

        assert_eq!(
            hashes(&members(&unproved))
                .into_iter()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([sha256(&comment_object), sha256(&file)]),
            "{RAR5_DECODED} method {method}"
        );
    }
}

const RAR4_MARKER_LENGTH: usize = 7;
const RAR5_MARKER_LENGTH: usize = 8;

#[test]
fn a_rar_1_5_to_2_x_archives_compressed_files_are_decoded_and_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A RAR 1.5 To 2.x Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own";
    let lead = text_holding(b"MEMBERBODY", "a version 26 file", 4);
    let audio: Vec<u8> = (0..600usize)
        .map(|at| u8::try_from((at * 7 + at * at / 90) & 0xff).unwrap())
        .collect();
    let mut mixed = lead.clone();
    mixed.extend(&audio);
    let mut stream = rar20_compression::Stream::new();
    stream.block(&rar20_compression::Block::Lz(
        lead.iter()
            .map(|byte| rar20_compression::Token::Literal(*byte))
            .collect(),
    ));
    stream.block(&rar20_compression::Block::Audio {
        channels: 2,
        bytes: audio,
    });
    let mixed_packed = stream.take_bytes();
    let mut ops = rar15_compression::literals(b"a version 15 file, ");
    ops.push(rar15_compression::Op::LongMatch {
        length: 60,
        distance: 19,
    });
    let first15 = rar15_compression::Writer::output_of(&ops, &[]);
    let mut writer = rar15_compression::Writer::new();
    let first15_packed = writer.entry(&ops);
    let solid_ops = [rar15_compression::Op::LongMatch {
        length: 50,
        distance: 79,
    }];
    let solid15 = rar15_compression::Writer::output_of(&solid_ops, &first15);
    let solid15_packed = writer.entry(&solid_ops);
    let comment_ops = rar15_compression::literals(b"a version 15 comment holding INNERBODYTEXT");
    let comment = rar15_compression::Writer::output_of(&comment_ops, &[]);
    let (directory, compiled) = databases(
        "rar15-20-decoded",
        "Test.Packed:CL_TYPE_RAR:*:^mixed\\.bin$:*:*:0:1:*:\n",
    );
    let archive = Archive::new(
        Format::Rar4,
        &[
            Entry::file("mixed.bin", &mixed)
                .packed_as(mixed_packed)
                .of_rar4_version(26),
            Entry::file("first.txt", &first15)
                .packed_as(first15_packed)
                .of_rar4_version(15),
            Entry::file("solid.txt", &solid15)
                .packed_as(solid15_packed)
                .of_rar4_version(13)
                .declaring(10),
        ],
    )
    .marked_as_solid()
    .with_packed_old_style_comment_of_version(
        &comment,
        rar15_compression::Writer::new().entry(&comment_ops),
        u16::try_from(comment.len()).unwrap(),
        15,
    )
    .bytes();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut comment_object = comment.clone();
    comment_object.push(0);
    assert_eq!(
        hashes(&members(&found)),
        [
            sha256(&comment_object),
            sha256(&mixed),
            sha256(&first15),
            sha256(&solid15)
        ],
        "{REQUIREMENT}"
    );
    assert!(
        distinct(&found[0]).contains(&"Test.Packed.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}"
    );
    let children = members(&found);
    assert!(
        distinct(children[0]).contains(&"Test.Inner.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}: the comment's bytes are matched"
    );
    assert!(
        distinct(children[1]).contains(&"Test.Member.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}: mixed.bin's bytes are matched"
    );
    assert!(limits(&found[0]).is_empty(), "{REQUIREMENT}");

    a_rar_2_0_file_whose_first_table_header_fails_is_not_an_object(REQUIREMENT);
    a_rar_1_5_window_that_does_not_fit_memory_decoder_is_named(REQUIREMENT);
}

fn a_rar_2_0_file_whose_first_table_header_fails_is_not_an_object(requirement: &str) {
    let mut stream = rar20_compression::Stream::new();
    stream.raw_bits(0, 2);
    for symbol in 0..19 {
        stream.raw_bits(u64::from(symbol == 16), 4);
    }
    stream.raw_bits(0, 1);
    let mut packed = stream.take_bytes();
    packed.extend([0u8; 40]);
    let after = text_holding(b"MEMBERBODY", "the stored file after it", 3);
    let (directory, compiled) = databases("rar20-first-tables-fail", "");
    let archive = Archive::new(
        Format::Rar4,
        &[
            Entry::file("failed.bin", b"never decoded at all")
                .packed_as(packed)
                .of_rar4_version(20),
            Entry::file("after.txt", &after),
        ],
    )
    .bytes();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(hashes(&members(&found)), [sha256(&after)], "{requirement}");
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{requirement}");
}

fn a_rar_1_5_window_that_does_not_fit_memory_decoder_is_named(requirement: &str) {
    let large = b"a version 15 file with a four megabyte window".to_vec();
    let between = text_holding(b"MEMBERBODY", "a stored file after the window", 3);
    let ops = rar15_compression::literals(&large);
    let archive = Archive::new(
        Format::Rar4,
        &[
            Entry::file("large.txt", &large)
                .packed_as(rar15_compression::Writer::new().entry(&ops))
                .of_rar4_version(15)
                .with_a_rar4_window_of(6),
            Entry::file("between.txt", &between),
        ],
    )
    .bytes();
    let (directory, compiled) = databases(
        "rar15-window-not-held",
        "Test.Large:CL_TYPE_RAR:*:^large\\.txt$:*:*:*:*:*:\n",
    );
    let input = directory.join("rar15-window-not-held.rar");
    write_file(&input, &archive).unwrap();

    let lines =
        seen_by_signatures_with(&compiled.image, &input, &["--memory.decoder=1MiB"]).unwrap();

    let [.., report, _ending] = lines.as_slice() else {
        panic!("{requirement}: the scan printed no report");
    };
    assert_eq!(
        report["limits"],
        json!(["LargestDecoderHistory"]),
        "{requirement}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line["sight"] == "alert" && line["name"] == "Test.Large.UNOFFICIAL"),
        "{requirement}: the refused entry is tested"
    );
    let files: Vec<u64> = lines
        .iter()
        .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
        .map(|line| line["length"].as_u64().unwrap())
        .collect();
    assert_eq!(
        files,
        [u64::try_from(between.len()).unwrap()],
        "{requirement}: large.txt is absent and between.txt is scanned"
    );
}

#[test]
fn a_rar_1_3_or_1_4_archives_files_and_comment_are_scanned_as_the_reference_reads_them() {
    const REQUIREMENT: &str =
        "A RAR 1.3 Or 1.4 Archive's Files And Comment Are Scanned As The Reference Reads Them";
    let stored = text_holding(b"MEMBERBODY", "a stored RAR 1.4 file", 3);
    let first_ops = rar15_compression::literals(b"a compressed RAR 1.4 file, ");
    let first = rar15_compression::Writer::output_of(&first_ops, &[]);
    let solid_ops = [rar15_compression::Op::LongMatch {
        length: 30,
        distance: 27,
    }];
    let solid = rar15_compression::Writer::output_of(&solid_ops, &first);
    let mut writer = rar15_compression::Writer::new();
    let first_packed = writer.entry(&first_ops);
    let solid_packed = writer.entry(&solid_ops);
    let comment_ops = rar15_compression::literals(b"a RAR 1.4 comment holding INNERBODYTEXT");
    let comment = rar15_compression::Writer::output_of(&comment_ops, &[]);
    let archive = rar14_archive::Archive14::new(&[
        rar14_archive::Entry14::stored("dir\\stored.txt", &stored).with_checksum(0x1234),
        rar14_archive::Entry14::stored("first.txt", &first).packed_as(first_packed),
        rar14_archive::Entry14::stored("secret.txt", b"encrypted bytes").encrypted(),
        rar14_archive::Entry14::stored("solid.txt", &solid).packed_as(solid_packed),
    ])
    .marked_as_solid()
    .with_comment(rar14_archive::Comment14::Packed {
        declared: u16::try_from(comment.len()).unwrap(),
        packed: rar15_compression::Writer::new().entry(&comment_ops),
    });
    let (directory, compiled) = databases(
        "rar14-scanned",
        "Test.Stored:CL_TYPE_RAR:*:^dir/stored\\.txt$:*:*:0:1:*:\nTest.Secret:CL_TYPE_RAR:*:^secret\\.txt$:*:*:1:3:*:\n",
    );

    let found = objects(&directory, &compiled.image, &archive.bytes(), &[]);

    let mut comment_object = comment.clone();
    comment_object.push(0);
    assert_eq!(
        hashes(&members(&found)),
        [
            sha256(&comment_object),
            sha256(&stored),
            sha256(&first),
            sha256(&solid)
        ],
        "{REQUIREMENT}"
    );
    for detection in ["Test.Stored.UNOFFICIAL", "Test.Secret.UNOFFICIAL"] {
        assert!(
            distinct(&found[0]).contains(&detection.to_owned()),
            "{REQUIREMENT} {detection}"
        );
    }
    assert!(
        distinct(members(&found)[0]).contains(&"Test.Inner.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}: the comment's bytes are matched"
    );

    let mut prefix = b"Rar!\0\0\0".to_vec();
    prefix.resize(40, b'x');
    let (directory, compiled) = databases("rar14-behind-rsfx", "");
    let unread = rar14_archive::Archive14::new(&[rar14_archive::Entry14::stored("a.txt", &stored)])
        .behind(&prefix)
        .bytes();
    let found = objects(&directory, &compiled.image, &unread, &[]);
    assert!(members(&found).is_empty(), "{REQUIREMENT}: {found:?}");
    prefix[28..32].copy_from_slice(b"RSFX");
    let read = rar14_archive::Archive14::new(&[rar14_archive::Entry14::stored("a.txt", &stored)])
        .behind(&prefix)
        .bytes();
    let found = objects(&directory, &compiled.image, &read, &[]);
    assert_eq!(hashes(&members(&found)), [sha256(&stored)], "{REQUIREMENT}");

    let mut damaged =
        rar14_archive::Archive14::new(&[rar14_archive::Entry14::stored("a.txt", &stored)])
            .marked_as_solid()
            .bytes();
    damaged[11..13].copy_from_slice(&5u16.to_le_bytes());
    damaged.extend([0u8; 30]);
    let found = objects(&directory, &compiled.image, &damaged, &[]);
    assert_eq!(hashes(&members(&found)), [sha256(&stored)], "{REQUIREMENT}");
    assert_eq!(limits(&found[0]), ["damaged-structure"], "{REQUIREMENT}");
}

#[test]
fn a_rar_file_of_a_method_only_debar_decodes_is_scanned_as_unproved_extra_content() {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    let contents = text_holding(b"MEMBERBODY", "a file only Debar decodes", 20);
    let after = text_holding(b"MEMBERBODY", "the stored file after it", 3);
    let (directory, compiled) = databases(
        "rar-only-debar-decodes",
        "Test.Packed:CL_TYPE_RAR:*:^packed\\.bin$:*:*:0:1:*:\n",
    );
    for (kind, packed) in [
        (
            "RAR 7",
            rar5(&[
                Entry::file("packed.bin", &contents)
                    .packed_as(rar5_compression::compressed_with_extended_distances(
                        &contents,
                    ))
                    .of_algorithm_version(1),
                Entry::file("after.txt", &after),
            ]),
        ),
        (
            "RAR 7 with RAR 5's distances",
            rar5(&[
                rar7_with_rar5_distances(&contents),
                Entry::file("after.txt", &after),
            ]),
        ),
        ("version 0", rar4_of_version(0, &contents, &after)),
        ("version 16", rar4_of_version(16, &contents, &after)),
        ("version 21", rar4_of_version(21, &contents, &after)),
        ("version 35", rar4_of_version(35, &contents, &after)),
    ] {
        let scanned = objects(&directory, &compiled.image, &packed, &[]);
        let unproved = objects(
            &directory,
            &compiled.image,
            &packed,
            &["--unproved-extra-content"],
        );

        assert_eq!(
            hashes(&members(&scanned)),
            [sha256(&after)],
            "{REQUIREMENT} {kind}"
        );
        assert!(
            distinct(&scanned[0]).contains(&"Test.Packed.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {kind}"
        );
        assert_eq!(limits(&scanned[0]), ["not-built"], "{REQUIREMENT} {kind}");
        let mut unproved_hashes = hashes(&members(&unproved));
        unproved_hashes.sort();
        let mut both = vec![sha256(&contents), sha256(&after)];
        both.sort();
        assert_eq!(unproved_hashes, both, "{REQUIREMENT} {kind}");
    }
    a_rar_file_only_debar_decodes_failing_its_crc_names_damage(&directory, &compiled.image);
    a_solid_rar_file_only_debar_decodes_after_the_references_stream_is_not_decoded(
        &directory,
        &compiled.image,
    );
    a_rar_comment_only_debar_decodes_is_scanned_as_unproved_extra_content(
        &directory,
        &compiled.image,
    );
    the_history_of_a_file_only_debar_decodes_never_refuses_one_the_reference_decodes(
        &directory,
        &compiled.image,
    );
    a_file_only_debar_decodes_past_the_file_size_limit_names_not_built(&directory, &compiled.image);
    a_rar_7_dictionary_beyond_memory_decoder_names_the_limit(&directory, &compiled.image);
}

fn a_rar_7_dictionary_beyond_memory_decoder_names_the_limit(directory: &Path, image: &Path) {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    let contents = text_holding(b"MEMBERBODY", "a RAR 7 file of a large dictionary", 4);
    let archive = rar5(&[Entry::file("large.bin", &contents)
        .packed_as(rar5_compression::compressed_with_extended_distances(
            &contents,
        ))
        .with_a_dictionary_of(largest_dictionary_within_the_default_memory_decoder() + 1)
        .of_algorithm_version(1)]);

    let unproved = objects(directory, image, &archive, &["--unproved-extra-content"]);

    assert!(members(&unproved).is_empty(), "{REQUIREMENT}: {unproved:?}");
    assert!(
        limits(&unproved[0]).contains(&"decoder".to_owned()),
        "{REQUIREMENT}: {:?}",
        limits(&unproved[0])
    );
}

fn rar7_with_rar5_distances(contents: &[u8]) -> Entry {
    let mut entry = Entry::file("packed.bin", contents)
        .packed_as(rar5_compression::compressed(contents))
        .of_algorithm_version(1);
    entry.compression_information |= RAR7_HEADER_WITH_RAR5_DISTANCES;
    entry
}

fn rar4_of_version(version: u8, contents: &[u8], after: &[u8]) -> Vec<u8> {
    let packed = match version {
        0..=19 => rar15_compression::Writer::new().entry(&rar15_compression::literals(contents)),
        20..=28 => {
            let mut stream = rar20_compression::Stream::new();
            stream.block(&rar20_compression::Block::Lz(
                contents
                    .iter()
                    .map(|byte| rar20_compression::Token::Literal(*byte))
                    .collect(),
            ));
            stream.take_bytes()
        }
        _ => rar3_compression::compressed(contents),
    };
    Archive::new(
        Format::Rar4,
        &[
            Entry::file("packed.bin", contents)
                .packed_as(packed)
                .of_rar4_version(version),
            Entry::file("after.txt", after),
        ],
    )
    .bytes()
}

fn a_rar_file_only_debar_decodes_failing_its_crc_names_damage(directory: &Path, image: &Path) {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    let decoded = text_holding(b"MEMBERBODY", "what the stream decodes to", 4);
    let listed = vec![b'x'; decoded.len()];
    let archive = rar5(&[Entry::file("packed.bin", &listed)
        .packed_as(rar5_compression::compressed_with_extended_distances(
            &decoded,
        ))
        .of_algorithm_version(1)]);

    let scanned = objects(directory, image, &archive, &[]);
    let unproved = objects(directory, image, &archive, &["--unproved-extra-content"]);

    assert_eq!(limits(&scanned[0]), ["not-built"], "{REQUIREMENT}");
    assert_eq!(
        hashes(&members(&unproved)),
        [sha256(&decoded)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        limit_set(&unproved[0]),
        BTreeSet::from(["not-built".to_owned(), "damaged-structure".to_owned()]),
        "{REQUIREMENT}"
    );
}

fn a_solid_rar_file_only_debar_decodes_after_the_references_stream_is_not_decoded(
    directory: &Path,
    image: &Path,
) {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    let first = text_holding(b"MEMBERBODY", "decoded by the reference", 4);
    let solid = text_holding(b"MEMBERBODY", "a solid RAR 7 file after it", 4);
    let archive = rar5(&[
        Entry::file("first.txt", &first).packed_as(rar5_compression::compressed(&first)),
        Entry::file("solid.bin", &solid)
            .packed_as(rar5_compression::compressed_with_extended_distances(&solid))
            .of_algorithm_version(1)
            .solid(),
    ]);

    let unproved = objects(directory, image, &archive, &["--unproved-extra-content"]);

    assert_eq!(
        hashes(&members(&unproved)),
        [sha256(&first)],
        "{REQUIREMENT}"
    );
    assert_eq!(limits(&unproved[0]), ["not-built"], "{REQUIREMENT}");
}

fn a_rar_comment_only_debar_decodes_is_scanned_as_unproved_extra_content(
    directory: &Path,
    image: &Path,
) {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    for version in [13, 14, 21] {
        let comment = text_holding(b"INNERBODYTEXT", &format!("a version {version} comment"), 2);
        let packed = if version == 21 {
            let mut stream = rar20_compression::Stream::new();
            stream.block(&rar20_compression::Block::Lz(
                comment
                    .iter()
                    .map(|byte| rar20_compression::Token::Literal(*byte))
                    .collect(),
            ));
            stream.take_bytes()
        } else {
            rar15_compression::Writer::new().entry(&rar15_compression::literals(&comment))
        };
        let after = text_holding(b"MEMBERBODY", "the file after the comment", 2);
        let archive = Archive::new(Format::Rar4, &[Entry::file("after.txt", &after)])
            .with_packed_old_style_comment_of_version(
                &comment,
                packed,
                u16::try_from(comment.len()).unwrap(),
                version,
            )
            .bytes();

        let scanned = objects(directory, image, &archive, &[]);
        let unproved = objects(directory, image, &archive, &["--unproved-extra-content"]);

        assert_eq!(
            hashes(&members(&scanned)),
            [sha256(&after)],
            "{REQUIREMENT} version {version}"
        );
        assert_eq!(
            limits(&scanned[0]),
            ["not-built"],
            "{REQUIREMENT} version {version}"
        );
        let mut comment_object = comment.clone();
        comment_object.push(0);
        let mut expected = vec![sha256(&comment_object), sha256(&after)];
        expected.sort();
        let mut found = hashes(&members(&unproved));
        found.sort();
        assert_eq!(found, expected, "{REQUIREMENT} version {version}");
    }
}

fn largest_dictionary_within_the_default_memory_decoder() -> u64 {
    const SMALLEST_DICTIONARY_BYTES: u64 = 128 * 1024;
    let decoder = debar::EffectiveSettings::from_given(&debar::GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: Vec::new(),
    })
    .unwrap()
    .scan_settings()
    .limits
    .largest_decoder_history;
    u64::from((decoder / SMALLEST_DICTIONARY_BYTES).ilog2())
}

fn the_history_of_a_file_only_debar_decodes_never_refuses_one_the_reference_decodes(
    directory: &Path,
    image: &Path,
) {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    let first = text_holding(b"MEMBERBODY", "a RAR 7 file first", 4);
    let second = text_holding(b"MEMBERBODY", "a RAR 5 file the reference decodes", 4);
    let archive = rar5(&[
        Entry::file("first.bin", &first)
            .packed_as(rar5_compression::compressed_with_extended_distances(&first))
            .with_a_dictionary_of(largest_dictionary_within_the_default_memory_decoder())
            .of_algorithm_version(1),
        Entry::file("second.txt", &second)
            .packed_as(rar5_compression::compressed(&second))
            .with_a_dictionary_of(largest_dictionary_within_the_default_memory_decoder()),
    ]);

    let scanned = objects(directory, image, &archive, &[]);
    let unproved = objects(directory, image, &archive, &["--unproved-extra-content"]);

    assert_eq!(
        hashes(&members(&scanned)),
        [sha256(&second)],
        "{REQUIREMENT}"
    );
    assert!(
        hashes(&members(&unproved)).contains(&sha256(&second)),
        "{REQUIREMENT}: {unproved:?}"
    );
}

fn a_file_only_debar_decodes_past_the_file_size_limit_names_not_built(
    directory: &Path,
    image: &Path,
) {
    const REQUIREMENT: &str =
        "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content";
    let mut ops = rar15_compression::literals(b"fourteen bytes");
    ops.extend((0..20).map(|_| rar15_compression::Op::LongMatch {
        length: 100,
        distance: 14,
    }));
    let decoded = rar15_compression::Writer::output_of(&ops, &[]);
    let archive = Archive::new(
        Format::Rar4,
        &[Entry::file("over.txt", &decoded)
            .packed_as(rar15_compression::Writer::new().entry(&ops))
            .of_rar4_version(0)
            .declaring(1964)],
    )
    .bytes();
    assert!(archive.len() < 1990, "{REQUIREMENT}");

    let unproved = objects(
        directory,
        image,
        &archive,
        &["--max-file-size", "1990", "--unproved-extra-content"],
    );

    assert!(members(&unproved).is_empty(), "{REQUIREMENT}: {unproved:?}");
    assert!(
        limits(&unproved[0]).contains(&"not-built".to_owned()),
        "{REQUIREMENT}: {:?}",
        limits(&unproved[0])
    );
}

#[test]
fn a_rar_file_of_a_method_no_extractor_decodes_is_tested_and_reported_as_not_wholly_scanned() {
    const REQUIREMENT: &str =
        "A RAR File Of A Method No Extractor Decodes Is Tested And Reported As Not Wholly Scanned";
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
                    .of_algorithm_version(2)
                    .of_rar4_version(41)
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
    let (directory, compiled) = databases(
        "rar14-undecoded",
        "Test.Packed:CL_TYPE_RAR:*:^packed\\.bin$:*:*:0:1:*:\n",
    );
    let rar14 = rar14_archive::Archive14::new(&[
        rar14_archive::Entry14::stored("packed.bin", b"a file packed by RAR 1.3")
            .packed_as(b"bytes that stand for compressed data".to_vec())
            .of_version_byte(1),
        rar14_archive::Entry14::stored("after.txt", &after),
    ])
    .bytes();
    let found = objects(&directory, &compiled.image, &rar14, &[]);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&after)],
        "{REQUIREMENT} RAR 1.4"
    );
    assert!(
        distinct(&found[0]).contains(&"Test.Packed.UNOFFICIAL".to_owned()),
        "{REQUIREMENT} RAR 1.4"
    );
    assert_eq!(
        limits(&found[0]),
        ["undecoded-compression"],
        "{REQUIREMENT} RAR 1.4"
    );
    a_trusted_rar_holding_a_compressed_file_is_clean();
    a_compressed_comment_its_header_refuses_names_damaged_structure_too();
}

fn a_compressed_comment_its_header_refuses_names_damaged_structure_too() {
    const REQUIREMENT: &str =
        "A RAR File Of A Method No Extractor Decodes Is Tested And Reported As Not Wholly Scanned";
    let (directory, compiled) = databases("rar-undecoded-comment", "");
    for format in Format::ALL {
        let archive = rar_archive(
            format,
            &[Entry::service("CMT", b"a comment holding INNERBODYTEXT")
                .compressed()
                .of_algorithm_version(2)
                .of_rar4_version(41)],
        );

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert!(members(&found).is_empty(), "{REQUIREMENT} {format:?}");
        assert_eq!(
            limits(&found[0]),
            ["damaged-structure", "undecoded-compression"],
            "{REQUIREMENT} {format:?}"
        );
    }
}

fn a_trusted_rar_holding_a_compressed_file_is_clean() {
    const REQUIREMENT: &str =
        "A RAR File Of A Method No Extractor Decodes Is Tested And Reported As Not Wholly Scanned";
    for format in Format::ALL {
        let archive = rar_archive(
            format,
            &[
                Entry::file("packed.bin", b"bytes that stand for compressed data")
                    .compressed()
                    .of_algorithm_version(2)
                    .of_rar4_version(41),
            ],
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
                    finding["kind"] == "extra-not-scanned"
                        && finding["limit"] == "extra-content-objects"
                })
        };
        assert!(
            !left_out_for_extra_files(&[]),
            "{REQUIREMENT} {format:?} split"
        );
        assert!(
            left_out_for_extra_files(&["--limits.extra-content-objects=0"]),
            "{REQUIREMENT} {format:?} split, no extra files"
        );
    }

    an_unknown_version_of_encryption_record_is_read_as_no_record(REQUIREMENT, &secret);
    an_encrypted_file_a_size_limit_refuses_names_both_causes(REQUIREMENT);
}

fn an_encrypted_file_a_size_limit_refuses_names_both_causes(requirement: &str) {
    let (directory, compiled) = databases(
        "rar-encrypted-refused",
        "Test.Never:CL_TYPE_RAR:*:^never$:*:*:*:*:*:\n",
    );
    for format in Format::ALL {
        let large = || {
            Entry::file("secret.bin", b"encrypted bytes")
                .encrypted()
                .declaring(1_000_000)
        };
        for (entry, volume, named) in [
            (large(), false, vec!["encrypted", "file-size"]),
            (
                large().continued_from_before(),
                false,
                vec!["encrypted", "file-size", "missing-volume"],
            ),
            (
                large().continued_after(),
                true,
                vec!["encrypted", "file-size", "missing-volume"],
            ),
        ] {
            let archive = Archive::new(format, std::slice::from_ref(&entry));
            let archive = if volume {
                archive.marked_as_a_volume()
            } else {
                archive
            }
            .bytes();

            let found = objects(
                &directory,
                &compiled.image,
                &archive,
                &["--max-file-size", "100000"],
            );

            assert_eq!(
                limit_set(&found[0]),
                named
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>(),
                "{requirement} {format:?} {entry:?}"
            );
        }
    }
}

fn an_unknown_version_of_encryption_record_is_read_as_no_record(requirement: &str, secret: &[u8]) {
    let (directory, compiled) = databases(
        "rar-encrypted-unknown-version",
        "Test.Clear:CL_TYPE_RAR:*:^secret\\.txt$:*:*:0:1:*:\nTest.Flagged:CL_TYPE_RAR:*:^secret\\.txt$:*:*:1:1:*:\n",
    );
    let archive = rar_archive(
        Format::Rar5,
        &[Entry::file("secret.txt", secret).encrypted_by_an_unknown_version()],
    );
    let found = objects(&directory, &compiled.image, &archive, &[]);
    let tested = distinct(&found[0]);
    assert!(
        tested.contains(&"Test.Clear.UNOFFICIAL".to_owned())
            && !tested.contains(&"Test.Flagged.UNOFFICIAL".to_owned()),
        "{requirement} unknown version {tested:?}"
    );
    assert_eq!(
        hashes(&members(&found)),
        [sha256(secret)],
        "{requirement} unknown version"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{requirement} unknown version {:?}",
        limits(&found[0])
    );

    let archive = rar_archive(
        Format::Rar5,
        &[Entry::file("secret.txt", secret)
            .packed_as(compressed(secret))
            .encrypted_by_an_unknown_version()],
    );
    let found = objects(&directory, &compiled.image, &archive, &[]);
    assert_eq!(
        hashes(&members(&found)),
        [sha256(secret)],
        "{requirement} unknown version, compressed"
    );
    assert!(
        limits(&found[0]).is_empty(),
        "{requirement} unknown version, compressed {:?}",
        limits(&found[0])
    );
    let (directory, compiled) = databases("rar-encrypted-unknown-version-verdict", "");
    let scanned = debar_scan(&directory, &compiled.image, &archive, &[]);
    assert_eq!(
        (&scanned["verdict"], &scanned["findings"]),
        (&json!("detected"), &json!([])),
        "{requirement} unknown version, verdict {scanned}"
    );

    let large_window = rar_archive(
        Format::Rar5,
        &[Entry::file("secret.txt", secret)
            .packed_as(compressed(secret))
            .with_a_dictionary_of(3)
            .encrypted_by_an_unknown_version()],
    );
    let input = directory.join("unknown-version-large-window.rar");
    write_file(&input, &large_window).unwrap();
    let seen = |held: &str| {
        let lines = seen_by_signatures_with(&compiled.image, &input, &[held]).unwrap();
        let files = lines
            .iter()
            .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
            .count();
        let [.., report, _ending] = lines.as_slice() else {
            panic!("{requirement}: the scan printed no report");
        };
        (files, report["limits"].clone())
    };
    assert_eq!(
        seen("--memory.decoder=2MiB"),
        (1, json!([])),
        "{requirement} unknown version, a window that fits"
    );
    assert_eq!(
        seen("--memory.decoder=512KiB"),
        (0, json!(["LargestDecoderHistory"])),
        "{requirement} unknown version, a window that does not fit"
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
            let refused_for_its_size = skipped.declared_size.is_some();
            let named_by_the_skipped_entry = limits_named_by(&skipped);
            let walked_past = !refused_for_its_size;
            for (options, scanned_past_it) in [
                (
                    vec!["--max-file-size", "100000", "--alert-exceeds-max"],
                    walked_past,
                ),
                (
                    vec![
                        "--max-file-size",
                        "100000",
                        "--alert-exceeds-max",
                        "--unproved-extra-content",
                    ],
                    true,
                ),
            ] {
                let found = objects(&directory, &compiled.image, &volume, &options);
                let unproved = options.contains(&"--unproved-extra-content");

                let member = (sha256(&after), vec!["Test.Member.UNOFFICIAL".to_owned()]);
                let declared_larger = (sha256(b"declared larger"), Vec::new());
                let expected_members = match (scanned_past_it, unproved) {
                    (true, true) => vec![member, declared_larger],
                    (true, false) => vec![member],
                    (false, _) => Vec::new(),
                };
                let scanned_members: Vec<(String, Vec<String>)> = members(&found)
                    .into_iter()
                    .map(|object| {
                        (
                            object["sha256"].as_str().unwrap().to_owned(),
                            distinct(object),
                        )
                    })
                    .collect();
                assert_eq!(
                    scanned_members, expected_members,
                    "{REQUIREMENT} {format:?} {skipped:?} {options:?}"
                );
                assert_eq!(
                    distinct(&found[0]),
                    split_volume_detections(refused_for_its_size),
                    "{REQUIREMENT} {format:?} {skipped:?} {options:?}"
                );
                let named_by_the_extra_content: &[&str] = if scanned_past_it {
                    &["damaged-structure", "encrypted"]
                } else {
                    &[]
                };
                assert_eq!(
                    limit_set(&found[0]),
                    named_by_the_skipped_entry
                        .iter()
                        .chain(named_by_the_extra_content)
                        .map(|limit| (*limit).to_owned())
                        .collect::<BTreeSet<_>>(),
                    "{REQUIREMENT} {format:?} {skipped:?} {options:?}"
                );
            }

            assert_eq!(
                encrypted_extra_content_named(&directory, &compiled.image, &volume),
                walked_past,
                "{REQUIREMENT} {format:?}"
            );
        }
    }
    a_damaged_header_ends_the_walk_past_a_split_entry();
    files_past_a_split_entry_are_scanned_only_when_their_extraction_proves_them();
}

fn files_past_a_split_entry_are_scanned_only_when_their_extraction_proves_them() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    a_split_entry_whose_name_runs_past_its_header_ends_the_walk();
    a_limit_named_past_a_split_entry_is_named_as_extra_content();
    for format in Format::ALL {
        let volume = Archive::new(
            format,
            &[
                vec![Entry::directory("folder").continued_after()],
                files_to_prove(format),
            ]
            .concat(),
        )
        .marked_as_a_volume()
        .bytes();
        only_files_their_extraction_proves_are_scanned_unless_unproved(
            "rar-extraction-proof-split",
            REQUIREMENT,
            format,
            &failing_its_crc(volume),
            FilesAre::OfTheObject,
        );
    }
}

fn a_limit_named_past_a_split_entry_is_named_as_extra_content() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let volume = Archive::new(
        Format::Rar4,
        &[
            Entry::file("secret.bin", b"encrypted bytes")
                .encrypted()
                .continued_after(),
            Entry::file("packed.txt", PROVED_BODY)
                .compressed()
                .of_rar4_version(41),
        ],
    )
    .marked_as_a_volume()
    .bytes();
    let (directory, compiled) = databases("rar-volume-limit-past-a-split-entry", "");

    let native = debar_scan(&directory, &compiled.image, &volume, &[]);

    let kinds_naming = |limit: &str| -> Vec<Value> {
        native["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["limit"] == limit)
            .map(|finding| finding["kind"].clone())
            .collect()
    };
    assert_eq!(
        kinds_naming("undecoded-compression"),
        ["extra-not-scanned"],
        "{REQUIREMENT} {native}"
    );
    assert_eq!(
        kinds_naming("encrypted"),
        ["not-scanned"],
        "{REQUIREMENT} {native}"
    );
}

fn a_split_entry_whose_name_runs_past_its_header_ends_the_walk() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    const NAME_LENGTH: u64 = 9_000;
    let name = "n".repeat(usize::try_from(NAME_LENGTH).unwrap());
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::directory(&name).continued_after(),
            Entry::file("after.txt", PROVED_BODY),
        ],
    )
    .marked_as_a_volume();
    let split_at = archive.entry_offsets()[0];
    let held_whole = archive.bytes();
    let mut running_past = held_whole.clone();
    let declared = [vint(NAME_LENGTH), b"nnnn".to_vec()].concat();
    let length_at = split_at + position_of(&running_past[split_at..], &declared);
    let one_longer = vint(NAME_LENGTH + 1);
    running_past.splice(length_at..length_at + one_longer.len(), one_longer);
    with_its_header_checksum_written_again(&mut running_past, split_at);

    let (directory, compiled) = databases("rar-volume-name-past-its-header", "");
    for options in [&[][..], &["--unproved-extra-content"]] {
        let found = objects(&directory, &compiled.image, &held_whole, options);
        assert_eq!(
            hashes(&members(&found)),
            [sha256(PROVED_BODY)],
            "{REQUIREMENT} {options:?}"
        );
        let found = objects(&directory, &compiled.image, &running_past, options);
        assert!(members(&found).is_empty(), "{REQUIREMENT} {options:?}");
        assert!(
            limits(&found[0]).contains(&"damaged-structure".to_owned()),
            "{REQUIREMENT} {options:?}"
        );
    }
}

fn with_its_header_checksum_written_again(archive: &mut [u8], block_at: usize) {
    let sized_at = block_at + 4;
    let mut header_size = 0usize;
    let mut size_field_length = 0;
    for (index, byte) in archive[sized_at..].iter().enumerate() {
        header_size |= usize::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            size_field_length = index + 1;
            break;
        }
    }
    let mut crc = flate2::Crc::new();
    crc.update(&archive[sized_at..sized_at + size_field_length + header_size]);
    archive[block_at..sized_at].copy_from_slice(&crc.sum().to_le_bytes());
}

const PROVED_BODY: &[u8] = b"MEMBERBODY proved by its crc\n";
const FAILING_BODY: &[u8] = b"MEMBERBODY failing its crc\n";
const FAILED_BODY: &[u8] = b"MEMBERBODY failing its CRC\n";
const UNCHECKED_BODY: &[u8] = b"MEMBERBODY listing no crc\n";

fn files_to_prove(format: Format) -> Vec<Entry> {
    let mut files = vec![
        Entry::file("proved.txt", PROVED_BODY),
        Entry::file("failing.txt", FAILING_BODY),
    ];
    if format == Format::Rar5 {
        files.push(Entry {
            checksum: Checksum::Absent,
            ..Entry::file("unchecked.txt", UNCHECKED_BODY)
        });
    }
    files
}

fn failing_its_crc(mut archive: Vec<u8>) -> Vec<u8> {
    let at = position_of(&archive, FAILING_BODY);
    archive.splice(at..at + FAILING_BODY.len(), FAILED_BODY.iter().copied());
    archive
}

#[derive(Debug, Clone, Copy)]
enum FilesAre {
    OfTheObject,
    OfAnArchiveInsideIt,
}

fn files_found(found: &[Value], files_are: FilesAre) -> Vec<&Value> {
    match files_are {
        FilesAre::OfTheObject => members(found),
        FilesAre::OfAnArchiveInsideIt => {
            let archive = &members(found)[0]["id"];
            found
                .iter()
                .filter(|object| object["parent"] == *archive)
                .collect()
        }
    }
}

fn only_files_their_extraction_proves_are_scanned_unless_unproved(
    scratch: &str,
    requirement: &str,
    format: Format,
    scanned: &[u8],
    files_are: FilesAre,
) {
    let (directory, compiled) = databases(&format!("{scratch}-{format:?}"), "");
    let found = objects(&directory, &compiled.image, scanned, &[]);
    assert_eq!(
        hashes(&files_found(&found, files_are)),
        [sha256(PROVED_BODY)],
        "{requirement} {format:?} {files_are:?}"
    );
    let mut named = vec!["damaged-structure"];
    if format == Format::Rar5 {
        named.push("not-built");
    }
    let native = debar_scan(&directory, &compiled.image, scanned, &[]);
    for limit in &named {
        assert!(
            limits(&found[0]).contains(&(*limit).to_owned()),
            "{requirement} {format:?} {files_are:?} {limit}"
        );
        assert!(
            native["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["limit"] == *limit),
            "{requirement} {format:?} {files_are:?} {limit} {native}"
        );
    }

    let unproved = objects(
        &directory,
        &compiled.image,
        scanned,
        &["--unproved-extra-content"],
    );
    let mut every_file = vec![sha256(PROVED_BODY), sha256(FAILED_BODY)];
    if format == Format::Rar5 {
        every_file.push(sha256(UNCHECKED_BODY));
    }
    assert_eq!(
        hashes(&files_found(&unproved, files_are)),
        every_file,
        "{requirement} {format:?} {files_are:?} unproved"
    );
}

fn split_volume_detections(refused_for_its_size: bool) -> Vec<&'static str> {
    [
        refused_for_its_size.then_some(MAX_FILE_SIZE),
        Some("Test.Member.UNOFFICIAL"),
        Some("Test.Split.UNOFFICIAL"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn limits_named_by(skipped: &Entry) -> &'static [&'static str] {
    if skipped.encrypted {
        &["encrypted", "missing-volume"]
    } else if skipped.declared_size.is_some() {
        &["file-size", "missing-volume"]
    } else {
        &["missing-volume"]
    }
}

fn encrypted_extra_content_named(directory: &Path, image: &Path, volume: &[u8]) -> bool {
    let native = debar_scan(directory, image, volume, &["--limits.file-size=100KiB"]);
    native["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["kind"] == "extra-not-scanned" && finding["limit"] == "encrypted")
}

fn a_damaged_header_ends_the_walk_past_a_split_entry() {
    const REQUIREMENT: &str = "A RAR Split Across Volumes Is Read As The One Volume Scanned";
    let after = text_holding(b"MEMBERBODY", "a file after a skipped split directory", 4);
    let last = text_holding(b"INNERBODYTEXT", "a file after the damaged header", 4);
    for format in Format::ALL {
        let (directory, compiled) = databases("rar-volume-damaged-past-the-split", "");
        let archive = Archive::new(
            format,
            &[
                Entry::directory("folder").continued_after(),
                Entry::file("after.txt", &after),
                Entry::file("last.txt", &last),
            ],
        )
        .marked_as_a_volume();
        let offsets = archive.entry_offsets();
        for (damaged, members_left) in [(None, 2), (Some(1), 0), (Some(0), 0)] {
            let mut volume = archive.bytes();
            if let Some(entry) = damaged {
                volume[offsets[entry]] ^= 0xff;
            }

            let found = objects(&directory, &compiled.image, &volume, &[]);

            assert_eq!(
                members(&found).len(),
                members_left,
                "{REQUIREMENT} {format:?} {damaged:?}"
            );
            assert_eq!(
                limit_set(&found[0]).contains("damaged-structure"),
                damaged.is_some(),
                "{REQUIREMENT} {format:?} {damaged:?}"
            );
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

        assert_eq!(
            limit_set(&found[0]),
            BTreeSet::from(["file-size".to_owned()]),
            "{REQUIREMENT} {format:?} {link:?}"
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

            assert_eq!(
                limit_set(&found[0]),
                ["missing-volume"]
                    .into_iter()
                    .chain(also_named)
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>(),
                "{REQUIREMENT} {format:?} {continued:?}"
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

        if format == Format::Rar5 {
            damage_is_named_with_the_scan_work_limit_when_it_is_also_reached(
                &directory,
                &compiled.image,
            );
        }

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

fn damage_is_named_with_the_scan_work_limit_when_it_is_also_reached(
    directory: &Path,
    image: &Path,
) {
    const REQUIREMENT: &str = "A RAR Ends At A Header It Cannot Read";
    let mut archive = Archive::new(Format::Rar5, &[])
        .with_comment(&vec![b'a'; 100_000])
        .without_an_end()
        .bytes();
    archive.extend([0; 3]);
    let found = objects(directory, image, &archive, &["--max-scan-time", "1"]);

    assert_eq!(
        limit_set(&found[0]),
        ["damaged-structure", "scan-time"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>(),
        "{REQUIREMENT}"
    );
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
    for (size_limits, limits_reached) in [
        (&[][..], &["damaged-structure", "scan-size"][..]),
        (
            &["--max-file-size", "0", "--max-scan-size", "0"],
            &["damaged-structure"],
        ),
    ] {
        let found = objects(&directory, &compiled.image, &archive, size_limits);
        let detected = distinct(&found[0]);
        assert!(
            detected.contains(&"Test.Huge.UNOFFICIAL".to_owned())
                && !detected.contains(&"Test.Empty.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {format:?} {size_limits:?} top bit: {detected:?}"
        );
        assert_eq!(
            limits(&found[0]),
            limits_reached,
            "{REQUIREMENT} {format:?} {size_limits:?} top bit"
        );
        assert!(
            !hashes(&members(&found)).contains(&sha256(&body)),
            "{REQUIREMENT} {format:?} {size_limits:?} top bit"
        );
    }
}

#[test]
fn a_rar_file_decoded_past_what_a_size_limit_allows_ends_the_walk() {
    const REQUIREMENT: &str = "A RAR File Decoded Past What A Size Limit Allows Ends The Walk";
    let after = text_holding(b"MEMBERBODY", "the stored file after it", 3);
    let (directory, compiled) = databases(
        "rar-decoded-past-the-room",
        "Test.After:CL_TYPE_RAR:*:^after\\.txt$:*:*:0:*:*:\n",
    );
    for (format, archive, limit) in archives_decoded_past_a_size_limit(&after) {
        let largest_file = LARGEST_FILE_BELOW_WHAT_IS_DECODED.to_string();
        let left_of_the_scan_size = (archive.len() + 100).to_string();
        let options = match limit {
            "file-size" => ["--max-file-size", largest_file.as_str()],
            _ => ["--max-scan-size", left_of_the_scan_size.as_str()],
        };
        assert!(
            archive.len() < LARGEST_FILE_BELOW_WHAT_IS_DECODED,
            "{REQUIREMENT}: {format}: the archive itself is within the file size limit"
        );
        let unlimited = objects(&directory, &compiled.image, &archive, &[]);
        let scanned = hashes(&members(&unlimited));
        assert!(
            scanned.len() == 2 && scanned[1] == sha256(&after),
            "{REQUIREMENT}: {format}: both files are scanned within no limit: {unlimited:?}"
        );

        let found = objects(&directory, &compiled.image, &archive, &options);

        assert!(
            members(&found).is_empty(),
            "{REQUIREMENT}: {format}: {found:?}"
        );
        assert!(
            !distinct(&found[0]).contains(&"Test.After.UNOFFICIAL".to_owned()),
            "{REQUIREMENT}: {format}: the file after it is not tested"
        );
        assert!(
            limits(&found[0]).contains(&limit.to_owned()),
            "{REQUIREMENT}: {format}: {:?}",
            limits(&found[0])
        );

        let mut unproved_options = options.to_vec();
        unproved_options.push("--unproved-extra-content");
        let unproved = objects(&directory, &compiled.image, &archive, &unproved_options);

        assert_eq!(
            hashes(&members(&unproved)),
            [sha256(&after)],
            "{REQUIREMENT}: {format}: the file after it is extra content: {unproved:?}"
        );
        assert!(
            !distinct(&unproved[0]).contains(&"Test.After.UNOFFICIAL".to_owned()),
            "{REQUIREMENT}: {format}: the file after it is still not tested"
        );
        assert!(
            limits(&unproved[0]).contains(&limit.to_owned()),
            "{REQUIREMENT}: {format}: {:?}",
            limits(&unproved[0])
        );
    }
}

fn archives_decoded_past_a_size_limit(after: &[u8]) -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let rar5_archive = rar5(&[
        rar5_filtered_block_past_its_declared_size(),
        Entry::file("after.txt", after),
    ]);
    let rar4_archive =
        |over: Entry| Archive::new(Format::Rar4, &[over, Entry::file("after.txt", after)]).bytes();
    vec![
        (
            "RAR 5, a filtered block crossing the declared size",
            rar5_archive.clone(),
            "file-size",
        ),
        (
            "RAR 5, past what is left of the scan size",
            rar5_archive,
            "scan-size",
        ),
        (
            "RAR 2.9, a filtered block crossing the declared size",
            rar4_archive(rar29_filtered_block_past_its_declared_size()),
            "file-size",
        ),
        (
            "RAR 2.0, a match past the declared size",
            rar4_archive(rar20_match_past_its_declared_size()),
            "file-size",
        ),
        (
            "RAR 1.5, a match past the declared size",
            rar4_archive(rar15_match_past_its_declared_size()),
            "file-size",
        ),
        (
            "RAR 1.4, a match past the declared size",
            rar14_match_past_its_declared_size(after),
            "file-size",
        ),
    ]
}

fn rar5_filtered_block_past_its_declared_size() -> Entry {
    let stored = noise_bytes(208);
    let mut tokens = vec![Token::Filter {
        start: 8,
        length: u32::try_from(200 + PAST_THE_ARCHIVE_MATCHES * PAST_THE_ARCHIVE_MATCH_LENGTH)
            .unwrap(),
        kind: FilterKind::Delta { channels: 1 },
    }];
    tokens.extend(literals(&stored));
    tokens.extend((0..PAST_THE_ARCHIVE_MATCHES).map(|_| Token::Match {
        length: PAST_THE_ARCHIVE_MATCH_LENGTH,
        distance: 1,
    }));
    let mut filtered = stored[8..].to_vec();
    filtered.extend(past_the_archive(stored[207]));
    let mut decoded = stored[..8].to_vec();
    decoded.extend(delta_of_one_channel(&filtered));
    Entry::file("over.bin", &decoded)
        .packed_as(compressed_blocks(&[Block::of(tokens)]))
        .declaring(10)
}

fn rar29_filtered_block_past_its_declared_size() -> Entry {
    let stored = noise_bytes(200);
    let mut tokens = rar3_compression::literals(b"leading8");
    tokens.push(rar3_compression::Token::Filter(
        rar3_compression::FilterRecord::new_program(
            rar3_compression::StandardFilter::Delta.program(),
            0,
            u32::try_from(200 + PAST_THE_ARCHIVE_MATCHES * PAST_THE_ARCHIVE_MATCH_LENGTH).unwrap(),
        )
        .with_registers(&[(0, 1)]),
    ));
    tokens.extend(rar3_compression::literals(&stored));
    tokens.extend(
        (0..PAST_THE_ARCHIVE_MATCHES).map(|_| rar3_compression::Token::Match {
            length: PAST_THE_ARCHIVE_MATCH_LENGTH,
            distance: 1,
        }),
    );
    tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
    let mut filtered = stored.clone();
    filtered.extend(past_the_archive(stored[199]));
    let mut decoded = b"leading8".to_vec();
    decoded.extend(delta_of_one_channel(&filtered));
    let mut stream = rar3_compression::Stream::new();
    stream.block(&rar3_compression::Block::of(tokens));
    Entry::file("over.bin", &decoded)
        .packed_as(stream.take_bytes())
        .declaring(10)
}

fn rar20_match_past_its_declared_size() -> Entry {
    let mut tokens: Vec<rar20_compression::Token> = b"fourteen bytes"
        .iter()
        .map(|byte| rar20_compression::Token::Literal(*byte))
        .collect();
    tokens.extend(
        (0..PAST_THE_ARCHIVE_MATCHES).map(|_| rar20_compression::Token::Match {
            length: u64::try_from(PAST_THE_ARCHIVE_MATCH_LENGTH).unwrap(),
            distance: 14,
        }),
    );
    let mut stream = rar20_compression::Stream::new();
    stream.block(&rar20_compression::Block::Lz(tokens));
    let decoded_length = 14 + PAST_THE_ARCHIVE_MATCHES * PAST_THE_ARCHIVE_MATCH_LENGTH;
    Entry::file(
        "over.txt",
        &b"fourteen bytes".repeat(decoded_length / 14 + 1)[..decoded_length],
    )
    .packed_as(stream.take_bytes())
    .of_rar4_version(20)
    .declaring(DECLARED_WITHIN_THE_LARGEST_FILE)
}

fn rar15_ops_past_their_declared_size() -> (Vec<rar15_compression::Op>, Vec<u8>) {
    let mut ops = rar15_compression::literals(b"fourteen bytes");
    ops.extend(
        (0..PAST_THE_ARCHIVE_MATCHES).map(|_| rar15_compression::Op::LongMatch {
            length: u32::try_from(PAST_THE_ARCHIVE_MATCH_LENGTH).unwrap(),
            distance: 14,
        }),
    );
    let decoded = rar15_compression::Writer::output_of(&ops, &[]);
    (ops, decoded)
}

fn rar15_match_past_its_declared_size() -> Entry {
    let (ops, decoded) = rar15_ops_past_their_declared_size();
    Entry::file("over.txt", &decoded)
        .packed_as(rar15_compression::Writer::new().entry(&ops))
        .of_rar4_version(15)
        .declaring(DECLARED_WITHIN_THE_LARGEST_FILE)
}

fn rar14_match_past_its_declared_size(after: &[u8]) -> Vec<u8> {
    let (ops, decoded) = rar15_ops_past_their_declared_size();
    rar14_archive::Archive14::new(&[
        rar14_archive::Entry14::stored("over.txt", &decoded)
            .packed_as(rar15_compression::Writer::new().entry(&ops))
            .declaring(u32::try_from(DECLARED_WITHIN_THE_LARGEST_FILE).unwrap()),
        rar14_archive::Entry14::stored("after.txt", after),
    ])
    .bytes()
}

const PAST_THE_ARCHIVE_MATCHES: usize = 20;
const PAST_THE_ARCHIVE_MATCH_LENGTH: usize = 100;
const LARGEST_FILE_BELOW_WHAT_IS_DECODED: usize = 1990;
const DECLARED_WITHIN_THE_LARGEST_FILE: u64 = 1964;

fn past_the_archive(repeated: u8) -> Vec<u8> {
    vec![repeated; PAST_THE_ARCHIVE_MATCHES * PAST_THE_ARCHIVE_MATCH_LENGTH]
}

fn noise_bytes(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        })
        .collect()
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
    let compressed_archive = rar_archive(
        Format::Rar5,
        &[Entry::file("file.txt", &file).packed_as(compressed(&file))],
    );
    for marker_at in [THE_LAST_MARKER_START_READ, THE_LAST_MARKER_START_READ + 1] {
        let mut searched = b"Rar!".to_vec();
        searched.resize(marker_at, b'.');
        searched.extend_from_slice(&compressed_archive);
        let found = objects(&directory, &compiled.image, &searched, &[]);
        assert_eq!(
            hashes(&members(&found)),
            [sha256(&file)],
            "{REQUIREMENT} a compressed file {marker_at}"
        );
    }

    files_past_the_last_marker_read_are_scanned_only_when_their_extraction_proves_them();
    a_marker_cut_short_is_named_by_where_it_was_found();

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

fn a_marker_cut_short_is_named_by_where_it_was_found() {
    const REQUIREMENT: &str = "A RAR Is Read From Its Marker";
    let (directory, compiled) = databases("rar-marker-cut-short", "");
    let kinds_naming_damage = |scanned: &[u8]| -> Vec<Value> {
        let native = debar_scan(&directory, &compiled.image, scanned, &[]);
        native["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["limit"] == "damaged-structure")
            .map(|finding| finding["kind"].clone())
            .collect()
    };
    let mut past_the_reference = b"Rar!".to_vec();
    past_the_reference.resize(THE_LAST_MARKER_START_READ + 1, b'.');
    past_the_reference.extend_from_slice(b"Rar!\x1a\x07\x01");

    assert_eq!(
        kinds_naming_damage(&past_the_reference),
        ["extra-not-scanned"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        kinds_naming_damage(b"Rar!\x1a\x07\x01"),
        ["not-scanned"],
        "{REQUIREMENT}"
    );
}

fn files_past_the_last_marker_read_are_scanned_only_when_their_extraction_proves_them() {
    const REQUIREMENT: &str = "A RAR Is Read From Its Marker";
    for format in Format::ALL {
        let mut searched = b"Rar!".to_vec();
        searched.resize(THE_LAST_MARKER_START_READ + 1, b'.');
        searched.extend(failing_its_crc(
            Archive::new(format, &files_to_prove(format)).bytes(),
        ));
        only_files_their_extraction_proves_are_scanned_unless_unproved(
            "rar-extraction-proof-late-marker",
            REQUIREMENT,
            format,
            &searched,
            FilesAre::OfTheObject,
        );
    }
}

fn a_compressed_file_inside_a_self_extractor_is_decoded_as_in_any_archive(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let (directory, compiled) = databases("rar-self-extractor-compressed", "");
    let archive = rar_archive(
        Format::Rar5,
        &[Entry::file("inside.txt", file).packed_as(compressed(file))],
    );
    let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    carrier.extend((0u8..=255).cycle().take(600));
    carrier.extend_from_slice(&archive);

    let found = objects(&directory, &compiled.image, &carrier, &[]);

    let inner = members(&found);
    assert_eq!(inner.len(), 1, "{REQUIREMENT} compressed");
    let files: Vec<&Value> = found
        .iter()
        .filter(|object| object["parent"] == inner[0]["id"])
        .collect();
    assert_eq!(hashes(&files), [sha256(file)], "{REQUIREMENT} compressed");
    assert_eq!(
        distinct(files[0]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT} compressed"
    );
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
    let rar5_sha256 = sha256(&rar5);
    let followed_by_other_archives = ["--unproved-extra-content"];

    let found_without = objects(
        &directory,
        &compiled.image,
        &without,
        &followed_by_other_archives,
    );
    let found_with = objects(
        &directory,
        &compiled.image,
        &with,
        &followed_by_other_archives,
    );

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
    a_compressed_file_inside_a_self_extractor_is_decoded_as_in_any_archive(&file);
    a_marker_in_a_program_that_opens_nothing_is_not_named();
    a_rar5_archive_takes_no_place_among_the_types_found_in_its_carrier();
    a_rar5_archive_not_ending_its_carrier_is_scanned_only_unproved(&file);
    a_rar14_self_extractor_s_archive_is_scanned_only_unproved(&file);
    a_rar5_archive_appended_to_a_zip_is_scanned(&file);
    a_rar4_archive_ending_a_zip_or_a_tar_is_scanned(&file);
    a_rar_archive_ending_a_partition_is_scanned_only_unproved(&file);
    a_rar5_archive_stored_in_a_file_of_its_carrier_is_scanned_once_as_that_file();
    let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    carrier.extend((0u8..=255).cycle().take(600));
    carrier.extend(failing_its_crc(
        Archive::new(Format::Rar5, &files_to_prove(Format::Rar5)).bytes(),
    ));
    only_files_their_extraction_proves_are_scanned_unless_unproved(
        "rar-extraction-proof-self-extractor",
        REQUIREMENT,
        Format::Rar5,
        &carrier,
        FilesAre::OfAnArchiveInsideIt,
    );
}

fn a_marker_in_a_program_that_opens_nothing_is_not_named() {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let (directory, compiled) = databases("rar-marker-that-opens-nothing", "");
    let program = [
        &b"MZ\x90\x00\x03\x00\x00\x00\x04\x00"[..],
        &(0u8..=255).cycle().take(600).collect::<Vec<u8>>(),
    ]
    .concat();
    for format in Format::ALL {
        let archive = rar_archive(format, &[Entry::file("a.txt", b"words of a file")]);
        let marker = if format == Format::Rar5 { 8 } else { 7 };
        let damaged = |at: usize| {
            let mut damaged = archive.clone();
            damaged[at] ^= 0x55;
            damaged
        };
        let main_header_lost = {
            let mut lost = archive.clone();
            lost[marker..marker + 7].fill(0xee);
            lost
        };
        let mut cases = vec![
            (archive[..marker].to_vec(), "clean"),
            (
                [&archive[..marker], &b" a table of a program, ".repeat(40)].concat(),
                "clean",
            ),
            (
                [&archive[..marker], &[0; 40], &archive[..marker], &[0; 900]].concat(),
                "clean",
            ),
            (main_header_lost, "incomplete"),
        ];
        cases.extend((marker..marker + 7).map(|at| (damaged(at), "incomplete")));
        for (behind, verdict) in cases {
            let contents = [&program[..], &behind].concat();
            let result = debar_scan(&directory, &compiled.image, &contents, &[]);
            assert_eq!(
                result["verdict"], verdict,
                "{REQUIREMENT} {format:?} {behind:?}: {result}"
            );
        }
    }
}

fn a_rar5_archive_not_ending_its_carrier_is_scanned_only_unproved(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let (directory, compiled) = databases("rar-self-extractor-unproved", "");
    let mut stub = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    stub.extend((0u8..=255).cycle().take(600));
    let ending_its_carrier = [
        stub.as_slice(),
        &Archive::new(Format::Rar5, &[Entry::file("inside.txt", file)]).bytes(),
    ]
    .concat();
    let unproved = objects(
        &directory,
        &compiled.image,
        &ending_its_carrier,
        &["--unproved-extra-content"],
    );
    assert!(
        limits(&unproved[0]).is_empty(),
        "{REQUIREMENT} ending its carrier"
    );
    let ended = Archive::new(Format::Rar5, &[Entry::file("inside.txt", file)]);
    let unended = ended.clone().without_an_end().bytes();
    let ended = ended.bytes();
    let followed = [
        stub.as_slice(),
        &ended,
        b"bytes of the carrier after its archive",
    ]
    .concat();
    let without_an_end = [stub.as_slice(), &unended].concat();
    for (carrier, archive, named) in [
        (followed, ended, "not-built"),
        (without_an_end, unended, "damaged-structure"),
    ] {
        let left_out = objects(&directory, &compiled.image, &carrier, &[]);
        assert!(members(&left_out).is_empty(), "{REQUIREMENT} {named}");
        let native = debar_scan(&directory, &compiled.image, &carrier, &[]);
        let kinds_naming: Vec<&Value> = native["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["limit"] == named)
            .map(|finding| &finding["kind"])
            .collect();
        assert_eq!(
            kinds_naming,
            ["extra-not-scanned"],
            "{REQUIREMENT} {named} {native}"
        );
        assert!(
            limits(&left_out[0]).contains(&named.to_owned()),
            "{REQUIREMENT} {named}"
        );
        assert!(
            left_out
                .iter()
                .all(|object| object["sha256"] != sha256(file).as_str()),
            "{REQUIREMENT} {named}"
        );

        let unproved = objects(
            &directory,
            &compiled.image,
            &carrier,
            &["--unproved-extra-content"],
        );
        assert!(
            limits(&unproved[0]).contains(&named.to_owned()),
            "{REQUIREMENT} {named} unproved"
        );
        let inner = members(&unproved);
        assert_eq!(hashes(&inner), [sha256(&archive)], "{REQUIREMENT} {named}");
        let files: Vec<&Value> = unproved
            .iter()
            .filter(|object| object["parent"] == inner[0]["id"])
            .collect();
        assert_eq!(hashes(&files), [sha256(file)], "{REQUIREMENT} {named}");
        assert_eq!(
            distinct(files[0]),
            ["Test.Inner.UNOFFICIAL"],
            "{REQUIREMENT} {named}"
        );
    }
    a_self_extractor_s_file_header_failing_its_checksum_is_not_scanned(
        &directory,
        &compiled.image,
        &stub,
        file,
    );
}

fn a_self_extractor_s_file_header_failing_its_checksum_is_not_scanned(
    directory: &Path,
    image: &Path,
    stub: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let mut failing_its_checksum =
        Archive::new(Format::Rar5, &[Entry::file("inside.txt", file)]).bytes();
    let file_header_at = rar5_first_file_header_at(&failing_its_checksum);
    failing_its_checksum[file_header_at] ^= 1;
    let carrier = [stub, &failing_its_checksum].concat();
    let left_out = objects(directory, image, &carrier, &[]);
    assert!(
        limits(&left_out[0]).contains(&"damaged-structure".to_owned()),
        "{REQUIREMENT} a file header failing its checksum"
    );
    assert!(
        members(&left_out).is_empty(),
        "{REQUIREMENT} a file header failing its checksum"
    );
    assert!(
        left_out
            .iter()
            .all(|object| object["sha256"] != sha256(file).as_str()),
        "{REQUIREMENT} a file header failing its checksum"
    );
}

fn rar14_self_extractor_stub(marked: bool) -> Vec<u8> {
    let mut stub = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    stub.resize(28, 0);
    stub.extend_from_slice(if marked { b"RSFX" } else { b"XXXX" });
    stub.extend((0u8..=255).cycle().take(600));
    stub
}

fn a_rar14_self_extractor_s_archive_is_scanned_only_unproved(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let (directory, compiled) = databases("rar14-self-extractor", "");
    let archive =
        rar14_archive::Archive14::new(&[rar14_archive::Entry14::stored("inside.txt", file)])
            .behind(&[])
            .bytes();
    let carrier = [rar14_self_extractor_stub(true).as_slice(), &archive].concat();

    let left_out = objects(&directory, &compiled.image, &carrier, &[]);
    assert!(members(&left_out).is_empty(), "{REQUIREMENT} RAR 1.4");
    assert!(
        limits(&left_out[0]).contains(&"not-built".to_owned()),
        "{REQUIREMENT} RAR 1.4 {left_out:?}"
    );
    let native = debar_scan(&directory, &compiled.image, &carrier, &[]);
    let kinds_naming: Vec<&Value> = native["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["limit"] == "not-built")
        .map(|finding| &finding["kind"])
        .collect();
    assert_eq!(
        kinds_naming,
        ["extra-not-scanned"],
        "{REQUIREMENT} RAR 1.4 {native}"
    );

    let unproved = objects(
        &directory,
        &compiled.image,
        &carrier,
        &["--unproved-extra-content"],
    );
    let inner = members(&unproved);
    assert_eq!(hashes(&inner), [sha256(&archive)], "{REQUIREMENT} RAR 1.4");
    assert_eq!(inner[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT} RAR 1.4");
    let files: Vec<&Value> = unproved
        .iter()
        .filter(|object| object["parent"] == inner[0]["id"])
        .collect();
    assert_eq!(hashes(&files), [sha256(file)], "{REQUIREMENT} RAR 1.4");
    assert_eq!(
        distinct(files[0]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT} RAR 1.4"
    );

    let unmarked = [rar14_self_extractor_stub(false).as_slice(), &archive].concat();
    let not_a_self_extractor = objects(
        &directory,
        &compiled.image,
        &unmarked,
        &["--unproved-extra-content"],
    );
    assert!(
        members(&not_a_self_extractor).is_empty(),
        "{REQUIREMENT} RAR 1.4 without RSFX"
    );
    assert!(
        limits(&not_a_self_extractor[0]).is_empty(),
        "{REQUIREMENT} RAR 1.4 without RSFX"
    );
}

const CARRIER_TYPES: &str = "\
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
";

fn a_rar5_archive_appended_to_a_zip_is_scanned(file: &[u8]) {
    let file_types = [FILE_TYPES, CARRIER_TYPES].concat();
    let (directory, compiled) =
        databases_holding("rar5-appended-to-a-zip", "", &[("types.ftm", &file_types)]);
    let zip = zip_archive(&[Member::stored(
        "member.txt",
        &text_holding(b"MEMBERBODY", "a member of the zip", 3),
    )]);
    let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", file)]);
    let appended = [zip.as_slice(), &rar5].concat();

    an_archive_ending_its_carrier_is_scanned_in_every_scan(
        &directory,
        &compiled.image,
        (&zip, "CL_TYPE_ZIP"),
        &rar5,
        file,
    );
    no_other_rar5_marker_in_such_a_carrier_names_a_limit(
        &directory,
        &compiled.image,
        &appended,
        &rar5,
        file,
    );
    a_member_rar_archive_never_takes_the_place_of_one_ending_its_carrier(
        &directory,
        &compiled.image,
        &rar5,
    );
}

fn an_archive_ending_its_carrier_is_scanned_in_every_scan(
    directory: &Path,
    image: &Path,
    (carrier, carrier_type): (&[u8], &str),
    archive: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let archive_sha256 = sha256(archive);
    let appended = [carrier, archive].concat();
    let found_without = objects(directory, image, carrier, &[]);
    for options in [&[][..], &["--unproved-extra-content"]] {
        let found = objects(directory, image, &appended, options);
        assert_eq!(
            found[0]["type"], carrier_type,
            "{REQUIREMENT} {carrier_type} {options:?}"
        );
        assert!(
            limits(&found[0]).is_empty(),
            "{REQUIREMENT} {carrier_type} {options:?} {:?}",
            limits(&found[0])
        );
        let inner: Vec<&Value> = members(&found)
            .into_iter()
            .filter(|member| member["sha256"] == archive_sha256.as_str())
            .collect();
        assert_eq!(inner.len(), 1, "{REQUIREMENT} {carrier_type} {options:?}");
        assert_eq!(
            inner[0]["type"], "CL_TYPE_RAR",
            "{REQUIREMENT} {carrier_type} {options:?}"
        );
        let files: Vec<&Value> = found
            .iter()
            .filter(|object| object["parent"] == inner[0]["id"])
            .collect();
        assert_eq!(
            hashes(&files),
            [sha256(file)],
            "{REQUIREMENT} {carrier_type} {options:?}"
        );
        assert_eq!(
            distinct(files[0]),
            ["Test.Inner.UNOFFICIAL"],
            "{REQUIREMENT} {carrier_type} {options:?}"
        );
        assert_eq!(
            outside_the_archive_at(&found, &archive_sha256),
            outside_the_archive_at(&found_without, &archive_sha256),
            "{REQUIREMENT} {carrier_type} {options:?}"
        );
    }
    let native = debar_scan(directory, image, &appended, &[]);
    assert!(
        native["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| finding["limit"].is_null()),
        "{REQUIREMENT} {carrier_type} {native}"
    );
    assert!(
        native["detections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|detection| detection["name"] == "Test.Inner.UNOFFICIAL"),
        "{REQUIREMENT} {carrier_type} {native}"
    );
}

fn a_rar4_archive_ending_a_zip_or_a_tar_is_scanned(file: &[u8]) {
    let file_types = [FILE_TYPES, CARRIER_TYPES].concat();
    let (directory, compiled) =
        databases_holding("rar4-appended-to-a-zip", "", &[("types.ftm", &file_types)]);
    let rar4 = rar_archive(Format::Rar4, &[Entry::file("inside.txt", file)]);
    let zip = zip_archive(&[Member::stored(
        "member.txt",
        &text_holding(b"MEMBERBODY", "a member of the zip", 3),
    )]);
    let tar = tar_archive(&[TarEntry::file(
        "member.txt",
        &text_holding(b"MEMBERBODY", "a member of the tar", 3),
    )]);
    for (carrier, carrier_type) in [(zip, "CL_TYPE_ZIP"), (tar, "CL_TYPE_POSIX_TAR")] {
        an_archive_ending_its_carrier_is_scanned_in_every_scan(
            &directory,
            &compiled.image,
            (&carrier, carrier_type),
            &rar4,
            file,
        );
        let appended = [carrier.as_slice(), &rar4].concat();
        a_rar4_archive_not_proved_to_end_its_carrier_is_not_found(
            &directory,
            &compiled.image,
            (&carrier, carrier_type == "CL_TYPE_ZIP"),
            &appended,
            file,
        );
    }
    no_rar4_marker_but_one_ending_its_carrier_is_named(&directory, &compiled.image, &rar4, file);
    a_member_rar_archive_never_takes_the_place_of_one_ending_its_carrier(
        &directory,
        &compiled.image,
        &rar4,
    );
}

const PARTITION_TYPES: &str = "\
0:0:504152544954494f4e:PARTITION:CL_TYPE_ANY:CL_TYPE_PART_ANY
";

fn a_rar_archive_ending_a_partition_is_scanned_only_unproved(file: &[u8]) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let file_types = [FILE_TYPES, PARTITION_TYPES].concat();
    let (directory, compiled) = databases_holding(
        "rar-appended-to-a-partition",
        "",
        &[("types.ftm", &file_types)],
    );
    let mut partition = b"PARTITION".to_vec();
    partition.extend((0u8..=255).cycle().take(600));
    for format in [Format::Rar5, Format::Rar4] {
        let archive = rar_archive(format, &[Entry::file("inside.txt", file)]);
        let appended = [partition.as_slice(), &archive].concat();

        let left_out = objects(&directory, &compiled.image, &appended, &[]);
        assert_eq!(
            left_out[0]["type"], "CL_TYPE_PART_ANY",
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            limits(&left_out[0]).contains(&"not-built".to_owned()),
            "{REQUIREMENT} {format:?}"
        );
        assert!(
            left_out
                .iter()
                .all(|object| object["sha256"] != sha256(&archive).as_str()
                    && object["sha256"] != sha256(file).as_str()),
            "{REQUIREMENT} {format:?}"
        );
        let native = debar_scan(&directory, &compiled.image, &appended, &[]);
        assert!(
            native["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["kind"] == "extra-not-scanned"
                    && finding["limit"] == "not-built"),
            "{REQUIREMENT} {format:?} {native}"
        );

        let unproved = objects(
            &directory,
            &compiled.image,
            &appended,
            &["--unproved-extra-content"],
        );
        let inner: Vec<&Value> = members(&unproved)
            .into_iter()
            .filter(|member| member["sha256"] == sha256(&archive).as_str())
            .collect();
        assert_eq!(inner.len(), 1, "{REQUIREMENT} {format:?} unproved");
        let files: Vec<&Value> = unproved
            .iter()
            .filter(|object| object["parent"] == inner[0]["id"])
            .collect();
        assert_eq!(
            hashes(&files),
            [sha256(file)],
            "{REQUIREMENT} {format:?} unproved"
        );
    }
}

fn no_rar4_marker_but_one_ending_its_carrier_is_named(
    directory: &Path,
    image: &Path,
    rar4: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    a_rar4_archive_ending_a_tar_member_is_found_only_by_that_member(directory, image, rar4, file);
    rar4_markers_in_a_searched_file_hold_no_place_among_its_extra_files(directory, image, file);
    let held_in_a_zip = zip_archive(&[Member::stored("inner.rar", rar4)]);
    for options in [&[][..], &["--unproved-extra-content"]] {
        let found = objects(directory, image, &held_in_a_zip, options);
        assert!(
            limits(&found[0]).is_empty(),
            "{REQUIREMENT} held {options:?}"
        );
    }
}

fn a_rar4_archive_ending_a_tar_member_is_found_only_by_that_member(
    directory: &Path,
    image: &Path,
    rar4: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let leading = TAR_BLOCK * 4 - rar4.len() % TAR_BLOCK;
    let mut member: Vec<u8> = (0u8..=255).cycle().take(leading).collect();
    member.extend_from_slice(rar4);
    let tar_without_end_blocks = TarEntry::file("member.bin", &member).record();
    assert_eq!(tar_without_end_blocks.len() % TAR_BLOCK, 0);
    assert!(tar_without_end_blocks.ends_with(rar4));
    for options in [&[][..], &["--unproved-extra-content"]] {
        let found = objects(directory, image, &tar_without_end_blocks, options);
        assert!(
            limits(&found[0]).is_empty(),
            "{REQUIREMENT} a tar member {options:?} {:?}",
            limits(&found[0])
        );
        assert_eq!(
            found
                .iter()
                .filter(|object| object["sha256"] == sha256(file).as_str())
                .count(),
            1,
            "{REQUIREMENT} a tar member {options:?}"
        );
    }
}

fn rar4_markers_in_a_searched_file_hold_no_place_among_its_extra_files(
    directory: &Path,
    image: &Path,
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    for _ in 0..5 {
        carrier.extend((0u8..=255).cycle().take(300));
        carrier.extend_from_slice(b"Rar!\x1a\x07\x00");
    }
    carrier.extend((0u8..=255).cycle().take(300));
    carrier.extend(rar_archive(
        Format::Rar5,
        &[Entry::file("inside.txt", file)],
    ));
    let native = debar_scan(
        directory,
        image,
        &carrier,
        &["--limits.extra-content-objects=3"],
    );
    assert!(
        native["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| finding["limit"] != "extra-content-objects"),
        "{REQUIREMENT} {native}"
    );
    assert_eq!(
        native["detections"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|detection| detection["name"] == "Test.Inner.UNOFFICIAL")
            .count(),
        1,
        "{REQUIREMENT} {native}"
    );
}

fn rar4_end_block_holding_a_whole_end_block() -> Vec<u8> {
    let low_crc = |header: &[u8]| {
        let mut crc = flate2::Crc::new();
        crc.update(header);
        u16::try_from(crc.sum() & 0xffff).unwrap().to_le_bytes()
    };
    let inner_header = [0x7b, 0x00, 0x40, 0x07, 0x00];
    let mut inner = low_crc(&inner_header).to_vec();
    inner.extend_from_slice(&inner_header);
    let mut outer_header = vec![0x7b, 0x00, 0x40];
    outer_header.extend(u16::try_from(7 + 7 + inner.len()).unwrap().to_le_bytes());
    outer_header.extend_from_slice(&[0; 7]);
    outer_header.extend_from_slice(&inner);
    let mut outer = low_crc(&outer_header).to_vec();
    outer.extend(outer_header);
    outer
}

fn a_rar4_archive_not_proved_to_end_its_carrier_is_not_found(
    directory: &Path,
    image: &Path,
    (carrier, tells_its_end): (&[u8], bool),
    appended: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let without_an_end = Archive::new(Format::Rar4, &[Entry::file("inside.txt", file)])
        .without_an_end()
        .bytes();
    let followed = [appended, b"bytes after the archive"].concat();
    let ended_by_a_long_end_block_holding_another = [
        carrier,
        &without_an_end,
        &rar4_end_block_holding_a_whole_end_block(),
    ]
    .concat();
    let mut with_a_damaged_main_header = appended.to_vec();
    with_a_damaged_main_header[carrier.len() + RAR4_MARKER_LENGTH] ^= 1;
    let mut with_a_damaged_file_header = appended.to_vec();
    with_a_damaged_file_header
        [carrier.len() + rar4_first_file_header_at(&appended[carrier.len()..])] ^= 1;
    for (unfound, what) in [
        ([carrier, &without_an_end].concat(), "without an end block"),
        (
            ended_by_a_long_end_block_holding_another,
            "an end block holding another",
        ),
        (followed, "followed"),
        (with_a_damaged_main_header, "a damaged main header"),
        (
            with_a_damaged_file_header,
            "a file header failing its checksum",
        ),
    ] {
        for options in [&[][..], &["--unproved-extra-content"]] {
            let found = objects(directory, image, &unfound, options);
            let is_found = found
                .iter()
                .any(|object| object["sha256"] == sha256(file).as_str());
            assert_eq!(
                is_found,
                tells_its_end && !options.is_empty(),
                "{REQUIREMENT} {what} {options:?}"
            );
            assert!(
                is_found || limits(&found[0]).is_empty(),
                "{REQUIREMENT} {what} {options:?}"
            );
        }
    }
}

fn rar4_first_file_header_at(archive: &[u8]) -> usize {
    let main_at = RAR4_MARKER_LENGTH;
    main_at
        + usize::from(u16::from_le_bytes([
            archive[main_at + 5],
            archive[main_at + 6],
        ]))
}

fn rar5_first_file_header_at(archive: &[u8]) -> usize {
    const CRC_LENGTH: usize = 4;
    let size_at = RAR5_MARKER_LENGTH + CRC_LENGTH;
    let mut size = 0;
    let mut size_length = 0;
    for (place, byte) in archive[size_at..].iter().enumerate() {
        size |= usize::from(byte & 0x7f) << (7 * place);
        if byte & 0x80 == 0 {
            size_length = place + 1;
            break;
        }
    }
    size_at + size_length + size
}

fn a_member_rar_archive_never_takes_the_place_of_one_ending_its_carrier(
    directory: &Path,
    image: &Path,
    archive: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let other = text_holding(b"", "another member", 4);
    let carriers = [
        (
            zip_archive(&[Member::stored("member.rar", archive)]),
            zip_archive(&[Member::stored("other.txt", &other)]),
            "zip",
        ),
        (
            tar_archive(&[TarEntry::file("member.rar", archive)]),
            tar_archive(&[TarEntry::file("other.txt", &other)]),
            "tar",
        ),
    ];
    let limits_named = |carrier: &[u8], setting: &str| -> Vec<Value> {
        let appended = [carrier, archive].concat();
        let native = debar_scan(directory, image, &appended, &[setting]);
        native["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| !finding["limit"].is_null())
            .map(|finding| finding["limit"].clone())
            .collect()
    };
    for (holding_a_member, holding_none, what) in carriers {
        let mut named_by_setting = Vec::new();
        for most_extra_files in 1..=6 {
            let setting = format!("--limits.extra-content-objects={most_extra_files}");
            let named = limits_named(&holding_a_member, &setting);
            assert_eq!(
                named,
                limits_named(&holding_none, &setting),
                "{REQUIREMENT} {what} {setting}"
            );
            named_by_setting.push(named);
        }
        let mut named_first = named_by_setting.first().unwrap().clone();
        named_first.dedup();
        assert_eq!(
            named_first,
            ["extra-content-objects"],
            "{REQUIREMENT} {what}"
        );
        assert!(
            named_by_setting.last().unwrap().is_empty(),
            "{REQUIREMENT} {what} {named_by_setting:?}"
        );
    }
}

fn no_other_rar5_marker_in_such_a_carrier_names_a_limit(
    directory: &Path,
    image: &Path,
    appended: &[u8],
    rar5: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let followed = [appended, b"bytes of the zip after its archive"].concat();
    let zip_length = appended.len() - rar5.len();
    let without_a_marker = [&appended[..zip_length], &rar5[RAR5_MARKER_LENGTH..]].concat();
    let mut with_a_damaged_main_header = appended.to_vec();
    with_a_damaged_main_header[zip_length + RAR5_MARKER_LENGTH] ^= 1;
    let mut with_a_damaged_file_header = appended.to_vec();
    with_a_damaged_file_header[zip_length + rar5_first_file_header_at(rar5)] ^= 1;
    for (carrier, named, what) in [
        (&followed, &[][..], "followed"),
        (
            &with_a_damaged_main_header,
            &["damaged-structure"],
            "an end block after a damaged main header",
        ),
        (
            &with_a_damaged_file_header,
            &["damaged-structure"],
            "an end block after a file header failing its checksum",
        ),
    ] {
        for (options, held, named) in [
            (&[][..], 0, &[][..]),
            (&["--unproved-extra-content"], 1, named),
        ] {
            let found = objects(directory, image, carrier, options);
            assert_eq!(limits(&found[0]), named, "{REQUIREMENT} {what} {options:?}");
            assert_eq!(
                found
                    .iter()
                    .filter(|object| object["sha256"] == sha256(file).as_str())
                    .count(),
                held,
                "{REQUIREMENT} {what} {options:?}"
            );
        }
    }
    let held_in_a_zip = zip_archive(&[Member::stored("inner.rar", rar5)]);
    let held_too_many = zip_archive(&[
        Member::stored("first.rar", rar5),
        Member::stored("second.rar", rar5),
        Member::stored("third.rar", rar5),
    ]);
    let held_in_a_tar = tar_archive(&[
        TarEntry::file("first.rar", rar5),
        TarEntry::file("second.rar", rar5),
        TarEntry::file("third.rar", rar5),
    ]);
    for (carrier, held, what) in [
        (&without_a_marker, 0, "an end block without a marker"),
        (&held_in_a_zip, 1, "held"),
        (&held_too_many, 3, "held past extra-files"),
        (&held_in_a_tar, 3, "held in a tar"),
    ] {
        for options in [&[][..], &["--unproved-extra-content"]] {
            let found = objects(directory, image, carrier, options);
            assert!(
                limits(&found[0]).is_empty(),
                "{REQUIREMENT} {what} {options:?} {:?}",
                limits(&found[0])
            );
            assert_eq!(
                found
                    .iter()
                    .filter(|object| object["sha256"] == sha256(file).as_str())
                    .count(),
                held,
                "{REQUIREMENT} {what} {options:?}"
            );
        }
        for setting in [
            "--limits.extra-content-objects=0",
            "--limits.extra-content-objects=2",
            "--limits.extra-content-work=0ms",
        ] {
            let native = debar_scan(directory, image, carrier, &[setting]);
            assert_ne!(
                native["verdict"], "incomplete",
                "{REQUIREMENT} {what} {setting}"
            );
            assert!(
                native["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|finding| finding["limit"].is_null()),
                "{REQUIREMENT} {what} {setting} {native}"
            );
        }
    }
}

const CONTAINERS_SEARCHED_FOR_TYPES: &str = "\
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:32769:4344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
";
const DISC_DESCRIPTOR_AT: usize = 32_768;
const DISC_SECTOR: usize = 2_048;
const RAR5_IN_A_RAR4_FILE_AT: usize = 4_096;
const HELD_BY_DEFAULT: &str = "16MiB";
const NO_PRODUCED_BYTES_HELD: &str = "--memory.produced-bytes=0B";
const FILES_WHOSE_RECORDS_FILL_THE_ROOM: u32 = 60_000;
const TAR_BLOCK: usize = 512;
const LARGEST_OBJECT_LEFT_UNSCANNED: usize = 5;

type Container = fn(&[(&str, &[u8])]) -> Vec<u8>;

fn pdf_with_a_stream_of(data: &[u8]) -> Vec<u8> {
    pdf_with_a_stream_filtered_by("", data)
}

fn pdf_with_a_stream_filtered_by(filter: &str, data: &[u8]) -> Vec<u8> {
    pdf_with_a_stream_ended_by(filter, data, b"\nendstream")
}

fn pdf_with_a_stream_ended_by(filter: &str, data: &[u8], end: &[u8]) -> Vec<u8> {
    let mut document = b"%PDF-1.4\n1 0 obj\n".to_vec();
    document
        .extend_from_slice(format!("<< {filter}/Length {} >>\nstream\n", data.len()).as_bytes());
    document.extend_from_slice(data);
    document.extend_from_slice(end);
    document.extend_from_slice(b"\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

const SEVEN_ZIP_AND_CAB: [(&str, Container); 2] =
    [("7z", stored_in_a_7z), ("cab", stored_in_a_cab)];

fn stored_in_a_7z(members: &[(&str, &[u8])]) -> Vec<u8> {
    stored_in_a_7z_before(members, &[])
}

fn stored_in_a_7z_before(members: &[(&str, &[u8])], unlisted: &[u8]) -> Vec<u8> {
    use acceptance::seven_zip_archive::{
        Archive as SevenZip, Entry as SevenZipEntry, Folder as SevenZipFolder, Method,
        seven_zip_archive,
    };
    let entries = members
        .iter()
        .map(|(name, contents)| SevenZipEntry::file(name, contents, 0))
        .collect();
    let mut archive = SevenZip::new(&[SevenZipFolder::of(Method::Copy)], entries);
    if !unlisted.is_empty() {
        archive = archive.with_unlisted_bytes_after(0, unlisted);
    }
    seven_zip_archive(&archive).unwrap().bytes
}

fn stored_in_a_cab(members: &[(&str, &[u8])]) -> Vec<u8> {
    use acceptance::cabinet::{Compression, File, Folder, cabinet};
    let files = members
        .iter()
        .map(|(name, contents)| File::new(name, contents))
        .collect();
    cabinet(&[Folder::of(Compression::Stored, files)]).unwrap()
}

fn stored_in_a_tar_without_its_end(members: &[(&str, &[u8])]) -> Vec<u8> {
    members
        .iter()
        .flat_map(|(name, contents)| TarEntry::file(name, contents).record())
        .collect()
}

fn rar5_of_whole_tar_blocks(file: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (0..2 * TAR_BLOCK)
        .map(|padding| {
            let mut padded = file.to_vec();
            padded.resize(file.len() + padding, b'.');
            let archive = rar_archive(Format::Rar5, &[Entry::file("inside.txt", &padded)]);
            (archive, padded)
        })
        .find(|(archive, _)| archive.len() % TAR_BLOCK == 0)
        .unwrap()
}

fn rar4_file_retyped_as_a_disc_holding(rar5: &[u8]) -> Vec<u8> {
    let mut file = rar_archive(
        Format::Rar4,
        &[Entry::file(
            "first.txt",
            &text_holding(b"", "a rar 4 file", 2),
        )],
    );
    file.resize(RAR5_IN_A_RAR4_FILE_AT, 0);
    file.extend_from_slice(rar5);
    file.resize(DISC_DESCRIPTOR_AT, 0);
    for descriptor in [1u8, 0xff] {
        let mut sector = vec![descriptor];
        sector.extend_from_slice(b"CD001\x01");
        sector.resize(DISC_SECTOR, 0);
        file.extend(sector);
    }
    file
}

fn zlib_at(level: flate2::Compression, data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), level);
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn files_scanned(found: &[Value], file: &[u8]) -> usize {
    found
        .iter()
        .filter(|object| object["sha256"] == sha256(file).as_str())
        .count()
}

fn limits_named(native: &Value) -> Vec<String> {
    native["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["limit"].as_str().map(str::to_owned))
        .collect()
}

fn pdfs_whose_streams_carry_the_archive(
    small: &[u8],
    other: &[u8],
) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", small)]);
    [
        (
            "pdf with the archive as an uncompressed stream",
            pdf_with_a_stream_of(&rar5),
        ),
        (
            "pdf with the archive partway into an uncompressed stream it ends",
            pdf_with_a_stream_ended_by("", &[other, &rar5].concat(), b"endstream"),
        ),
        (
            "pdf with the archive as a compressed stream",
            pdf_with_a_stream_filtered_by(
                "/Filter /FlateDecode ",
                &zlib_at(flate2::Compression::default(), &rar5),
            ),
        ),
    ]
    .into_iter()
    .map(|(what, carrier)| (what.to_owned(), carrier, small.to_vec()))
    .collect()
}

fn it_is_scanned_alike_with_no_produced_bytes_held(
    directory: &Path,
    image: &Path,
    what: &str,
    native: &Value,
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let input = directory.join("input");
    let seen = |held| seen_by_signatures(image, &input, held).unwrap();
    let difference = first_difference(&seen(HELD_BY_DEFAULT), &seen(NONE_HELD));
    assert_eq!(difference, None, "{REQUIREMENT} {what}");
    let none_held = debar_scan(
        directory,
        image,
        &std::fs::read(&input).unwrap(),
        &[NO_PRODUCED_BYTES_HELD],
    );
    for told in ["verdict", "detections", "findings"] {
        assert_eq!(
            none_held[told], native[told],
            "{REQUIREMENT} {what} {none_held}"
        );
    }
}

fn it_is_named_where_the_records_of_the_files_overfill_their_room(
    directory: &Path,
    image: &Path,
    small: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", small)]);
    let contents: Vec<String> = (0..FILES_WHOSE_RECORDS_FILL_THE_ROOM)
        .map(|file| format!("the words of file {file}"))
        .collect();
    let mut members: Vec<(&str, &[u8])> = contents
        .iter()
        .map(|file| ("other.txt", file.as_bytes()))
        .collect();
    members.push(("member.rar", &rar5));
    let records_past_their_room = debar_scan(
        directory,
        image,
        &SEVEN_ZIP_AND_CAB[0].1(&members),
        &[
            NO_PRODUCED_BYTES_HELD,
            "--limits.objects=100000",
            "--limits.scan-work=300s",
        ],
    );
    assert_eq!(
        records_past_their_room["verdict"], "detected",
        "{REQUIREMENT} {records_past_their_room}"
    );
    assert!(
        limits_named(&records_past_their_room).contains(&"not-built".to_owned()),
        "{REQUIREMENT} {records_past_their_room}"
    );
}

fn a_rar5_archive_stored_in_a_file_of_its_carrier_is_scanned_once_as_that_file() {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let file_types = [FILE_TYPES, CONTAINERS_SEARCHED_FOR_TYPES, CARRIER_TYPES].concat();
    let (directory, compiled) =
        databases_holding("rar5-stored-in-a-file", "", &[("types.ftm", &file_types)]);
    let small = text_holding(b"INNERBODYTEXT", "a file of a stored rar 5 member", 5);
    let large = text_holding(b"INNERBODYTEXT", "a file over one cab data block", 1200);
    let other = text_holding(b"", "another member", 4);
    let mut carriers: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    for (container, build) in SEVEN_ZIP_AND_CAB {
        for (size, file) in [("small", &small), ("large", &large)] {
            let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", file)]);
            for (place, members) in [
                ("alone", vec![("member.rar", rar5.as_slice())]),
                (
                    "first",
                    vec![("member.rar", rar5.as_slice()), ("other.txt", &other)],
                ),
                (
                    "last",
                    vec![("other.txt", other.as_slice()), ("member.rar", &rar5)],
                ),
            ] {
                carriers.push((
                    format!("{container} {size} {place}"),
                    build(&members),
                    file.clone(),
                ));
            }
        }
    }
    let (rar5, padded) = rar5_of_whole_tar_blocks(&small);
    let tar = stored_in_a_tar_without_its_end(&[("other.txt", &other), ("member.rar", &rar5)]);
    assert!(tar.ends_with(&rar5), "{REQUIREMENT}");
    carriers.push(("tar ended by its member".to_owned(), tar, padded));
    carriers.extend(pdfs_whose_streams_carry_the_archive(&small, &other));

    for (what, carrier, file) in &carriers {
        for options in [&[][..], &["--unproved-extra-content"]] {
            let found = objects(&directory, &compiled.image, carrier, options);
            assert!(
                found.iter().all(|object| limits(object).is_empty()),
                "{REQUIREMENT} {what} {options:?} {found:?}"
            );
            assert_eq!(
                files_scanned(&found, file),
                1,
                "{REQUIREMENT} {what} {options:?} {found:?}"
            );
            assert!(
                every_detection(&found).contains(&"Test.Inner.UNOFFICIAL".to_owned()),
                "{REQUIREMENT} {what} {options:?}"
            );
        }
        let native = debar_scan(&directory, &compiled.image, carrier, &[]);
        assert_ne!(
            native["verdict"], "incomplete",
            "{REQUIREMENT} {what} {native}"
        );
        assert!(
            limits_named(&native).is_empty(),
            "{REQUIREMENT} {what} {native}"
        );
        it_is_scanned_alike_with_no_produced_bytes_held(&directory, &compiled.image, what, &native);
    }
    it_is_named_where_the_records_of_the_files_overfill_their_room(
        &directory,
        &compiled.image,
        &small,
    );
    a_rar5_archive_outside_the_files_of_a_7z_or_cab_is_still_found(
        &directory,
        &compiled.image,
        &small,
    );
}

fn pdfs_naming_the_archive(
    directory: &Path,
    image: &Path,
    file: &[u8],
    rar5: &[u8],
    other: &[u8],
    after: &[u8],
) -> Vec<(String, Vec<u8>)> {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let mut named = Vec::new();
    let stored_by_deflate = zlib_at(flate2::Compression::none(), rar5);
    assert!(
        stored_by_deflate
            .windows(rar5.len())
            .any(|window| window == rar5),
        "{REQUIREMENT}"
    );
    let decoded_from_its_stream =
        pdf_with_a_stream_filtered_by("/Filter /FlateDecode ", &stored_by_deflate);
    let native = debar_scan(directory, image, &decoded_from_its_stream, &[]);
    assert_eq!(
        limits_named(&native),
        ["not-built"],
        "{REQUIREMENT} a decoded stream carries no bytes of its pdf unchanged {native}"
    );
    let found = objects(directory, image, &decoded_from_its_stream, &[]);
    assert_eq!(
        files_scanned(&found, file),
        1,
        "{REQUIREMENT} a decoded stream is scanned on its own"
    );
    named.push((
        "pdf with the archive partway into a stream its end of line follows".to_owned(),
        pdf_with_a_stream_of(&[other, rar5].concat()),
    ));
    named.push((
        "pdf followed by an appended archive".to_owned(),
        [pdf_with_a_stream_of(other).as_slice(), rar5, after].concat(),
    ));
    named
}

fn a_rar5_archive_outside_the_files_of_a_7z_or_cab_is_still_found(
    directory: &Path,
    image: &Path,
    file: &[u8],
) {
    const REQUIREMENT: &str = "A RAR Archive Inside Another File Is Scanned From Its Marker";
    let rar5 = rar_archive(Format::Rar5, &[Entry::file("inside.txt", file)]);
    let other = text_holding(b"", "another member", 4);
    let after = b"bytes of the carrier after its archive";
    let mut named = Vec::new();
    for (container, build) in SEVEN_ZIP_AND_CAB {
        let carrier = build(&[("other.txt", other.as_slice())]);
        named.push((
            format!("{container} followed by an appended archive"),
            [carrier.as_slice(), &rar5, after].concat(),
        ));
        let ended = [carrier.as_slice(), &rar5].concat();
        let found = objects(directory, image, &ended, &[]);
        assert!(
            limits(&found[0]).is_empty(),
            "{REQUIREMENT} {container} ended"
        );
        assert_eq!(
            files_scanned(&found, file),
            1,
            "{REQUIREMENT} {container} ended"
        );
    }
    named.extend(pdfs_naming_the_archive(
        directory, image, file, &rar5, &other, after,
    ));
    let split_in_its_marker = 6;
    let tail = text_holding(b"", "a file after the archive", 2);
    for (container, build) in SEVEN_ZIP_AND_CAB {
        let first = [other.as_slice(), &rar5[..split_in_its_marker]].concat();
        named.push((
            format!("{container} with the archive across two files"),
            build(&[
                ("first.bin", first.as_slice()),
                ("second.bin", &rar5[split_in_its_marker..]),
                ("third.txt", &tail),
            ]),
        ));
    }
    named.push((
        "7z with the archive starting in a file too small to scan".to_owned(),
        stored_in_a_7z(&[
            ("tiny.bin", &rar5[..LARGEST_OBJECT_LEFT_UNSCANNED]),
            ("rest.bin", &rar5[LARGEST_OBJECT_LEFT_UNSCANNED..]),
        ]),
    ));
    let page = [b"<html><body>".as_slice(), &rar5, b"</body></html>"].concat();
    named.push((
        "7z with the archive inside a stored page".to_owned(),
        stored_in_a_7z(&[("page.html", page.as_slice())]),
    ));
    let retyped = rar4_file_retyped_as_a_disc_holding(&rar5);
    for (container, build) in SEVEN_ZIP_AND_CAB {
        named.push((
            format!("{container} {RETYPED_AFTER_ITS_SEARCH}"),
            build(&[("retyped.bin", retyped.as_slice())]),
        ));
    }
    named.push((
        "7z with the archive in bytes no file covers".to_owned(),
        stored_in_a_7z_before(
            &[("other.txt", other.as_slice())],
            &[rar5.as_slice(), after].concat(),
        ),
    ));
    for (what, carrier) in named {
        let native = debar_scan(directory, image, &carrier, &[]);
        assert_eq!(
            limits_named(&native),
            ["not-built"],
            "{REQUIREMENT} {what} {native}"
        );
        let found = objects(directory, image, &carrier, &[]);
        assert_eq!(files_scanned(&found, file), 0, "{REQUIREMENT} {what}");
        let unproved = objects(directory, image, &carrier, &["--unproved-extra-content"]);
        let stands_behind_the_end_of_a_file_too = what.ends_with(RETYPED_AFTER_ITS_SEARCH);
        assert_eq!(
            files_scanned(&unproved, file),
            1 + usize::from(stands_behind_the_end_of_a_file_too),
            "{REQUIREMENT} {what}"
        );
    }
}

const RETYPED_AFTER_ITS_SEARCH: &str = "with the archive in a file retyped after its search";
const BYTES_IN_USE: &str = "bytes-in-use not-accounted-for";
const NOT_HANDED_ON: &str = "content-found-and-not-handed-on not-accounted-for";

fn everything_named(native: &Value) -> Vec<String> {
    native["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            finding["limit"].as_str().map_or_else(
                || {
                    format!(
                        "{} {}",
                        finding["what"].as_str().unwrap(),
                        finding["cause"].as_str().unwrap()
                    )
                },
                str::to_owned,
            )
        })
        .collect()
}

fn with_the_data_of(entry: &Entry, kind: EntryKind) -> Entry {
    Entry {
        kind,
        host: Host::Unix,
        ..entry.clone()
    }
}

struct ArchivesOfOneMethod {
    intact: Vec<(String, Vec<u8>)>,
    holding_more: Vec<(String, Vec<u8>, &'static str)>,
}

fn archives_of(packed_by: PackedBy, files: &[&[u8]]) -> ArchivesOfOneMethod {
    let whole = packed_by.archive(files);
    let changed = |change: &dyn Fn(&mut Archive)| {
        let mut archive = whole.clone();
        change(&mut archive);
        archive.bytes()
    };
    let end = whole.bytes().len();
    let mut after_the_end = whole.bytes();
    after_the_end.extend_from_slice(&whole.bytes()[whole.entry_offsets()[1]..end]);
    let mut empty = Entry::file("empty.txt", b"");
    if !packed_by.is_stored() {
        empty = empty.packed_as(Vec::new()).solid();
    }
    let intact = vec![
        ("whole".to_owned(), whole.bytes()),
        (
            "a volume of whole files".to_owned(),
            whole.clone().marked_as_a_volume().bytes(),
        ),
        ("a file after its end block".to_owned(), after_the_end),
        (
            "an empty file".to_owned(),
            changed(&|archive| archive.entries.push(empty.clone())),
        ),
        (
            "a comment".to_owned(),
            whole
                .clone()
                .with_comment(b"a comment\0and words after it")
                .bytes(),
        ),
    ];
    let short = files[1][..files[1].len() / 2].to_vec();
    let packed = |entry: &Entry| entry.packed.clone().unwrap_or_else(|| entry.data.clone());
    let understated = changed(&|archive| {
        let entry = &mut archive.entries[1];
        entry.packed = Some(packed(entry));
        entry.data.clone_from(&short);
    });
    let mut named = vec![
        (
            "a directory's data".to_owned(),
            changed(&|archive| {
                archive.entries[1] = with_the_data_of(&archive.entries[1], EntryKind::Directory);
            }),
            BYTES_IN_USE,
        ),
        (
            "a link's data".to_owned(),
            changed(&|archive| {
                archive.entries[1] = with_the_data_of(&archive.entries[1], EntryKind::SymbolicLink);
            }),
            BYTES_IN_USE,
        ),
        (
            "a quick-open record of something else".to_owned(),
            changed(&|archive| archive.entries.push(Entry::service("QO", files[1]))),
            BYTES_IN_USE,
        ),
        (
            "a recovery record of something else".to_owned(),
            changed(&|archive| archive.entries.push(Entry::service("RR", files[1]))),
            BYTES_IN_USE,
        ),
        (
            "a file declaring more than it holds".to_owned(),
            changed(&|archive| {
                archive.entries[1].declared_size =
                    Some(u64::try_from(files[1].len()).unwrap() + 100);
            }),
            "damaged-structure",
        ),
    ];
    match packed_by {
        PackedBy::Rar5Stored
        | PackedBy::Rar4Stored
        | PackedBy::Rar15
        | PackedBy::Rar15Solid
        | PackedBy::Rar20
        | PackedBy::Rar20Solid => {
            named.push(("a size understated".to_owned(), understated, BYTES_IN_USE));
        }
        PackedBy::Rar5
        | PackedBy::Rar5Solid
        | PackedBy::Rar29
        | PackedBy::Rar29Solid
        | PackedBy::Rar29Ppmd => {
            named.push(("a size understated".to_owned(), understated, NOT_HANDED_ON));
        }
    }
    ArchivesOfOneMethod {
        intact,
        holding_more: named,
    }
}

fn a_solid_file_whose_stream_begins_elsewhere(contents: &[u8]) -> Archive {
    let matched = compressed_blocks(&[Block::of(vec![Token::Match {
        length: contents.len(),
        distance: u64::try_from(contents.len()).unwrap(),
    }])]);
    Archive::new(
        Format::Rar5,
        &[Entry::file("second.txt", contents)
            .packed_as(matched)
            .solid()],
    )
}

#[test]
fn a_rar_archive_holding_data_no_file_was_read_from_is_incomplete_naming_it() {
    const REQUIREMENT: &str =
        "A RAR Archive Holding Data No File Was Read From Is Incomplete, Naming It";
    let first = text_holding(b"words", "the first file", 20);
    let second = text_holding(b"words", "the second file", 9);
    let (directory, compiled) = databases("rar-data-no-file-was-read-from", "");
    let (mut intact, mut named) = (Vec::new(), Vec::new());
    for packed_by in PackedBy::ALL {
        let archives = archives_of(packed_by, &[&first, &second]);
        intact.extend(
            archives
                .intact
                .into_iter()
                .map(|(what, archive)| (format!("{packed_by:?} {what}"), archive)),
        );
        named.extend(
            archives
                .holding_more
                .into_iter()
                .map(|(what, archive, name)| (format!("{packed_by:?} {what}"), archive, name)),
        );
    }
    let path = b"../elsewhere/a file.txt";
    intact.push((
        "a link".to_owned(),
        rar_archive(Format::Rar4, &[Entry::file("link", path).symbolic_link()]),
    ));
    let begins_elsewhere = a_solid_file_whose_stream_begins_elsewhere(&first);
    named.push((
        "a solid file without the one before it".to_owned(),
        begins_elsewhere.bytes(),
        "damaged-structure",
    ));
    named.push((
        "a volume without the file before it".to_owned(),
        begins_elsewhere.marked_as_a_volume().bytes(),
        "missing-volume",
    ));

    for (what, archive) in intact {
        let native = debar_scan(&directory, &compiled.image, &archive, &[]);
        assert_eq!(native["verdict"], json!("clean"), "{REQUIREMENT}: {what}");
        assert!(
            everything_named(&native).is_empty(),
            "{REQUIREMENT}: {what} {native}"
        );
    }
    for (what, archive, name) in named {
        let native = debar_scan(&directory, &compiled.image, &archive, &[]);
        assert_eq!(
            native["verdict"],
            json!("incomplete"),
            "{REQUIREMENT}: {what}"
        );
        assert_eq!(everything_named(&native), [name], "{REQUIREMENT}: {what}");
    }
}

const FIRST_FILES_COMMENT_FLAG: u8 = 0x08;

fn low_crc_of(bytes: &[u8]) -> [u8; 2] {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    let [low, high, ..] = crc.sum().to_le_bytes();
    [low, high]
}

fn comment_block(comment: &[u8]) -> Vec<u8> {
    const STORED: u8 = 0x30;
    let length = u16::try_from(comment.len()).unwrap();
    let mut header = vec![0x75, 0, 0];
    header.extend((13 + length).to_le_bytes());
    header.extend(length.to_le_bytes());
    header.extend([15, STORED]);
    header.extend(low_crc_of(comment));
    [low_crc_of(&header).as_slice(), &header, comment].concat()
}

fn with_a_comment_block_in_the_first_files_header(archive: &Archive, block: &[u8]) -> Vec<u8> {
    let at = archive.entry_offsets()[0];
    let mut bytes = archive.bytes();
    let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
    let longer = u16::try_from(size + block.len()).unwrap().to_le_bytes();
    bytes[at + 5..at + 7].copy_from_slice(&longer);
    bytes[at + 3] |= FIRST_FILES_COMMENT_FLAG;
    let check = low_crc_of(&bytes[at + 2..at + size]);
    bytes[at..at + 2].copy_from_slice(&check);
    bytes.splice(at + size..at + size, block.iter().copied());
    bytes
}

fn marked_as_utf_16(archive: &Archive) -> Vec<u8> {
    const ATTRIBUTES_AT: usize = 28;
    let mut bytes = archive.bytes();
    let at = RAR4_COMMENT_AT;
    bytes[at + ATTRIBUTES_AT..at + ATTRIBUTES_AT + 4].copy_from_slice(&[1, 0, 0, 0]);
    let size = usize::from(bytes[at + 5]);
    let check = low_crc_of(&bytes[at + 2..at + size]);
    bytes[at..at + 2].copy_from_slice(&check);
    bytes
}

fn archives_with_a_marker_in_a_comment(marker: &str, file: &Entry) -> Vec<(String, Vec<u8>)> {
    let marker = marker.as_bytes();
    let after = |before: &[u8]| [before, marker, b" and more"].concat();
    let past_the_cap = after(&text_holding(b"", "a long comment", 3_000));
    let mut archives = Vec::new();
    for format in Format::ALL {
        let archive = Archive::new(format, std::slice::from_ref(file));
        for (what, comment) in [
            ("after a zero byte", after(b"a comment\0")),
            ("past its 65,535th byte", past_the_cap.clone()),
            (
                "after a character outside ASCII",
                after("caf\u{e9} ".as_bytes()),
            ),
        ] {
            let packed = match format {
                Format::Rar4 => rar3_compression::compressed(&comment),
                Format::Rar5 => compressed(&comment),
            };
            archives.push((
                format!("{format:?} stored, {what}"),
                archive.clone().with_comment(&comment).bytes(),
            ));
            archives.push((
                format!("{format:?} packed, {what}"),
                archive
                    .clone()
                    .with_packed_comment(&comment, packed)
                    .bytes(),
            ));
        }
        for (what, entries) in [
            (
                "after a file",
                vec![file.clone(), Entry::service("CMT", &after(b"about it "))],
            ),
            (
                "the second",
                vec![
                    Entry::service("CMT", b"the first one"),
                    Entry::service("CMT", &after(b"the second ")),
                    file.clone(),
                ],
            ),
        ] {
            archives.push((format!("{format:?} {what}"), rar_archive(format, &entries)));
        }
    }
    let rar4 = Archive::new(Format::Rar4, std::slice::from_ref(file));
    archives.push((
        "in the main header, after a zero byte".to_owned(),
        rar4.clone()
            .with_old_style_comment(&after(b"a comment\0"))
            .bytes(),
    ));
    archives.push((
        "in a file's own header".to_owned(),
        with_a_comment_block_in_the_first_files_header(&rar4, &comment_block(&after(b"of it "))),
    ));
    archives
}

fn in_utf_16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn without_a_zero_byte_or_over_a_pieces_end_a_utf_16_comment_is_text_too(file: &Entry) {
    const REQUIREMENT: &str = "All Of A RAR Comment Is Scanned As Extra Content";
    const UNITS_OF_A_PIECE: usize = 32 * 1024;
    let no_zero_byte = "\u{6f22}\u{5b57}\u{6f22}\u{5b57}";
    let around_the_end = "around \u{1f600} the end";
    let mut over_a_pieces_end = "q".repeat(UNITS_OF_A_PIECE - "around ".len() - 1);
    over_a_pieces_end.push_str(around_the_end);
    let signatures = format!(
        "Test.NoZero:0:0:{}\nTest.Pair:0:*:{}\n",
        lowercase_hex(no_zero_byte.as_bytes()),
        lowercase_hex(around_the_end.as_bytes()),
    );
    let (directory, compiled) =
        databases_holding("rar-utf-16-comment", "", &[("text.ndb", &signatures)]);
    for (comment, name) in [
        (no_zero_byte, "Test.NoZero"),
        (over_a_pieces_end.as_str(), "Test.Pair"),
    ] {
        let archive = marked_as_utf_16(
            &Archive::new(Format::Rar4, std::slice::from_ref(file))
                .with_comment(&in_utf_16(comment)),
        );
        let native = debar_scan(&directory, &compiled.image, &archive, &[]);
        assert!(
            native["detections"].to_string().contains(name),
            "{REQUIREMENT}: {name} {native}"
        );
        assert!(everything_named(&native).is_empty(), "{REQUIREMENT}");
    }
}

fn a_utf_16_comments_text_over_a_limit_is_named(file: &Entry) {
    const REQUIREMENT: &str = "All Of A RAR Comment Is Scanned As Extra Content";
    let (directory, compiled) = databases("rar-utf-16-comment-limit", "");
    let archive = marked_as_utf_16(
        &Archive::new(Format::Rar4, std::slice::from_ref(file))
            .with_comment(&in_utf_16(&"\u{6f22}".repeat(20_000))),
    );
    let whole = debar_scan(&directory, &compiled.image, &archive, &[]);
    assert_eq!(whole["verdict"], json!("clean"), "{REQUIREMENT}");
    for (settings, named) in [
        (&["--limits.file-size=50000B"][..], "file-size"),
        (&["--memory.extra-content=50000B"], "extra-content"),
    ] {
        let limited = debar_scan(&directory, &compiled.image, &archive, settings);
        assert_eq!(limited["verdict"], json!("incomplete"), "{REQUIREMENT}");
        let mut every = everything_named(&limited);
        every.dedup();
        assert_eq!(every, [named], "{REQUIREMENT}");
    }
}

#[test]
fn all_of_a_rar_comment_is_scanned_as_extra_content() {
    const REQUIREMENT: &str = "All Of A RAR Comment Is Scanned As Extra Content";
    const MARKER: &str = "INNERBODYTEXT";
    const WORDS: &str = "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}";
    let file = Entry::file("a.txt", &text_holding(b"words", "a file", 5));
    let words = format!(
        "Test.Utf8:0:0:{}\nTest.Utf16:0:0:{}\n",
        lowercase_hex(WORDS.as_bytes()),
        lowercase_hex(&in_utf_16(WORDS)),
    );
    let (directory, compiled) =
        databases_holding("rar-whole-comment", "", &[("words.ndb", &words)]);
    for (what, archive) in archives_with_a_marker_in_a_comment(MARKER, &file) {
        let native = debar_scan(&directory, &compiled.image, &archive, &[]);
        let found = native["detections"].to_string();
        assert!(
            found.contains("Test.Inner"),
            "{REQUIREMENT}: {what} {native}"
        );
        assert!(
            everything_named(&native).is_empty(),
            "{REQUIREMENT}: {what} {native}"
        );
        let clean = archives_with_a_marker_in_a_comment("nothing at all", &file)
            .into_iter()
            .find(|(other, _)| *other == what)
            .unwrap()
            .1;
        let native = debar_scan(&directory, &compiled.image, &clean, &[]);
        assert_eq!(native["verdict"], json!("clean"), "{REQUIREMENT}: {what}");
        let reported = objects(&directory, &compiled.image, &archive, &[]);
        let below: Vec<Value> = reported[1..].to_vec();
        let read_whole_by_the_reference =
            what.starts_with("Rar4 ") && what.ends_with("after a character outside ASCII");
        assert!(
            read_whole_by_the_reference
                || !every_detection(&below)
                    .iter()
                    .any(|name| name.starts_with("Test.Inner")),
            "{REQUIREMENT}: {what}, in the comparison report"
        );
    }

    let comment = in_utf_16(&format!("{WORDS} \u{1f600} {MARKER}"));
    let archive = marked_as_utf_16(
        &Archive::new(Format::Rar4, std::slice::from_ref(&file))
            .with_packed_comment(&comment, rar3_compression::compressed(&comment)),
    );
    let native = debar_scan(&directory, &compiled.image, &archive, &[]);
    let found = native["detections"].to_string();
    for name in ["Test.Utf8", "Test.Utf16", "Test.Inner"] {
        assert!(found.contains(name), "{REQUIREMENT}: {name} {native}");
    }

    without_a_zero_byte_or_over_a_pieces_end_a_utf_16_comment_is_text_too(&file);
    a_utf_16_comments_text_over_a_limit_is_named(&file);

    let mut hashed_otherwise = Entry::service("CMT", COMMENT_HOLDING_THE_BODY);
    hashed_otherwise.checksum = Checksum::Blake2sp([0; 32]);
    let archive = rar_archive(Format::Rar5, &[file.clone(), hashed_otherwise]);
    let (directory, compiled) = databases_finding_an_object_of_the_comment("rar-comment-hash");
    let native = debar_scan(&directory, &compiled.image, &archive, &[]);
    assert!(
        native["detections"].to_string().contains("Test.Starts"),
        "{REQUIREMENT} {native}"
    );
    assert_eq!(
        everything_named(&native),
        ["damaged-structure"],
        "{REQUIREMENT}"
    );

    let failing = {
        let mut block = comment_block(b"a comment whose check fails");
        let last = block.len() - 1;
        block[last] ^= 1;
        let archive = Archive::new(Format::Rar4, std::slice::from_ref(&file));
        with_a_comment_block_in_the_first_files_header(&archive, &block)
    };
    let native = debar_scan(&directory, &compiled.image, &failing, &[]);
    assert_eq!(native["verdict"], json!("incomplete"), "{REQUIREMENT}");
    assert_eq!(
        everything_named(&native),
        ["damaged-structure"],
        "{REQUIREMENT}"
    );
}
