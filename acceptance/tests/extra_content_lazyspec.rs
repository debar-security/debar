#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[allow(dead_code)]
#[path = "builders/rar_archive.rs"]
mod rar_archive;

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use md5::Md5;
use rar_archive::{Archive, Entry, Format, rar_archive};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const INNER: &str = "Test.Inner.UNOFFICIAL";
const LONGEST_SCAN_TIME_TRIED: u64 = 10 * 60 * 1000;
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";

fn databases(test: &str, member: &[u8], inner: &[u8]) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let hashes = format!(
        "{}:{}:Test.Member\n{}:{}:Test.Inner\n",
        sha256(member),
        member.len(),
        sha256(inner),
        inner.len()
    );
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.hsb", hashes.as_str())] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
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

fn self_extractor(archive: &[u8]) -> Vec<u8> {
    let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    carrier.extend((0u8..=255).cycle().take(600));
    carrier.extend_from_slice(archive);
    carrier
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn object_holding<'a>(found: &'a [Value], bytes: &[u8]) -> &'a Value {
    let wanted = sha256(bytes);
    found
        .iter()
        .find(|object| object["sha256"] == wanted.as_str())
        .unwrap()
}

fn children_of<'a>(found: &'a [Value], parent: &Value) -> Vec<&'a Value> {
    found
        .iter()
        .filter(|object| object["parent"] == parent["id"])
        .collect()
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

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    finding_kinds: Vec<String>,
}

fn debar_scan(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--matching.every-match=true")
        .args(settings)
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry[key].as_str().unwrap().to_owned())
            .collect()
    };
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named: texts("findings", "limit"),
        finding_kinds: texts("findings", "kind"),
    }
}

fn a_trusted_file_with_more_extra_content_than_the_count_is_clean(requirement: &str) {
    let benign = rar_archive(
        Format::Rar5,
        &[Entry::file("benign.txt", b"words no signature looks for")],
    );
    let carrier = self_extractor(&benign);
    let directory = scratch_directory("extra-content-trusted-past-the-count").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let listed = format!(
        "{}:{}:Test.Trusted\n",
        lowercase_hex(&Md5::digest(&carrier)),
        carrier.len()
    );
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let untrusted = compile(&databases, &directory, "untrusted").unwrap();
    write_file(&databases.join("local.fp"), listed.as_bytes()).unwrap();
    let trusted = compile(&databases, &directory, "trusted").unwrap();

    let past_the_count = debar_scan(
        &directory,
        &untrusted.image,
        &carrier,
        &["--limits.extra-files=0"],
    );
    assert_eq!(past_the_count.verdict, "incomplete", "{requirement}");
    assert!(
        past_the_count
            .limits_named
            .contains(&"extra-files".to_owned()),
        "{requirement}: {:?}",
        past_the_count.limits_named
    );

    let listed = debar_scan(
        &directory,
        &trusted.image,
        &carrier,
        &["--limits.extra-files=0"],
    );
    assert_eq!(listed.verdict, "clean", "{requirement}");
}

fn an_extra_size_over_a_gibibyte_is_refused(
    directory: &Path,
    image: &Path,
    contents: &[u8],
    requirement: &str,
) {
    let input = directory.join("scanned-under-a-setting");
    write_file(&input, contents).unwrap();
    let scanned_with = |extra_size: &str| {
        Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(image)
            .arg(format!("--limits.extra-size={extra_size}"))
            .arg(&input)
            .output()
            .unwrap()
    };
    for refused in ["unbounded", "2GiB"] {
        let output = scanned_with(refused);
        assert!(!output.status.success(), "{requirement}: {refused}");
        assert!(output.stdout.is_empty(), "{requirement}: {refused}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("limits.extra-size"),
            "{requirement}: {refused}"
        );
    }
    let output = scanned_with("1GiB");
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(record["verdict"], "detected", "{requirement}: {record}");
}

fn a_walk_past_the_reference_out_of_time_leaves_the_next_member_scanned(
    directory: &Path,
    compiled: &CompiledImage,
    inside: &[u8],
    file: &[u8],
) {
    const REQUIREMENT: &str = "limits.extra-files, limits.extra-size And limits.added-scan-time Leave Extra Content Out And Name Themselves";
    for format in [Format::Rar4, Format::Rar5] {
        let volume = Archive::new(
            format,
            &[
                Entry::file("begun.txt", b"the start of a file").continued_after(),
                Entry::file("after.txt", inside),
            ],
        )
        .marked_as_a_volume()
        .bytes();
        for (carried_in, carrier) in [
            (
                "a ZIP archive",
                zip_archive(&[
                    Member::stored("volume.rar", &volume),
                    Member::stored("next.txt", file),
                ]),
            ),
            (
                "an OLE2 document",
                ole2_document(&[Node::stream("Volume", &volume), Node::stream("Next", file)]),
            ),
        ] {
            let out_of_time = debar_scan(
                directory,
                &compiled.image,
                &carrier,
                &["--limits.added-scan-time=0ms"],
            );

            assert_eq!(
                out_of_time.detections,
                [INNER],
                "{REQUIREMENT} {format:?} in {carried_in}"
            );
            assert!(
                out_of_time
                    .limits_named
                    .contains(&"added-scan-time".to_owned())
                    && !out_of_time.limits_named.contains(&"scan-time".to_owned()),
                "{REQUIREMENT} {format:?} in {carried_in}: {:?}",
                out_of_time.limits_named
            );
        }
    }
}

const LARGEST_COMMENT: usize = 16 * 1024 * 1024 - 4096;
const ROOM_OVER_THE_REQUIRED_SCAN_TIME: u64 = 5;
const REGENERATED_ON_EVERY_READ: &str = "--memory.produced-bytes=0B";
const SCANNING_UNPROVED_EXTRA_CONTENT: &str = "--matching.unproved-extra-content=true";

fn gzipped_with_its_first_file_header_damaged(archive: &Archive) -> Vec<u8> {
    let mut bytes = archive.bytes();
    bytes[archive.entry_offsets()[0]] ^= 0xff;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    std::io::Write::write_all(&mut encoder, &bytes).unwrap();
    encoder.finish().unwrap()
}

fn scan_time_the_required_scan_needs(directory: &Path, image: &Path, contents: &[u8]) -> u64 {
    let fits = |milliseconds: u64| {
        let scanned = debar_scan(
            directory,
            image,
            contents,
            &[
                &format!("--limits.scan-time={milliseconds}ms"),
                REGENERATED_ON_EVERY_READ,
            ],
        );
        scanned.detections == [INNER] && !scanned.limits_named.contains(&"scan-time".to_owned())
    };
    let mut enough = 1;
    while !fits(enough) {
        assert!(
            enough < LONGEST_SCAN_TIME_TRIED,
            "the required scan never found {INNER} within {enough}ms"
        );
        enough *= 2;
    }
    let mut short = enough / 2;
    while enough - short > 1 && enough - short > enough / 32 {
        let middle = short + (enough - short) / 2;
        if fits(middle) {
            enough = middle;
        } else {
            short = middle;
        }
    }
    enough
}

fn a_dropped_comment_is_decoded_beyond_the_required_scan_time(
    directory: &Path,
    image: &Path,
    later: &[u8],
) {
    const REQUIREMENT: &str = "Content Found Beyond The Reference Never Takes A Limit's Room From The Reference's Objects";
    let comment = b"words and words ".repeat(LARGEST_COMMENT / 16);
    let dropped_comment = gzipped_with_its_first_file_header_damaged(
        &Archive::new(Format::Rar4, &[Entry::file("later.txt", later)]).with_comment(&comment),
    );
    let comment_never_read = gzipped_with_its_first_file_header_damaged(&Archive::new(
        Format::Rar4,
        &[
            Entry::service("ACL", &comment),
            Entry::file("later.txt", later),
        ],
    ));
    let required = scan_time_the_required_scan_needs(directory, image, &comment_never_read);
    let allowed = required + required * ROOM_OVER_THE_REQUIRED_SCAN_TIME / 20;

    let scanned = debar_scan(
        directory,
        image,
        &dropped_comment,
        &[
            &format!("--limits.scan-time={allowed}ms"),
            "--limits.added-scan-time=1ms",
            SCANNING_UNPROVED_EXTRA_CONTENT,
            REGENERATED_ON_EVERY_READ,
        ],
    );

    assert_eq!(scanned.detections, [INNER], "{REQUIREMENT}: {required}ms");
    assert!(
        !scanned.limits_named.contains(&"scan-time".to_owned()),
        "{REQUIREMENT}: {required}ms {:?}",
        scanned.limits_named
    );
    assert!(
        scanned.limits_named.contains(&"added-scan-time".to_owned()),
        "{REQUIREMENT}: {:?}",
        scanned.limits_named
    );
}

#[test]
fn content_found_beyond_the_reference_never_takes_a_limits_room_from_the_references_objects() {
    const REQUIREMENT: &str = "Content Found Beyond The Reference Never Takes A Limit's Room From The Reference's Objects";
    let inside = text_holding(b"MEMBERBODY", "a file only Debar finds", 40);
    let later = text_holding(b"INNERBODYTEXT", "a later file the reference finds", 30);
    let (directory, compiled) = databases("extra-content-room", &inside, &later);
    let extra = rar_archive(Format::Rar5, &[Entry::file("inside.txt", &inside)]);
    let holding_extra = self_extractor(&extra);
    let carrier = rar_archive(
        Format::Rar4,
        &[
            Entry::file("holding.exe", &holding_extra),
            Entry::file("later.txt", &later),
        ],
    );
    let slack = 200;
    assert!(extra.len() > later.len() + slack);
    let allowed = (carrier.len() + holding_extra.len() + 2 * later.len() + slack).to_string();
    let input = directory.join("carrier");
    write_file(&input, &carrier).unwrap();

    let found = comparison_report_objects(
        &compiled.image,
        &[
            "--every-match",
            "--max-scan-size",
            &allowed,
            "--alert-exceeds-max",
        ],
        &input,
        &directory,
    )
    .unwrap();

    assert_eq!(
        detections(object_holding(&found, &later)),
        [INNER],
        "{REQUIREMENT} {found:#?}"
    );
    let holding = object_holding(&found, &holding_extra);
    let extra_object = object_holding(&found, &extra);
    assert_eq!(extra_object["parent"], holding["id"], "{REQUIREMENT}");
    let inside_object = children_of(&found, extra_object);
    assert_eq!(inside_object.len(), 1, "{REQUIREMENT}");
    assert_eq!(detections(inside_object[0]), [MEMBER], "{REQUIREMENT}");
    assert!(
        !every_detection(&found).contains(&MAX_SCAN_SIZE.to_owned()),
        "{REQUIREMENT}"
    );

    let first_found = comparison_report_objects(&compiled.image, &[], &input, &directory).unwrap();

    assert_eq!(every_detection(&first_found), [INNER], "{REQUIREMENT}");

    a_dropped_comment_is_decoded_beyond_the_required_scan_time(&directory, &compiled.image, &later);

    let only_potentially_unwanted = rar_archive(
        Format::Rar4,
        &[
            Entry::file("holding.exe", &holding_extra),
            Entry::file("big.bin", b"declared larger than allowed").declaring(1_000_000),
        ],
    );
    let input = directory.join("only-potentially-unwanted");
    write_file(&input, &only_potentially_unwanted).unwrap();
    let first_found = comparison_report_objects(
        &compiled.image,
        &["--max-file-size", "100000", "--alert-exceeds-max"],
        &input,
        &directory,
    )
    .unwrap();

    assert_eq!(
        every_detection(&first_found),
        [MAX_FILE_SIZE],
        "{REQUIREMENT}"
    );
}

#[test]
fn limits_extra_files_limits_extra_size_and_limits_added_scan_time_leave_extra_content_out_and_name_themselves()
 {
    const REQUIREMENT: &str = "limits.extra-files, limits.extra-size And limits.added-scan-time Leave Extra Content Out And Name Themselves";
    let inside = text_holding(b"MEMBERBODY", "a file only Debar finds", 10);
    let file = text_holding(b"INNERBODYTEXT", "a file the reference finds", 5);
    let comment_object = b"a comment holding MEMBERBODY and Words\0";
    let (directory, compiled) = databases("extra-content-budgets", &inside, &file);
    let (_, comment_compiled) = databases("extra-content-budgets-comment", comment_object, &file);
    let carrier = self_extractor(&rar_archive(
        Format::Rar5,
        &[Entry::file("inside.txt", &inside)],
    ));

    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    std::io::Write::write_all(&mut encoder, &inside).unwrap();
    let carrying_a_gzip_file = self_extractor(&rar_archive(
        Format::Rar5,
        &[Entry::file("inside.gz", &encoder.finish().unwrap())],
    ));
    an_extra_size_over_a_gibibyte_is_refused(&directory, &compiled.image, &carrier, REQUIREMENT);
    a_trusted_file_with_more_extra_content_than_the_count_is_clean(REQUIREMENT);
    let decompressed = debar_scan(&directory, &compiled.image, &carrying_a_gzip_file, &[]);
    assert_eq!(decompressed.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(decompressed.detections, [MEMBER], "{REQUIREMENT}");
    assert!(decompressed.limits_named.is_empty(), "{REQUIREMENT}");

    let not_decompressed = debar_scan(
        &directory,
        &compiled.image,
        &carrying_a_gzip_file,
        &["--limits.extra-size=0B"],
    );
    assert_eq!(not_decompressed.verdict, "incomplete", "{REQUIREMENT}");
    assert!(not_decompressed.detections.is_empty(), "{REQUIREMENT}");
    assert_eq!(
        not_decompressed.limits_named,
        ["extra-size"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        not_decompressed.finding_kinds,
        ["extra-not-scanned"],
        "{REQUIREMENT}"
    );

    let at_the_defaults = debar_scan(&directory, &compiled.image, &carrier, &[]);
    assert_eq!(at_the_defaults.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(at_the_defaults.detections, [MEMBER], "{REQUIREMENT}");
    assert!(at_the_defaults.limits_named.is_empty(), "{REQUIREMENT}");

    for (setting, named) in [
        ("--limits.extra-files=0", "extra-files"),
        ("--limits.added-scan-time=0ms", "added-scan-time"),
    ] {
        let left_out = debar_scan(&directory, &compiled.image, &carrier, &[setting]);
        assert_eq!(left_out.verdict, "incomplete", "{REQUIREMENT} {setting}");
        assert!(left_out.detections.is_empty(), "{REQUIREMENT} {setting}");
        assert_eq!(left_out.limits_named, [named], "{REQUIREMENT} {setting}");
        assert_eq!(
            left_out.finding_kinds,
            ["extra-not-scanned"],
            "{REQUIREMENT} {setting}"
        );
    }

    a_walk_past_the_reference_out_of_time_leaves_the_next_member_scanned(
        &directory, &compiled, &inside, &file,
    );

    let many_marks = self_extractor(&rar_archive(Format::Rar5, &[]).repeat(2_000));
    let queued = debar_scan(
        &directory,
        &compiled.image,
        &many_marks,
        &["--limits.extra-files=3"],
    );
    assert_eq!(queued.verdict, "incomplete", "{REQUIREMENT}");
    assert!(
        queued.limits_named.contains(&"extra-files".to_owned()),
        "{REQUIREMENT}"
    );

    let mut dropped_comment = Archive::new(Format::Rar4, &[Entry::file("file.txt", &file)])
        .with_comment(b"a comment holding MEMBERBODY and words")
        .bytes();
    let in_the_comment = position_of(&dropped_comment, b"words");
    dropped_comment[in_the_comment] = b'W';

    let scanned = debar_scan(
        &directory,
        &comment_compiled.image,
        &dropped_comment,
        &[SCANNING_UNPROVED_EXTRA_CONTENT],
    );
    let mut found = scanned.detections.clone();
    found.sort();
    assert_eq!(found, [INNER, MEMBER], "{REQUIREMENT}");

    let left_out = debar_scan(
        &directory,
        &comment_compiled.image,
        &dropped_comment,
        &["--limits.extra-size=0B", SCANNING_UNPROVED_EXTRA_CONTENT],
    );
    assert_eq!(left_out.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(left_out.detections, [INNER], "{REQUIREMENT}");
    assert!(
        left_out.limits_named.contains(&"extra-size".to_owned()),
        "{REQUIREMENT}"
    );
}

#[test]
fn extra_content_no_comparison_has_proved_is_scanned_only_when_matching_unproved_extra_content_is_on()
 {
    const REQUIREMENT: &str = "Extra Content No Comparison Has Proved Is Scanned Only When matching.unproved-extra-content Is On";
    let clean = b"a file with nothing in it\n";
    let comment_object = b"a comment holding MEMBERBODY and Words\0";
    let (directory, compiled) =
        databases("extra-content-unproved", comment_object, b"INNERBODYTEXT");
    let mut dropped_comment = Archive::new(Format::Rar4, &[Entry::file("file.txt", clean)])
        .with_comment(b"a comment holding MEMBERBODY and words")
        .bytes();
    let in_the_comment = position_of(&dropped_comment, b"words");
    dropped_comment[in_the_comment] = b'W';

    let at_the_defaults = debar_scan(&directory, &compiled.image, &dropped_comment, &[]);
    let off = debar_scan(
        &directory,
        &compiled.image,
        &dropped_comment,
        &["--matching.unproved-extra-content=false"],
    );
    let on = debar_scan(
        &directory,
        &compiled.image,
        &dropped_comment,
        &[SCANNING_UNPROVED_EXTRA_CONTENT],
    );

    for left_out in [&at_the_defaults, &off] {
        assert_eq!(left_out.verdict, "incomplete", "{REQUIREMENT}");
        assert!(left_out.detections.is_empty(), "{REQUIREMENT}");
        assert_eq!(
            left_out.limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}"
        );
    }
    assert_eq!(on.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(on.detections, [MEMBER], "{REQUIREMENT}");
    assert!(
        on.limits_named.contains(&"damaged-structure".to_owned()),
        "{REQUIREMENT}"
    );
    let at_no_extra_files = debar_scan(
        &directory,
        &compiled.image,
        &dropped_comment,
        &[SCANNING_UNPROVED_EXTRA_CONTENT, "--limits.extra-files=0"],
    );
    assert!(at_no_extra_files.detections.is_empty(), "{REQUIREMENT}");
    assert!(
        at_no_extra_files
            .limits_named
            .contains(&"extra-files".to_owned()),
        "{REQUIREMENT}"
    );

    let input = directory.join("dropped-comment");
    write_file(&input, &dropped_comment).unwrap();
    for (options, comment_reported) in [
        (vec!["--every-match"], false),
        (vec!["--every-match", "--unproved-extra-content"], true),
    ] {
        let found =
            comparison_report_objects(&compiled.image, &options, &input, &directory).unwrap();
        assert_eq!(
            found
                .iter()
                .any(|object| object["sha256"] == sha256(comment_object)),
            comment_reported,
            "{REQUIREMENT} {options:?}"
        );
    }
}
