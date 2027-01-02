#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[allow(dead_code)]
#[path = "builders/encrypted_pdf.rs"]
mod encrypted_pdf;

#[allow(dead_code)]
#[path = "builders/rar_archive.rs"]
mod rar_archive;

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::coded_streams::imploded_with_a_copy_of_no_length;
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use encrypted_pdf::{
    Ending, Handler, HandlerWritten, Part, Stored, enciphered_for_a_crypt_filter,
    pdf_whose_security_handler_is_written,
};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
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
0:0:504152544954494f4e:PARTITION:CL_TYPE_ANY:CL_TYPE_PART_ANY
0:0:255044462d:PDF:CL_TYPE_ANY:CL_TYPE_PDF
";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const INNER: &str = "Test.Inner.UNOFFICIAL";
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";

const UNRELATED_SIGNATURE: &[u8] = b"Test.Unrelated:0:*:554e52454c415445445f424f4459\n";

fn databases(
    test: &str,
    member: &[u8],
    inner: &[u8],
) -> (acceptance::ScratchDirectory, CompiledImage) {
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
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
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
    write_file(&databases.join("other.ndb"), UNRELATED_SIGNATURE).unwrap();
    let untrusted = compile(&databases, &directory, "untrusted").unwrap();
    write_file(&databases.join("local.fp"), listed.as_bytes()).unwrap();
    let trusted = compile(&databases, &directory, "trusted").unwrap();

    let past_the_count = debar_scan(
        &directory,
        &untrusted.image,
        &carrier,
        &["--limits.extra-content-objects=0"],
    );
    assert_eq!(past_the_count.verdict, "incomplete", "{requirement}");
    assert!(
        past_the_count
            .limits_named
            .contains(&"extra-content-objects".to_owned()),
        "{requirement}: {:?}",
        past_the_count.limits_named
    );

    let listed = debar_scan(
        &directory,
        &trusted.image,
        &carrier,
        &["--limits.extra-content-objects=0"],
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
            .arg(format!("--memory.extra-content={extra_size}"))
            .arg(&input)
            .output()
            .unwrap()
    };
    for refused in ["unbounded", "2GiB"] {
        let output = scanned_with(refused);
        assert!(!output.status.success(), "{requirement}: {refused}");
        assert!(output.stdout.is_empty(), "{requirement}: {refused}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("memory.extra-content"),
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
    const REQUIREMENT: &str = "limits.extra-content-objects, memory.extra-content And limits.extra-content-work Leave Extra Content Out And Name Themselves";
    for format in [Format::Rar4, Format::Rar5] {
        let volume = Archive::new(
            format,
            &[
                Entry::directory("folder").continued_after(),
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
                &["--limits.extra-content-work=0ms"],
            );

            assert_eq!(
                out_of_time.detections,
                [INNER],
                "{REQUIREMENT} {format:?} in {carried_in}"
            );
            assert!(
                out_of_time
                    .limits_named
                    .contains(&"extra-content-work".to_owned())
                    && !out_of_time.limits_named.contains(&"scan-work".to_owned()),
                "{REQUIREMENT} {format:?} in {carried_in}: {:?}",
                out_of_time.limits_named
            );
        }
    }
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

fn gzip_file(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    std::io::Write::write_all(&mut encoder, contents).unwrap();
    encoder.finish().unwrap()
}

fn decompressed_extra_content_is_kept_as_required_content_is(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let long = self_extractor(&rar_archive(
        Format::Rar5,
        &[Entry::file("long.gz", &gzip_file(&vec![b' '; 40 << 20]))],
    ));
    let spilled = debar_scan(directory, image, &long, &[]);
    assert_eq!(spilled.verdict, "clean", "{requirement}");
    assert!(spilled.limits_named.is_empty(), "{requirement}");

    let past_its_scan_size = debar_scan(directory, image, &long, &["--limits.scan-size=20MiB"]);
    assert_eq!(past_its_scan_size.verdict, "incomplete", "{requirement}");
    assert_eq!(
        past_its_scan_size.limits_named,
        ["scan-size"],
        "{requirement}"
    );
}

fn extra_content_waiting_outside_the_file_fits_its_memory_or_is_named(
    directory: &Path,
    image: &Path,
    carrier: &[u8],
    requirement: &str,
) {
    let in_a_gzip_file = gzip_file(carrier);
    let waits = debar_scan(directory, image, &in_a_gzip_file, &[]);
    assert_eq!(waits.detections, [MEMBER], "{requirement}");

    let has_no_room = debar_scan(
        directory,
        image,
        &in_a_gzip_file,
        &["--memory.extra-content=0B"],
    );
    assert_eq!(has_no_room.verdict, "incomplete", "{requirement}");
    assert!(has_no_room.detections.is_empty(), "{requirement}");
    assert_eq!(has_no_room.limits_named, ["extra-content"], "{requirement}");
    assert_eq!(
        has_no_room.finding_kinds,
        ["extra-not-scanned"],
        "{requirement}"
    );
}

#[test]
fn limits_extra_content_objects_memory_extra_content_and_limits_extra_content_work_leave_extra_content_out_and_name_themselves()
 {
    const REQUIREMENT: &str = "limits.extra-content-objects, memory.extra-content And limits.extra-content-work Leave Extra Content Out And Name Themselves";
    let inside = text_holding(b"MEMBERBODY", "a file only Debar finds", 10);
    let file = text_holding(b"INNERBODYTEXT", "a file the reference finds", 5);
    let (directory, compiled) = databases("extra-content-budgets", &inside, &file);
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

    let kept_beside_nothing_that_waits = debar_scan(
        &directory,
        &compiled.image,
        &carrying_a_gzip_file,
        &["--memory.extra-content=0B"],
    );
    assert_eq!(
        kept_beside_nothing_that_waits.detections,
        [MEMBER],
        "{REQUIREMENT}"
    );
    assert!(
        kept_beside_nothing_that_waits.limits_named.is_empty(),
        "{REQUIREMENT}"
    );
    decompressed_extra_content_is_kept_as_required_content_is(
        &directory,
        &compiled.image,
        REQUIREMENT,
    );
    extra_content_waiting_outside_the_file_fits_its_memory_or_is_named(
        &directory,
        &compiled.image,
        &carrier,
        REQUIREMENT,
    );

    let at_the_defaults = debar_scan(&directory, &compiled.image, &carrier, &[]);
    assert_eq!(at_the_defaults.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(at_the_defaults.detections, [MEMBER], "{REQUIREMENT}");
    assert!(at_the_defaults.limits_named.is_empty(), "{REQUIREMENT}");

    for (setting, named) in [
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--limits.extra-content-work=0ms", "extra-content-work"),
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
        &["--limits.extra-content-objects=3"],
    );
    assert_eq!(queued.verdict, "incomplete", "{REQUIREMENT}");
    assert!(
        queued
            .limits_named
            .contains(&"extra-content-objects".to_owned()),
        "{REQUIREMENT}"
    );
}

#[test]
fn extra_content_no_comparison_has_proved_is_never_reported_by_a_scan() {
    const REQUIREMENT: &str = "Extra Content No Comparison Has Proved Is Never Reported By A Scan";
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
    assert!(at_the_defaults.detections.is_empty(), "{REQUIREMENT}");
    assert_eq!(
        at_the_defaults.limits_named,
        ["damaged-structure"],
        "{REQUIREMENT}"
    );
    assert_eq!(at_the_defaults.verdict, "incomplete", "{REQUIREMENT}");
    for switch in every_switch_flipped_from_its_default() {
        let flipped = debar_scan(&directory, &compiled.image, &dropped_comment, &[&switch]);
        assert!(flipped.detections.is_empty(), "{REQUIREMENT} {switch}");
    }
    let refused = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["scan", "--matching.unproved-extra-content=true"])
        .arg("--image")
        .arg(&compiled.image)
        .arg(directory.join("scanned"))
        .output()
        .unwrap();
    assert!(!refused.status.success(), "{REQUIREMENT}");

    let input = directory.join("dropped-comment");
    write_file(&input, &dropped_comment).unwrap();
    for (options, comment_reported) in [
        (vec!["--every-match"], false),
        (vec!["--every-match", "--unproved-extra-content"], true),
    ] {
        let found =
            comparison_report_objects(&compiled.image, &options, &input, &directory).unwrap();
        let comment = found
            .iter()
            .find(|object| object["sha256"] == sha256(comment_object));
        assert_eq!(
            comment.is_some(),
            comment_reported,
            "{REQUIREMENT} {options:?}"
        );
        if let Some(comment) = comment {
            assert_eq!(detections(comment), [MEMBER], "{REQUIREMENT}");
        }
    }
    unproved_rar_content_is_scanned_only_for_a_comparison_report_that_asks();
    what_a_damaged_member_no_comparison_proves_held_is_scanned_only_for_a_report_that_asks();
}

fn what_a_damaged_member_no_comparison_proves_held_is_scanned_only_for_a_report_that_asks() {
    const REQUIREMENT: &str = "Extra Content No Comparison Has Proved Is Never Reported By A Scan";
    const IMPLODED: u16 = 6;
    let held = text_holding(b"", "what an imploded member held before its damage", 4);
    let (directory, compiled) = databases("extra-content-unproved-zip", &held, b"nothing");
    let archive = zip_archive(&[Member::coded(
        "damaged.txt",
        IMPLODED,
        0,
        &imploded_with_a_copy_of_no_length(&held),
        &held,
    )]);

    let scanned = debar_scan(&directory, &compiled.image, &archive, &[]);
    assert!(scanned.detections.is_empty(), "{REQUIREMENT}");
    assert_eq!(scanned.limits_named, ["damaged-structure"], "{REQUIREMENT}");
    let input = directory.join("damaged-member");
    write_file(&input, &archive).unwrap();
    for (options, reported) in [
        (vec!["--every-match"], false),
        (vec!["--every-match", "--unproved-extra-content"], true),
    ] {
        let found =
            comparison_report_objects(&compiled.image, &options, &input, &directory).unwrap();
        assert_eq!(
            found.iter().any(|object| object["sha256"] == sha256(&held)),
            reported,
            "{REQUIREMENT} {options:?}"
        );
    }
}

fn unproved_rar_content_is_scanned_only_for_a_comparison_report_that_asks() {
    const REQUIREMENT: &str = "Extra Content No Comparison Has Proved Is Never Reported By A Scan";
    let member = text_holding(b"", "a file in content no comparison has proved", 4);
    let (directory, compiled) = databases("extra-content-unproved-rar", &member, b"nothing");
    let mut followed = self_extractor(&rar_archive(
        Format::Rar5,
        &[Entry::file("inside.txt", &member)],
    ));
    followed.extend_from_slice(b"bytes of the carrier after its archive");
    let after_a_refused_split_file = Archive::new(
        Format::Rar4,
        &[
            Entry::file("big.bin", b"declared larger than allowed")
                .declaring(1_000_000)
                .continued_after(),
            Entry::file("after.txt", &member),
        ],
    )
    .marked_as_a_volume()
    .bytes();
    let mut ending_a_partition = b"PARTITION".to_vec();
    ending_a_partition.extend((0u8..=255).cycle().take(600));
    ending_a_partition.extend(rar_archive(
        Format::Rar5,
        &[Entry::file("inside.txt", &member)],
    ));
    for (case, contents, named) in [
        ("followed", followed, "not-built"),
        ("ending-a-partition", ending_a_partition, "not-built"),
        (
            "after-a-refused-split-file",
            after_a_refused_split_file,
            "missing-volume",
        ),
    ] {
        let scanned = debar_scan(
            &directory,
            &compiled.image,
            &contents,
            &["--limits.file-size=100KiB"],
        );
        assert!(scanned.detections.is_empty(), "{REQUIREMENT} {case}");
        assert!(
            scanned.limits_named.contains(&named.to_owned()),
            "{REQUIREMENT} {case} {:?}",
            scanned.limits_named
        );
        assert_eq!(scanned.verdict, "incomplete", "{REQUIREMENT} {case}");

        let input = directory.join(case);
        write_file(&input, &contents).unwrap();
        for (options, member_reported) in [
            (vec!["--every-match", "--max-file-size", "100000"], false),
            (
                vec![
                    "--every-match",
                    "--max-file-size",
                    "100000",
                    "--unproved-extra-content",
                ],
                true,
            ),
        ] {
            let found =
                comparison_report_objects(&compiled.image, &options, &input, &directory).unwrap();
            let reported = found
                .iter()
                .find(|object| object["sha256"] == sha256(&member));
            assert_eq!(
                reported.is_some(),
                member_reported,
                "{REQUIREMENT} {case} {options:?}"
            );
            if let Some(reported) = reported {
                assert_eq!(detections(reported), [MEMBER], "{REQUIREMENT} {case}");
            }
        }
    }
}

fn every_switch_flipped_from_its_default() -> Vec<String> {
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let flipped: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(" = ")?;
            let value = rest.split_whitespace().next()?;
            let flipped = match value {
                "true" => "false",
                "false" => "true",
                _ => return None,
            };
            Some(format!("--{name}={flipped}"))
        })
        .collect();
    assert!(flipped.len() >= 4, "{text}");
    flipped
}

#[test]
fn limits_file_size_bounds_an_object_decompressed_from_extra_content_as_from_required_content() {
    let member = text_holding(
        b"MEMBERBODY",
        "a member larger than the file-size ceiling",
        2_000,
    );
    let (directory, compiled) = databases("extra-file-size", &member, b"nothing holds this");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    std::io::Write::write_all(&mut encoder, &member).unwrap();
    let gzip = encoder.finish().unwrap();
    let ceiling = 16 * 1024;
    assert!(gzip.len() < ceiling && member.len() > ceiling);
    let carried = self_extractor(&rar_archive(
        Format::Rar5,
        &[Entry::file("member.gz", &gzip)],
    ));

    for (scanned, content) in [(&gzip, "required"), (&carried, "extra")] {
        let unbounded = debar_scan(&directory, &compiled.image, scanned, &[]);
        let bounded = debar_scan(
            &directory,
            &compiled.image,
            scanned,
            &["--limits.file-size=16KiB"],
        );

        assert!(
            unbounded.detections.contains(&MEMBER.to_owned()),
            "{content}: {:?}",
            unbounded.detections
        );
        assert!(
            !bounded.detections.contains(&MEMBER.to_owned())
                && bounded.limits_named.contains(&"file-size".to_owned()),
            "{content}: {:?} {:?}",
            bounded.detections,
            bounded.limits_named
        );
    }
}

fn what_the_setting_says(described: &str, name: &str, field: &str) -> String {
    let block = described
        .split("\n\n")
        .find(|block| block.lines().next() == Some(&format!("# {name}")))
        .unwrap();
    block
        .lines()
        .find_map(|line| line.strip_prefix(&format!("#   {field}: ")))
        .unwrap()
        .to_owned()
}

fn what_the_setting_does(described: &str, name: &str) -> String {
    what_the_setting_says(described, name, "does")
}

#[test]
fn limits_certificate_trust_work_says_a_scan_with_extra_content_can_do_the_work_of_it_limits_scan_work_limits_all_programs_work_and_limits_extra_content_work_together()
 {
    const REQUIREMENT: &str = "limits.certificate-trust-work Says A Scan With Extra Content Can Do The Work Of It, limits.scan-work, limits.all-programs-work And limits.extra-content-work Together";
    const SUM: &str = "a scan's processor work is at most the sum of this, `limits.scan-work` and nine eighths of `limits.all-programs-work`, and of `limits.extra-content-work` as well when the scan has extra content, and of a sixteenth of `limits.scan-work` and one of those nine eighths as well when it reads an Office document's macros";
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["settings", "--describe"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{REQUIREMENT}");
    let described = String::from_utf8(output.stdout).unwrap();

    let sizing = what_the_setting_says(&described, "limits.certificate-trust-work", "sizing");
    assert!(
        sizing.contains(SUM),
        "{REQUIREMENT}: limits.certificate-trust-work sizing is {sizing}"
    );
}

#[test]
fn limits_scan_work_and_limits_extra_content_work_each_say_a_scan_with_extra_content_can_do_the_work_of_both()
 {
    const REQUIREMENT: &str = "limits.scan-work And limits.extra-content-work Each Say A Scan With Extra Content Can Do The Work Of Both";
    const SUM: &str = "a scan with extra content can do the work of `limits.scan-work` and `limits.extra-content-work` together";
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["settings", "--describe"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{REQUIREMENT}");
    let described = String::from_utf8(output.stdout).unwrap();

    for name in ["limits.scan-work", "limits.extra-content-work"] {
        let does = what_the_setting_does(&described, name);
        assert!(does.contains(SUM), "{REQUIREMENT}: {name} does {does}");
    }
}

fn pdf_holding_one_only_its_format_shows_and_one_its_crypt_filter_deciphers(
    shown: &[u8],
    deciphered: &[u8],
) -> Vec<u8> {
    let mut flated = ZlibEncoder::new(Vec::new(), Compression::default());
    flated.write_all(shown).unwrap();
    let data = enciphered_for_a_crypt_filter(
        Handler::AesOfRevision4,
        Handler::Rc4OfRevision3,
        3,
        deciphered,
    );
    let filtered = [
        format!(
            "<< /Type /EmbeddedFile /Filter /Crypt /DecodeParms <</Name/Fast>> /Length {} >>\nstream\n",
            data.len()
        )
        .as_bytes(),
        &data,
        b"\nendstream",
    ]
    .concat();
    pdf_whose_security_handler_is_written(
        Handler::AesOfRevision4,
        HandlerWritten::Changed("/CF << ", "/CF << /Fast << /CFM /V2 /Length 16 >> "),
        b"",
        &[
            Part::Plain(b"<< /Type /Catalog >>"),
            Part::Stream {
                dictionary: "/Type /EmbeddedFile /Filter 4 0 R",
                data: &flated.finish().unwrap(),
            },
            Part::Plain(&filtered),
            Part::Plain(b"/FlateDecode"),
        ],
        Stored::Enciphered,
        Ending::StartOfTheCrossReferenceAndEndOfFile,
    )
}

#[test]
fn what_is_read_again_after_all_else_takes_no_place_from_other_extra_content() {
    const REQUIREMENT: &str =
        "What Is Read Again After All Else Takes No Place From Other Extra Content";
    let member = text_holding(b"", "a file only the format shows", 9);
    let inner = text_holding(b"", "a file a crypt filter deciphers", 9);
    let (directory, compiled) = databases("extra-content-read-again", &member, &inner);
    let document =
        pdf_holding_one_only_its_format_shows_and_one_its_crypt_filter_deciphers(&member, &inner);
    let scanned = |settings: &[&str]| debar_scan(&directory, &compiled.image, &document, settings);

    let both = scanned(&[]);
    assert_eq!(
        both.detections,
        [MEMBER, INNER],
        "{REQUIREMENT}: {:?}",
        both.limits_named
    );

    let mut packed = GzEncoder::new(Vec::new(), Compression::default());
    packed.write_all(&document).unwrap();
    let packed = packed.finish().unwrap();
    let kept = debar_scan(&directory, &compiled.image, &packed, &[]);
    assert_eq!(
        kept.detections,
        [MEMBER, INNER],
        "{REQUIREMENT}: in a gzip file: {:?}",
        kept.limits_named
    );

    let one_place = scanned(&["--limits.extra-content-objects=1"]);
    assert_eq!(one_place.detections, [MEMBER], "{REQUIREMENT}");
}
