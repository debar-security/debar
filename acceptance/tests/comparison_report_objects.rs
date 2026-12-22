#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::Path;

use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR\n";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const DETECTED_MEMBER: &[u8] = b"a member holding MEMBERBODY in its text\n";
const CLEAN_MEMBER: &[u8] = b"a member with nothing to find\n";

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn archive() -> Vec<u8> {
    tar_archive(&[
        Entry::file("detected.txt", DETECTED_MEMBER),
        Entry::file("clean.txt", CLEAN_MEMBER),
        Entry::file("again/clean.txt", CLEAN_MEMBER),
    ])
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn exported(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            (name, std::fs::read(&path).unwrap())
        })
        .collect()
}

fn reported_hashes(found: &[Value]) -> Vec<String> {
    let mut hashes: Vec<String> = found
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect();
    hashes.sort();
    hashes.dedup();
    hashes
}

#[test]
fn every_reported_object_is_written_to_the_objects_directory_named_by_its_sha256() {
    let (directory, compiled) = databases("objects-every-reported-object");
    let input = directory.join("input.tar");
    write_file(&input, &archive()).unwrap();
    let objects = directory.join("objects");
    std::fs::create_dir(&objects).unwrap();

    let found = comparison_report_objects(
        &compiled.image,
        &["--objects", objects.to_str().unwrap(), "--every-match"],
        &input,
        &directory,
    )
    .unwrap();

    let written = exported(&objects);
    assert_eq!(
        written.keys().cloned().collect::<Vec<_>>(),
        reported_hashes(&found)
    );
    for (name, contents) in &written {
        assert_eq!(&sha256(contents), name);
    }
    assert_eq!(written[&sha256(DETECTED_MEMBER)], DETECTED_MEMBER);
    assert_eq!(written[&sha256(CLEAN_MEMBER)], CLEAN_MEMBER);
    assert_eq!(written[&sha256(&archive())], archive());
}

#[test]
fn writing_the_objects_leaves_the_report_unchanged() {
    let (directory, compiled) = databases("objects-report-unchanged");
    let input = directory.join("input.tar");
    write_file(&input, &archive()).unwrap();
    let objects = directory.join("objects");
    std::fs::create_dir(&objects).unwrap();
    let plain = directory.join("plain");
    std::fs::create_dir(&plain).unwrap();

    let without =
        comparison_report_objects(&compiled.image, &["--every-match"], &input, &plain).unwrap();
    let with = comparison_report_objects(
        &compiled.image,
        &["--objects", objects.to_str().unwrap(), "--every-match"],
        &input,
        &directory,
    )
    .unwrap();

    assert_eq!(with, without);
    assert!(
        with.iter()
            .any(|object| detections(object) == ["Test.Member.UNOFFICIAL"]
                && object["parent"] == with[0]["id"]),
        "{with:?}"
    );
}

#[test]
fn an_objects_directory_that_cannot_be_written_fails_the_command() {
    let (directory, compiled) = databases("objects-directory-missing");
    let input = directory.join("input.tar");
    write_file(&input, &archive()).unwrap();
    let missing = directory.join("no-such-directory");

    let output = std::process::Command::new(&release_binaries().unwrap().debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(&compiled.image)
        .arg("--objects")
        .arg(&missing)
        .arg(&input)
        .arg(directory.join("report.jsonl"))
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no-such-directory"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!directory.join("report.jsonl").exists());
}

#[test]
fn a_scan_stopped_by_its_time_limit_before_any_detection_names_the_limit_in_its_report() {
    let (directory, compiled) = databases("comparison-report-limits");
    let input = directory.join("input.tar");
    let mut clean_and_long = CLEAN_MEMBER.repeat(16 * 1024);
    clean_and_long.truncate(256 * 1024);
    write_file(
        &input,
        &tar_archive(&[
            Entry::file("long.txt", &clean_and_long),
            Entry::file("detected.txt", DETECTED_MEMBER),
        ]),
    )
    .unwrap();

    let stopped = comparison_report_objects(
        &compiled.image,
        &["--every-match", "--max-scan-time", "1"],
        &input,
        &directory,
    )
    .unwrap();
    let finished =
        comparison_report_objects(&compiled.image, &["--every-match"], &input, &directory).unwrap();

    assert_eq!(stopped[0]["verdict"], "nothing_found");
    assert!(stopped.iter().all(|object| detections(object).is_empty()));
    assert_eq!(stopped[0]["limits"], serde_json::json!(["scan-time"]));
    assert_eq!(finished[0]["limits"], serde_json::json!([]));
}
