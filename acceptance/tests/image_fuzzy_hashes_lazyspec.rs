#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::picture_files::{
    STUDY_GIF_FINGERPRINT, STUDY_PNG_FINGERPRINT, animated_gif, jpeg_marks, other_png,
    png_beyond_the_reference_bound, png_ending_after_its_data, second_frame_alone_gif, study_gif,
    study_pattern_png, truncated_gif, truncated_png, with_bytes_appended,
};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, release_binaries,
    scratch_directory, write_file,
};
use serde_json::{Value, json};

const FILE_TYPES: &str = "\
0:0:89504e47:PNG:CL_TYPE_ANY:CL_TYPE_PNG
0:0:474946:GIF:CL_TYPE_ANY:CL_TYPE_GIF
0:0:ffd8ff:JPEG:CL_TYPE_ANY:CL_TYPE_JPEG
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";
const PICTURE_SIGNATURES: &str = "\
Test.Picture.Png;Engine:150-255,Target:5;0;fuzzy_img#c2f9d37983298356
Test.Picture.Gif;Engine:150-255,Target:5;0;fuzzy_img#f0a70eb80155df55
Test.Picture.SecondFrame;Engine:150-255,Target:5;0;fuzzy_img#d5de40dd40d544dd
";
const BODY_SIGNATURE: &str = "Test.Body:0:*:6e6f7468696e6720686572652061742061646c\n";

fn databases(test: &str, with_picture_signatures: bool) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODY_SIGNATURE.as_bytes()).unwrap();
    if with_picture_signatures {
        write_file(&databases.join("local.ldb"), PICTURE_SIGNATURES.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn native(image: &Path, directory: &Path, file: &[u8], options: &[&str]) -> Value {
    let input = directory.join("input");
    write_file(&input, file).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .args(options)
        .arg("--image")
        .arg(image)
        .arg(&input)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn not_scanned(record: &Value) -> Vec<Value> {
    record["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| finding["kind"] == "not-scanned")
        .cloned()
        .collect()
}

fn picture_finding(cause: &str) -> Value {
    json!({"kind": "not-scanned", "what": "fact", "fact": "picture-fingerprint", "cause": cause})
}

fn detected_in(directory: &Path, image: &Path, file: &[u8]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, file).unwrap();
    comparison_report_objects(image, &[], &input, directory)
        .unwrap()
        .iter()
        .flat_map(detections)
        .collect()
}

#[test]
fn an_images_fuzzy_hash_is_matched_by_the_signatures_that_test_it() {
    const REQUIREMENT: &str = "An Image's Fuzzy Hash Is Matched By The Signatures That Test It";
    let (directory, compiled) = databases("picture-hash-matched", true);
    let detected = |file: &[u8]| detected_in(&directory, &compiled.image, file);
    assert_eq!(
        detected(&study_pattern_png()),
        ["Test.Picture.Png.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&study_gif(b"GIF89a")),
        ["Test.Picture.Gif.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&study_gif(b"GIF87a")),
        ["Test.Picture.Gif.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let archive = zip_archive(&[Member::stored("picture.png", &study_pattern_png())]);
    assert_eq!(
        detected(&archive),
        ["Test.Picture.Png.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&other_png()),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
}

#[test]
fn an_image_is_hashed_only_when_its_bytes_are_a_format_it_is_typed_as() {
    const REQUIREMENT: &str = "An Image Is Hashed Only When Its Bytes Are A Format It Is Typed As";
    let (directory, compiled) = databases("picture-hash-format", true);
    let record = native(&compiled.image, &directory, &study_gif(b"GIF90a"), &[]);
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        Vec::<Value>::new(),
        "{REQUIREMENT}: {record}"
    );
}

#[test]
fn a_damaged_image_gives_the_hash_of_what_decodes_or_none() {
    const REQUIREMENT: &str = "A Damaged Image Gives The Hash Of What Decodes, Or None";
    let (directory, compiled) = databases("picture-hash-damaged", true);
    for damaged in [
        truncated_png(),
        png_ending_after_its_data(),
        truncated_gif(),
    ] {
        assert_eq!(
            detected_in(&directory, &compiled.image, &damaged),
            Vec::<String>::new(),
            "{REQUIREMENT}"
        );
        let record = native(&compiled.image, &directory, &damaged, &[]);
        assert_eq!(
            not_scanned(&record),
            [picture_finding("damage")],
            "{REQUIREMENT}: {record}"
        );
    }
}

#[test]
fn an_image_debar_does_not_hash_leaves_its_file_not_wholly_scanned() {
    const REQUIREMENT: &str = "An Image Debar Does Not Hash Leaves Its File Not Wholly Scanned";
    let (directory, compiled) = databases("picture-hash-incomplete", true);
    for (file, cause) in [
        (truncated_png(), "damage"),
        (truncated_gif(), "damage"),
        (png_beyond_the_reference_bound(), "unsupported"),
        (jpeg_marks(), "not-built"),
    ] {
        let record = native(&compiled.image, &directory, &file, &[]);
        assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
        assert_eq!(
            not_scanned(&record),
            [picture_finding(cause)],
            "{REQUIREMENT}: {record}"
        );
    }
}

#[test]
fn an_image_is_decoded_only_when_a_loaded_signature_tests_its_hash() {
    const REQUIREMENT: &str = "An Image Is Decoded Only When A Loaded Signature Tests Its Hash";
    let (directory, compiled) = databases("picture-hash-unloaded", false);
    let record = native(&compiled.image, &directory, &truncated_png(), &[]);
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        Vec::<Value>::new(),
        "{REQUIREMENT}: {record}"
    );
}

#[test]
fn a_picture_larger_than_memory_picture_allows_is_not_decoded_and_the_setting_is_named() {
    const REQUIREMENT: &str =
        "A Picture Larger Than memory.picture Allows Is Not Decoded, And The Setting Is Named";
    let (directory, compiled) = databases("picture-hash-memory", true);
    let record = native(
        &compiled.image,
        &directory,
        &study_pattern_png(),
        &["--memory.picture=1KiB"],
    );
    assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        [json!({"kind": "not-scanned", "limit": "picture", "setting": "memory.picture"})],
        "{REQUIREMENT}: {record}"
    );
}

#[test]
fn matching_picture_hashes_off_decodes_no_picture_and_names_each_one() {
    const REQUIREMENT: &str = "matching.picture-hashes Off Decodes No Picture And Names Each One";
    let (directory, compiled) = databases("picture-hash-off", true);
    let record = native(
        &compiled.image,
        &directory,
        &study_pattern_png(),
        &["--matching.picture-hashes=false"],
    );
    assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
    assert_eq!(
        not_scanned(&record),
        [json!({
            "kind": "not-scanned",
            "what": "fact",
            "fact": "picture-fingerprint",
            "cause": "setting",
            "setting": "matching.picture-hashes"
        })],
        "{REQUIREMENT}: {record}"
    );
}

#[test]
fn an_image_is_hashed_from_its_first_picture_whatever_follows_it() {
    const REQUIREMENT: &str = "An Image Is Hashed From Its First Picture Whatever Follows It";
    let (directory, compiled) = databases("picture-hash-first-picture", true);
    let detected = |file: &[u8]| detected_in(&directory, &compiled.image, file);
    assert_eq!(
        detected(&second_frame_alone_gif()),
        ["Test.Picture.SecondFrame.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&animated_gif()),
        ["Test.Picture.Gif.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&with_bytes_appended(&study_pattern_png())),
        ["Test.Picture.Png.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&with_bytes_appended(&study_gif(b"GIF89a"))),
        ["Test.Picture.Gif.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn an_images_hash_is_the_same_on_every_platform() {
    const REQUIREMENT: &str = "An Image's Hash Is The Same On Every Platform";
    let (directory, compiled) = databases("picture-hash-platform", true);
    let detected = |file: &[u8]| detected_in(&directory, &compiled.image, file);
    let architecture = std::env::consts::ARCH;
    assert!(
        PICTURE_SIGNATURES.contains(STUDY_PNG_FINGERPRINT)
            && PICTURE_SIGNATURES.contains(STUDY_GIF_FINGERPRINT),
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected(&study_pattern_png()),
        ["Test.Picture.Png.UNOFFICIAL"],
        "{REQUIREMENT}: {architecture}"
    );
    assert_eq!(
        detected(&study_gif(b"GIF89a")),
        ["Test.Picture.Gif.UNOFFICIAL"],
        "{REQUIREMENT}: {architecture}"
    );
}
