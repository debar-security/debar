#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_scan,
    native_scan_within_memory, scratch_directory, write_file,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
const SIGNATURES: &str = "\
Test.Text:7:*:68656c6c6f20776f726c64
Test.TextAt5:7:5:68656c6c6f
Test.TextAsWritten:7:*:536f6d65202020
Test.AnyLowercased:0:*:736f6d652068656c6c6f
Test.AnyAsWritten:0:*:536f6d65202020
Test.TwoSpaces:7:*:7820207a
Test.TextNearTheEnd:7:EOF-20:2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a
";
const LONGEST_TEXT_PART: usize = 16;
const TEXT_PIECE: usize = 131_072 + LONGEST_TEXT_PART;
const LARGEST_NORMALISED: usize = 20 * 1024 * 1024;
const LARGEST_FILE: usize = 100 * 1024 * 1024;
const MOST_KIBIBYTES: u64 = 512 * 1024;

fn databases(test: &str, extra: &[(&str, &str)]) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", SIGNATURES)];
    files.extend_from_slice(extra);
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn top_level(directory: &Path, image: &Path, contents: &[u8]) -> Value {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, &["--every-match"], &input, directory)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

fn sorted_detections(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names
}

fn names_found(record: &Value) -> Vec<String> {
    let mut names: Vec<String> = record["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn unofficial(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names
        .iter()
        .map(|name| format!("{name}.UNOFFICIAL"))
        .collect();
    names.sort();
    names
}

#[test]
fn text_is_matched_through_its_normalised_text() {
    const REQUIREMENT: &str = "Text Is Matched Through Its Normalised Text";
    let (directory, compiled) = databases("plain-text-normalised", &[]);
    let text = b"Some   HELLO \t\r\n  W\xe9ORLD, said the text.\n";

    let scanned = top_level(&directory, &compiled.image, text);

    assert_eq!(scanned["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        sorted_detections(&scanned),
        unofficial(&[
            "Test.Text",
            "Test.TextAt5",
            "Test.AnyLowercased",
            "Test.AnyAsWritten"
        ]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_hash_of_the_normalised_text_detects_the_text_file() {
    const REQUIREMENT: &str = "A Hash Of The Normalised Text Detects The Text File";
    let normalised: &[u8] = b"a text file listed by the hash of its normalised text ";
    let listed = format!(
        "{}:{}:Test.NormalisedHash\n",
        lowercase_hex(&Sha256::digest(normalised)),
        normalised.len()
    );
    let (directory, compiled) = databases("plain-text-hash", &[("local.hsb", &listed)]);
    let text = b"A TEXT FILE\tlisted by\t\tthe hash of\r\nits normalised text\n";

    let scanned = top_level(&directory, &compiled.image, text);

    assert_eq!(
        detections(&scanned),
        ["Test.NormalisedHash.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn whitespace_starts_afresh_every_131_072_bytes_plus_the_longest_part_of_a_signature_for_text() {
    const REQUIREMENT: &str = "Whitespace Starts Afresh Every 131,072 Bytes Plus The Longest Part Of A Signature For Text";
    let (directory, compiled) = databases("plain-text-pieces", &[]);
    let run_across = |before: usize| [vec![b'x'; before], b"  z\n".to_vec()].concat();

    let across = top_level(&directory, &compiled.image, &run_across(TEXT_PIECE - 1));
    let before = top_level(&directory, &compiled.image, &run_across(TEXT_PIECE - 2));
    let twice = top_level(
        &directory,
        &compiled.image,
        &[run_across(TEXT_PIECE - 1), run_across(TEXT_PIECE - 4)].concat(),
    );

    assert_eq!(
        detections(&across),
        ["Test.TwoSpaces.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(detections(&before).is_empty(), "{REQUIREMENT}");
    assert_eq!(
        detections(&twice),
        ["Test.TwoSpaces.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

fn names_detected(result: &Value) -> Vec<String> {
    let mut names: Vec<String> = result["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn text_of_any_size_the_file_size_admits_is_matched_through_its_normalised_text() {
    const REQUIREMENT: &str =
        "Text Of Any Size limits.file-size Admits Is Matched Through Its Normalised Text";
    let (directory, compiled) = databases("plain-text-any-size", &[]);
    let log_ending = |length: usize, ending: &[u8]| {
        let line = b"2026-12-22 10:15:01 INFO  request served in 12 ms\n";
        let mut log = line.repeat(length.div_ceil(line.len()));
        log.truncate(length - ending.len());
        log.extend_from_slice(ending);
        log
    };
    for (length, settings) in [
        (LARGEST_FILE, [].as_slice()),
        (LARGEST_FILE + 1, &["--limits.file-size=101MiB"]),
    ] {
        for (ending, verdict, names) in [
            (
                b"HELLO   WORLD\n",
                "detected",
                ["Test.Text.UNOFFICIAL"].as_slice(),
            ),
            (b"GOODBYE WORLD\n", "clean", &[]),
        ] {
            let input = directory.join("log");
            write_file(&input, &log_ending(length, ending)).unwrap();
            let result =
                native_scan_within_memory(MOST_KIBIBYTES, &compiled.image, settings, &input)
                    .unwrap();
            assert_eq!(result["verdict"], verdict, "{REQUIREMENT}: {result}");
            assert_eq!(names_detected(&result), names, "{REQUIREMENT}: {result}");
        }
    }
}

#[test]
fn the_comparison_report_does_not_normalise_text_larger_than_20_mebibytes() {
    const REQUIREMENT: &str = "The Comparison Report Does Not Normalise Text Larger Than 20 MiB";
    let (directory, compiled) = databases("plain-text-largest", &[]);
    let text_of = |length: usize| {
        let mut text = b"Some   hello world ".to_vec();
        text.resize(length, b'.');
        text
    };

    let largest = top_level(&directory, &compiled.image, &text_of(LARGEST_NORMALISED));
    let beyond = top_level(
        &directory,
        &compiled.image,
        &text_of(LARGEST_NORMALISED + 1),
    );

    assert_eq!(
        sorted_detections(&largest),
        unofficial(&[
            "Test.Text",
            "Test.TextAt5",
            "Test.AnyLowercased",
            "Test.AnyAsWritten"
        ]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        detections(&beyond),
        ["Test.AnyAsWritten.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(largest["limits"], json!([]), "{REQUIREMENT}");
    assert_eq!(
        beyond["limits"],
        json!(["normalised-text-size"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn text_found_to_be_a_web_page_is_not_matched_through_normalised_text() {
    const REQUIREMENT: &str = "Text Found To Be A Web Page Is Not Matched Through Normalised Text";
    let (directory, compiled) = databases("plain-text-page", &[]);
    let mut page = b"Some   \xe9 HELLO WORLD ".to_vec();
    page.resize(2_000, b'.');
    page.extend_from_slice(b"<html><body>a page after all</body></html>\n");

    let scanned = top_level(&directory, &compiled.image, &page);

    assert_eq!(scanned["type"], "CL_TYPE_HTML", "{REQUIREMENT}");
    assert_eq!(
        detections(&scanned),
        ["Test.AnyAsWritten.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_database_that_trusts_the_normalised_text_drops_what_is_found_there_only_where_it_is_hashed() {
    const REQUIREMENT: &str = "A Database That Trusts The Normalised Text Drops What Is Found There Only Where It Is Hashed";
    const TEXT: &[u8] = b"Trusted   WORDS in\ta text\n";
    const NORMALISED: &[u8] = b"trusted words in a text ";
    const NOT_PLACED_FROM_THE_END: &str = "\
Test.Lowercased:7:*:776f726473
Test.LowercasedInAnyKind:0:*:776f726473
Test.AsWritten:0:*:574f524453
Test.EndOfAnyKind:0:EOF-4:6e6f7468657265
";
    const LOGICAL: &str = "\
Test.Logical;Engine:51-255,Target:7;0;776f726473
Test.Expression;Engine:51-255,Target:7;0&1;776f726473;EOF-20,20:0/w[o]rds/
";
    const EVERY: &[&str] = &[
        "Test.AsWritten",
        "Test.Expression",
        "Test.Logical",
        "Test.Lowercased",
        "Test.LowercasedInAnyKind",
    ];
    const IN_THE_TEXT: &[&str] = &["Test.AsWritten"];
    const END_OF_TEXT: &str = "Test.EndOfText:7:EOF-4:6e6f7468657265\n";
    const LOGICAL_END_OF_TEXT: &str =
        "Test.LogicalEnd;Engine:51-255,Target:7;0;EOF-4:6e6f7468657265\n";
    let sfp = |trusted: &[u8]| {
        format!(
            "{}:{}:Test.Listed:73\n",
            lowercase_hex(&Sha256::digest(trusted)),
            trusted.len()
        )
    };
    let unwanted: &[&str] = &["--matching.potentially-unwanted=true"];

    for (trusted, added, settings, reported) in [
        (NORMALISED, None, &[][..], EVERY),
        (
            NORMALISED,
            Some(("own.ndb", END_OF_TEXT)),
            &[][..],
            IN_THE_TEXT,
        ),
        (
            NORMALISED,
            Some(("own.ldb", LOGICAL_END_OF_TEXT)),
            &[],
            IN_THE_TEXT,
        ),
        (NORMALISED, Some(("own.ndu", END_OF_TEXT)), &[], EVERY),
        (
            NORMALISED,
            Some(("own.ndu", END_OF_TEXT)),
            unwanted,
            IN_THE_TEXT,
        ),
        (
            NORMALISED,
            Some(("own.ldu", LOGICAL_END_OF_TEXT)),
            unwanted,
            IN_THE_TEXT,
        ),
        (TEXT, None, &[], &[]),
        (TEXT, Some(("own.ndb", END_OF_TEXT)), &[], &[]),
        (b"another text", None, &[], EVERY),
        (b"another text", Some(("own.ndb", END_OF_TEXT)), &[], EVERY),
    ] {
        let directory = scratch_directory("plain-text-trusted-form").unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let listed = sfp(trusted);
        for (name, contents) in [
            ("types.ftm", FILE_TYPES),
            ("local.ndb", NOT_PLACED_FROM_THE_END),
            ("local.ldb", LOGICAL),
            ("local.sfp", &listed),
        ]
        .into_iter()
        .chain(added)
        {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        let input = directory.join("input");
        write_file(&input, TEXT).unwrap();
        let every_match = [settings, &["--matching.every-match=true"]].concat();
        let context = format!(
            "{REQUIREMENT}: {} trusted, {added:?}, {settings:?}",
            String::from_utf8_lossy(trusted)
        );

        let scanned = native_scan(&compiled.image, &every_match, &input).unwrap();
        let first = native_scan(&compiled.image, settings, &input).unwrap();

        assert_eq!(names_found(&scanned), unofficial(reported), "{context}");
        let verdict = if reported.is_empty() {
            "clean"
        } else {
            "detected"
        };
        assert_eq!(scanned["verdict"], verdict, "{context}");
        assert_eq!(first["verdict"], verdict, "{context}");
    }
}
