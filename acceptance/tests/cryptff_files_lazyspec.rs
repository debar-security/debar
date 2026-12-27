#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;

use acceptance::cryptff_file::{HEADER_BYTES, MARK, cryptff_file};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";

fn databases(test: &str) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, &["--every-match"], &input, directory).unwrap()
}

fn scanned(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Value {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    native_scan(image, settings, &input).unwrap()
}

#[test]
fn what_a_cryptff_file_holds_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "What A CryptFF File Holds Is Scanned As One Object";
    let (directory, compiled) = databases("cryptff-content");
    let text = b"a program holding MEMBERBODY\n".repeat(1_000);
    let nested = cryptff_file(&text);

    for contents in [text.as_slice(), &nested] {
        let found = objects(&directory, &compiled.image, &cryptff_file(contents));
        assert_eq!(found[0]["type"], "CL_TYPE_CRYPTFF", "{REQUIREMENT}");
        assert_eq!(found[1]["parent"], found[0]["id"], "{REQUIREMENT}");
        assert_eq!(
            found[1]["sha256"],
            lowercase_hex(&Sha256::digest(contents)),
            "{REQUIREMENT}"
        );
        let last = found.last().unwrap();
        assert_eq!(detections(last), [MEMBER], "{REQUIREMENT}");
    }

    let too_deep = scanned(
        &directory,
        &compiled.image,
        &cryptff_file(&cryptff_file(b"words and words")),
        &["--limits.depth=2"],
    );
    assert_eq!(
        too_deep["verdict"], "incomplete",
        "{REQUIREMENT}: {too_deep}"
    );
    assert!(
        named_in(&too_deep).contains(&"depth".to_owned()),
        "{REQUIREMENT}: {too_deep}"
    );
}

fn named_in(record: &Value) -> Vec<String> {
    record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            let name = finding.get("what").or(finding.get("limit")).unwrap();
            name.as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn a_cryptff_file_is_named_though_what_it_holds_is_scanned() {
    const REQUIREMENT: &str = "A CryptFF File Is Named Though What It Holds Is Scanned";
    let (directory, compiled) = databases("cryptff-named");
    for (contents, verdict) in [
        (&b"words and words"[..], "incomplete"),
        (b"a program holding MEMBERBODY", "detected"),
    ] {
        let record = scanned(&directory, &compiled.image, &cryptff_file(contents), &[]);
        assert_eq!(record["verdict"], verdict, "{REQUIREMENT}: {record}");
        assert_eq!(
            named_in(&record),
            ["cryptff-file"],
            "{REQUIREMENT}: {record}"
        );
        assert_eq!(
            record["findings"][0]["cause"], "not-built",
            "{REQUIREMENT}: {record}"
        );
    }
}

#[test]
fn a_cryptff_file_cut_within_its_header_is_named_as_damaged() {
    const REQUIREMENT: &str = "A CryptFF File Cut Within Its Header Is Named As Damaged";
    let (directory, compiled) = databases("cryptff-cut");
    let whole = cryptff_file(b"");
    for (length, is_cut) in [
        (MARK.len(), true),
        (HEADER_BYTES - 1, true),
        (HEADER_BYTES, false),
    ] {
        let record = scanned(&directory, &compiled.image, &whole[..length], &[]);
        assert_eq!(
            named_in(&record).contains(&"damaged-structure".to_owned()),
            is_cut,
            "{REQUIREMENT}: {length}: {record}"
        );
    }
}
