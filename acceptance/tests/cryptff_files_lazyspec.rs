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

    let harmless = scanned(
        &directory,
        &compiled.image,
        &cryptff_file(b"words and words"),
        &[],
    );
    assert_eq!(harmless["verdict"], "clean", "{REQUIREMENT}: {harmless}");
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
}

#[test]
fn a_cryptff_file_cut_within_its_header_is_named_as_damaged() {
    const REQUIREMENT: &str = "A CryptFF File Cut Within Its Header Is Named As Damaged";
    let (directory, compiled) = databases("cryptff-cut");
    let whole = cryptff_file(b"");
    for (length, verdict) in [
        (MARK.len(), "incomplete"),
        (HEADER_BYTES - 1, "incomplete"),
        (HEADER_BYTES, "clean"),
    ] {
        let record = scanned(&directory, &compiled.image, &whole[..length], &[]);
        assert_eq!(
            record["verdict"], verdict,
            "{REQUIREMENT}: {length}: {record}"
        );
        if verdict == "incomplete" {
            assert_eq!(
                record["findings"][0]["limit"], "damaged-structure",
                "{REQUIREMENT}: {length}: {record}"
            );
        }
    }
}
