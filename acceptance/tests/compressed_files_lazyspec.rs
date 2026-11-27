#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const BZIP2_TEXT: &[u8] = b"plain text of a bzip2 file .... MEMBERBODY ....\n";
const BZIP2_STREAM: &str = "425a6839314159265359e242556e000016df80401040011000160290203325c45020002229e2834699ea9ea1fa9a141a346832034745add85e87ea269d21110c2376687fd56a5c09b6136532e6722ee48a70a121c484aadc";
const SECOND_BZIP2_STREAM: &str = "425a68393141592653595be223a2000012d78040104001162194602e039c0020003141a3468320342234007a803430974d1e5a4a790022d31416b9df45bea7113dec3fe2ee48a70a120b7c447440";
const TWO_BLOCK_STREAM: &str = "425a683131415926535928e7cfbc0061a30400300020003080291942505aa1282e6282b24ca6b3ff35926800272dbf008020800220006c052040664b88a04000a8a69a0006834d0455340d0c8d34342f2e9710a711b7711d4b4d05015094c050150a5615176a2c6687a01631224c794e0a209a7c5dc914e14242b9555930";
const FIRST_BLOCK_CHECK_AT: usize = 10;
const PIECE: usize = 8192;
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";

fn databases(test: &str) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)] {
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

fn gzip(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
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

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn the_child(found: &[Value]) -> &Value {
    let children: Vec<&Value> = found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect();
    assert_eq!(children.len(), 1, "one child in {found:?}");
    children[0]
}

fn two_blocks() -> Vec<u8> {
    let mut contents = b"AB".repeat(60_000);
    contents.extend_from_slice(BZIP2_TEXT);
    contents
}

#[test]
fn a_gzip_files_content_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "A Gzip File's Content Is Scanned As One Object";
    let (directory, compiled) = databases("gzip-content");
    let first = text_holding(b"nothing", "the first member", 50);
    let second = text_holding(b"MEMBERBODY", "the second member", 50);
    let file = [gzip(&first), gzip(&second)].concat();

    let found = objects(&directory, &compiled.image, &file, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_GZ", "{REQUIREMENT}");
    let content = the_child(&found);
    assert_eq!(
        content["sha256"],
        sha256(&[first, second].concat()),
        "{REQUIREMENT}"
    );
    assert_eq!(content["depth"], 1, "{REQUIREMENT}");
    assert_eq!(content["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        detections(content),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_damaged_gzip_file_is_scanned_as_what_it_decodes_to_before_the_damage() {
    const REQUIREMENT: &str =
        "A Damaged Gzip File Is Scanned As What It Decodes To Before The Damage";
    let (directory, compiled) = databases("gzip-damaged");
    let first = text_holding(b"MEMBERBODY", "a member whose check value is wrong", 50);
    let mut wrong_check = gzip(&first);
    let check_at = wrong_check.len() - 8;
    wrong_check[check_at] ^= 0xff;
    let after = gzip(&text_holding(
        b"INNERBODYTEXT",
        "a member never reached",
        50,
    ));
    let long = text_holding(b"MEMBERBODY", "a long member", 20_000);
    let whole = gzip(&long);
    let cut_short = &whole[..whole.len() / 2];
    let mut reserved_flag = gzip(&first);
    reserved_flag[3] = 0x20;

    let checked = objects(
        &directory,
        &compiled.image,
        &[wrong_check, after].concat(),
        &[],
    );
    let cut = objects(&directory, &compiled.image, cut_short, &[]);
    let unreadable = objects(&directory, &compiled.image, &reserved_flag, &[]);

    assert_eq!(
        the_child(&checked)["sha256"],
        sha256(&first),
        "{REQUIREMENT}"
    );
    let partial = the_child(&cut);
    let length = usize::try_from(partial["size"].as_u64().unwrap()).unwrap();
    assert!(length > 0 && length < long.len(), "{REQUIREMENT}: {length}");
    assert_eq!(partial["sha256"], sha256(&long[..length]), "{REQUIREMENT}");
    assert_eq!(unreadable.len(), 1, "{REQUIREMENT}: {unreadable:?}");
}

#[test]
fn a_bzip2_files_content_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "A Bzip2 File's Content Is Scanned As One Object";
    let (directory, compiled) = databases("bzip2-content");
    let file = [hex(BZIP2_STREAM), hex(SECOND_BZIP2_STREAM)].concat();

    let found = objects(&directory, &compiled.image, &file, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_BZ", "{REQUIREMENT}");
    let content = the_child(&found);
    assert_eq!(content["sha256"], sha256(BZIP2_TEXT), "{REQUIREMENT}");
    assert_eq!(content["depth"], 1, "{REQUIREMENT}");
    assert_eq!(
        detections(content),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let whole = objects(&directory, &compiled.image, &hex(TWO_BLOCK_STREAM), &[]);
    assert_eq!(
        the_child(&whole)["sha256"],
        sha256(&two_blocks()),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_damaged_bzip2_file_is_scanned_as_the_whole_8192_byte_pieces_decoded_before_the_damage() {
    const REQUIREMENT: &str =
        "A Damaged Bzip2 File Is Scanned As The Whole 8,192-Byte Pieces Decoded Before The Damage";
    let (directory, compiled) = databases("bzip2-damaged");
    let stream = hex(TWO_BLOCK_STREAM);
    let mut wrong_check = stream.clone();
    wrong_check[FIRST_BLOCK_CHECK_AT] ^= 0xff;
    let cut_short = &stream[..stream.len() - 12];
    let contents = two_blocks();
    let first_pieces = 12 * PIECE;

    let checked = objects(&directory, &compiled.image, &wrong_check, &[]);
    let cut = objects(&directory, &compiled.image, cut_short, &[]);

    for (found, case) in [(&checked, "a wrong check value"), (&cut, "cut short")] {
        let content = the_child(found);
        assert_eq!(content["size"], first_pieces, "{REQUIREMENT}: {case}");
        assert_eq!(
            content["sha256"],
            sha256(&contents[..first_pieces]),
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn a_compressed_file_whose_content_is_over_a_size_limit_has_its_content_skipped() {
    const REQUIREMENT: &str =
        "A Compressed File Whose Content Is Over A Size Limit Has Its Content Skipped";
    let (directory, compiled) = databases("compressed-over-limit");
    let large = gzip(&text_holding(b"MEMBERBODY", "a large member", 2_000));
    let small = gzip(&text_holding(b"MEMBERBODY", "a small member", 20));
    let limited = ["--max-file-size", "20000", "--alert-exceeds-max"];

    let over = objects(&directory, &compiled.image, &large, &limited);
    let within = objects(&directory, &compiled.image, &small, &limited);
    let bzip2_over = objects(
        &directory,
        &compiled.image,
        &hex(TWO_BLOCK_STREAM),
        &["--max-scan-size", "50000"],
    );

    assert_eq!(over.len(), 1, "{REQUIREMENT}: {over:?}");
    assert_eq!(detections(&over[0]), [MAX_FILE_SIZE], "{REQUIREMENT}");
    assert_eq!(
        detections(the_child(&within)),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(bzip2_over.len(), 1, "{REQUIREMENT}: {bzip2_over:?}");
}
