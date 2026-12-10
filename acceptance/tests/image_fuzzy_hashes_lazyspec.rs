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
const PNG_HASH: &str = "c2f9d37983298356";
const GIF_HASH: &str = "f0a70eb80155df55";
const PICTURE_SIGNATURES: &str = "\
Test.Picture.Png;Engine:150-255,Target:5;0;fuzzy_img#c2f9d37983298356
Test.Picture.Gif;Engine:150-255,Target:5;0;fuzzy_img#f0a70eb80155df55
Test.Picture.Other;Engine:150-255,Target:5;0;fuzzy_img#0123456789abcdef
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

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut low, mut high) = (1_u32, 0_u32);
    for byte in bytes {
        low = (low + u32::from(*byte)) % 65521;
        high = (high + low) % 65521;
    }
    (high << 16) | low
}

fn chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let body = [kind, data].concat();
    [
        &(data.len() as u32).to_be_bytes()[..],
        &body,
        &crc32(&body).to_be_bytes(),
    ]
    .concat()
}

fn stored_zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = data.chunks(65535).collect();
    for (index, block) in blocks.iter().enumerate() {
        out.push(u8::from(index == blocks.len() - 1));
        let length = block.len() as u16;
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn png(width: u32, height: u32, rows: &[u8]) -> Vec<u8> {
    let header = [
        &width.to_be_bytes()[..],
        &height.to_be_bytes(),
        &[8, 2, 0, 0, 0],
    ]
    .concat();
    [
        &b"\x89PNG\r\n\x1a\n"[..],
        &chunk(b"IHDR", &header),
        &chunk(b"IDAT", &stored_zlib(rows)),
        &chunk(b"IEND", &[]),
    ]
    .concat()
}

fn study_pattern_png() -> Vec<u8> {
    let mut rows = Vec::new();
    for y in 0..64_u32 {
        rows.push(0);
        for x in 0..96_u32 {
            let red = 127.5 + 127.5 * (f64::from(x) / 96.0 * 6.0).sin();
            let green = 127.5 + 127.5 * (f64::from(y) / 64.0 * 5.0).cos();
            rows.extend([red as u8, green as u8, ((x * 7 + y * 13) % 256) as u8]);
        }
    }
    png(96, 64, &rows)
}

fn lzw(indices: &[u32], min_code_size: u32) -> Vec<u8> {
    let clear = 1 << min_code_size;
    let run = (1 << min_code_size) - 2;
    let mut codes = Vec::new();
    for (index, value) in indices.iter().enumerate() {
        if index % run == 0 {
            codes.push(clear);
        }
        codes.push(*value);
    }
    codes.push(clear + 1);
    let (mut out, mut gathered, mut bits) = (Vec::new(), 0_u64, 0_u32);
    for code in codes {
        gathered |= u64::from(code) << bits;
        bits += min_code_size + 1;
        while bits >= 8 {
            out.push(gathered as u8);
            gathered >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(gathered as u8);
    }
    out
}

fn study_gif(mark: &[u8]) -> Vec<u8> {
    let mut out = mark.to_vec();
    out.extend_from_slice(&[96, 0, 64, 0, 0x87, 0, 0]);
    for index in 0..=255_u8 {
        out.extend_from_slice(&[index, index.wrapping_mul(3), index.wrapping_mul(7)]);
    }
    out.extend_from_slice(&[0x2c, 0, 0, 0, 0, 96, 0, 64, 0, 0, 8]);
    let indices: Vec<u32> = (0..64)
        .flat_map(|y| (0..96).map(move |x| (x * 5 + y * 3) % 256))
        .collect();
    for part in lzw(&indices, 8).chunks(255) {
        out.push(part.len() as u8);
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&[0, 0x3b]);
    out
}

fn truncated_png() -> Vec<u8> {
    let whole = study_pattern_png();
    let data = whole
        .windows(4)
        .position(|window| window == b"IDAT")
        .unwrap();
    whole[..data + 4 + 2000].to_vec()
}

fn png_ending_after_its_data() -> Vec<u8> {
    let whole = study_pattern_png();
    let end = whole
        .windows(4)
        .position(|window| window == b"IEND")
        .unwrap();
    whole[..end - 4].to_vec()
}

fn truncated_gif() -> Vec<u8> {
    let whole = study_gif(b"GIF89a");
    whole[..whole.len() * 2 / 3].to_vec()
}

fn png_beyond_the_reference_bound() -> Vec<u8> {
    let header = [
        &20_000_u32.to_be_bytes()[..],
        &20_000_u32.to_be_bytes(),
        &[8, 2, 0, 0, 0],
    ]
    .concat();
    [
        &b"\x89PNG\r\n\x1a\n"[..],
        &chunk(b"IHDR", &header),
        &chunk(b"IDAT", &stored_zlib(&[0; 64])),
        &chunk(b"IEND", &[]),
    ]
    .concat()
}

fn jpeg() -> Vec<u8> {
    [
        &[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10][..],
        b"JFIF\0",
        &[1, 1, 0, 0, 1, 0, 1, 0, 0, 0xff, 0xd9],
    ]
    .concat()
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
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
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
    assert_eq!(PNG_HASH, "c2f9d37983298356");
    assert_eq!(GIF_HASH, "f0a70eb80155df55");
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
    let mut other_rows = vec![0_u8; 64 * (1 + 96 * 3)];
    for (index, byte) in other_rows.iter_mut().enumerate() {
        *byte = if index % (1 + 96 * 3) == 0 {
            0
        } else {
            (index % 251) as u8
        };
    }
    assert_eq!(
        detected(&png(96, 64, &other_rows)),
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
        (jpeg(), "not-built"),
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
        [
            json!({"kind": "not-scanned", "limit": "picture-hashes", "setting": "matching.picture-hashes"})
        ],
        "{REQUIREMENT}: {record}"
    );
}
