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
use flate2::write::{DeflateEncoder, ZlibEncoder};
use flate2::{Compression, Decompress, FlushDecompress};
use lzma_rust2::{LzmaOptions, LzmaWriter};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:465753:SWF (uncompressed):CL_TYPE_ANY:CL_TYPE_SWF:71
0:0:435753:SWF (zlib compressed):CL_TYPE_ANY:CL_TYPE_SWF:71
0:0:5a5753:SWF (LZMA compressed):CL_TYPE_ANY:CL_TYPE_SWF:81
";
const MARKS: &str = "\
Test.Body:0:*:4d41524b2d424f4459
Test.Tail:0:*:4d41524b2d5441494c
Test.Uncompressed:11:0:465753
Test.Zlib:11:0:435753
Test.Lzma:11:0:5a5753
";
const BODY: &str = "Test.Body.UNOFFICIAL";
const TAIL: &str = "Test.Tail.UNOFFICIAL";
const UNCOMPRESSED: &str = "Test.Uncompressed.UNOFFICIAL";
const ZLIB: &str = "Test.Zlib.UNOFFICIAL";
const LZMA: &str = "Test.Lzma.UNOFFICIAL";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const VERSION: u8 = 10;
const HEADER_BYTES: usize = 8;
const PIECE: usize = 8192;
const SIZE_LIMIT: usize = 50_000;

fn databases(test: &str) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", MARKS)] {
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

fn children(found: &[Value]) -> Vec<&Value> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect()
}

fn the_child<'f>(found: &'f [Value], requirement: &str) -> &'f Value {
    let children = children(found);
    assert_eq!(children.len(), 1, "{requirement}: one child in {found:?}");
    children[0]
}

fn no_child(found: &[Value], requirement: &str) {
    assert!(
        children(found).is_empty(),
        "{requirement}: no child in {found:?}"
    );
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn body_of(length: usize) -> Vec<u8> {
    let mut body = b"MARK-BODY ".to_vec();
    let mut line = 0;
    while body.len() < length - 9 {
        body.extend_from_slice(format!("line {line} of the body, {}\n", line * 7919).as_bytes());
        line += 1;
    }
    body.truncate(length - 9);
    body.extend_from_slice(b"MARK-TAIL");
    body
}

fn header(magic: [u8; 3], declared: u32) -> Vec<u8> {
    let mut header = magic.to_vec();
    header.push(VERSION);
    header.extend_from_slice(&declared.to_le_bytes());
    header
}

fn declared_for(body: &[u8]) -> u32 {
    u32::try_from(HEADER_BYTES + body.len()).unwrap()
}

fn uncompressed(declared: u32, body: &[u8]) -> Vec<u8> {
    [header(*b"FWS", declared), body.to_vec()].concat()
}

fn zlib(body: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn raw_deflate(body: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn inflated_prefix(stream: &[u8]) -> Vec<u8> {
    let mut inflater = Decompress::new(true);
    let mut out = Vec::with_capacity(1 << 20);
    let _ = inflater.decompress_vec(stream, &mut out, FlushDecompress::Sync);
    out
}

fn cws(declared: u32, stream: &[u8]) -> Vec<u8> {
    [header(*b"CWS", declared), stream.to_vec()].concat()
}

struct Lzma {
    properties: Vec<u8>,
    data: Vec<u8>,
}

fn lzma(body: &[u8], end_marker: bool) -> Lzma {
    let mut options = LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, end_marker).unwrap();
    let mut properties = vec![writer.props()];
    properties.extend_from_slice(&options.dict_size.to_le_bytes());
    writer.write_all(body).unwrap();
    Lzma {
        properties,
        data: writer.finish().unwrap(),
    }
}

fn zws(declared: u32, stream: &Lzma) -> Vec<u8> {
    let compressed_length = u32::try_from(stream.data.len()).unwrap();
    [
        header(*b"ZWS", declared),
        compressed_length.to_le_bytes().to_vec(),
        stream.properties.clone(),
        stream.data.clone(),
    ]
    .concat()
}

fn assert_child_is(found: &[Value], expected: &[u8], requirement: &str) {
    let child = the_child(found, requirement);
    assert_eq!(
        child["sha256"],
        sha256(expected),
        "{requirement}: {child:?}"
    );
}

#[test]
fn a_compressed_flash_files_content_is_scanned_as_an_uncompressed_flash_file() {
    const REQUIREMENT: &str =
        "A Compressed Flash File's Content Is Scanned As An Uncompressed Flash File";
    let (directory, compiled) = databases("flash-content");
    let body = body_of(3000);
    let declared = declared_for(&body);
    let child = uncompressed(declared, &body);

    for (file, own) in [
        (cws(declared, &zlib(&body)), ZLIB),
        (zws(declared, &lzma(&body, true)), LZMA),
    ] {
        let found = objects(&directory, &compiled.image, &file, &[]);

        assert_eq!(found[0]["type"], "CL_TYPE_SWF", "{REQUIREMENT}");
        assert_eq!(detections(&found[0]), [own], "{REQUIREMENT}");
        let content = the_child(&found, REQUIREMENT);
        assert_eq!(content["sha256"], sha256(&child), "{REQUIREMENT}");
        assert_eq!(content["depth"], 1, "{REQUIREMENT}");
        assert_eq!(content["type"], "CL_TYPE_SWF", "{REQUIREMENT}");
        let mut seen = detections(content);
        seen.sort();
        assert_eq!(seen, [BODY, TAIL, UNCOMPRESSED], "{REQUIREMENT}");
    }

    let plain = objects(&directory, &compiled.image, &child, &[]);
    assert_eq!(plain.len(), 1, "{REQUIREMENT}: {plain:?}");
    let mut seen = detections(&plain[0]);
    seen.sort();
    assert_eq!(seen, [BODY, TAIL, UNCOMPRESSED], "{REQUIREMENT}");
}

#[test]
fn a_zlib_compressed_flash_files_body_is_everything_its_stream_inflates_to() {
    const REQUIREMENT: &str =
        "A Zlib-Compressed Flash File's Body Is Everything Its Stream Inflates To";
    let (directory, compiled) = databases("flash-zlib");
    let body = body_of(3000);
    let stream = zlib(&body);
    let found = |file: &[u8]| objects(&directory, &compiled.image, file, &[]);

    for declared in [100, 8008, 0] {
        assert_child_is(
            &found(&cws(declared, &stream)),
            &uncompressed(declared, &body),
            REQUIREMENT,
        );
    }

    let declared = declared_for(&body);
    let followed = [cws(declared, &stream), b"MARK-JUNK".to_vec(), vec![0; 100]].concat();
    assert_child_is(
        &found(&followed),
        &uncompressed(declared, &body),
        REQUIREMENT,
    );

    let mut wrong_check = stream.clone();
    let check_at = wrong_check.len() - 4;
    wrong_check[check_at..].fill(0);
    assert_child_is(
        &found(&cws(declared, &wrong_check)),
        &uncompressed(declared, &body),
        REQUIREMENT,
    );

    let half = &stream[..stream.len() / 2];
    assert_child_is(
        &found(&cws(declared, half)),
        &uncompressed(declared, &inflated_prefix(half)),
        REQUIREMENT,
    );

    let mut flushed = ZlibEncoder::new(Vec::new(), Compression::best());
    flushed.write_all(&body[..1500]).unwrap();
    flushed.flush().unwrap();
    let mut broken_midway = flushed.get_ref().clone();
    broken_midway.extend_from_slice(&[0xff; 64]);
    assert_child_is(
        &found(&cws(declared, &broken_midway)),
        &uncompressed(declared, &body[..1500]),
        REQUIREMENT,
    );

    no_child(&found(&cws(declared, &raw_deflate(&body))), REQUIREMENT);
    let mut garbage_header = stream.clone();
    garbage_header[..2].fill(0);
    no_child(&found(&cws(declared, &garbage_header)), REQUIREMENT);

    let header_alone = header(*b"FWS", 8);
    for file in [
        header(*b"CWS", 8),
        cws(8, &zlib(b"")),
        cws(8, &stream[..1]),
        cws(8, &stream[..2]),
    ] {
        assert_child_is(&found(&file), &header_alone, REQUIREMENT);
    }

    let short = found(&header(*b"CWS", 8)[..7]);
    no_child(&short, REQUIREMENT);
}

#[test]
fn an_lzma_compressed_flash_files_body_ends_at_its_declared_length() {
    const REQUIREMENT: &str = "An LZMA-Compressed Flash File's Body Ends At Its Declared Length";
    let (directory, compiled) = databases("flash-lzma");
    let body = body_of(3000);
    let declared = declared_for(&body);
    let marked = lzma(&body, true);
    let unmarked = lzma(&body, false);
    let found = |file: &[u8]| objects(&directory, &compiled.image, file, &[]);

    let body_length = u32::try_from(body.len()).unwrap();
    for (stream, whole_body) in [(&marked, declared), (&unmarked, body_length)] {
        assert_child_is(
            &found(&zws(whole_body, stream)),
            &uncompressed(whole_body, &body),
            REQUIREMENT,
        );
        for cut in [100, 2998] {
            let declared_short = u32::try_from(cut).unwrap();
            assert_child_is(
                &found(&zws(declared_short, stream)),
                &uncompressed(declared_short, &body[..cut]),
                REQUIREMENT,
            );
        }
    }
    assert_child_is(
        &found(&zws(8008, &marked)),
        &uncompressed(8008, &body),
        REQUIREMENT,
    );

    let mut wrong_compressed_length = zws(declared, &marked);
    wrong_compressed_length[8..12].copy_from_slice(&7u32.to_le_bytes());
    assert_child_is(
        &found(&wrong_compressed_length),
        &uncompressed(declared, &body),
        REQUIREMENT,
    );

    let sized = Lzma {
        properties: [
            unmarked.properties.clone(),
            u64::try_from(body.len()).unwrap().to_le_bytes().to_vec(),
        ]
        .concat(),
        data: unmarked.data.clone(),
    };
    assert_child_is(
        &found(&zws(0, &sized)),
        &uncompressed(0, &body),
        REQUIREMENT,
    );
    no_child(&found(&zws(0, &unmarked)), REQUIREMENT);

    let mut refused = zws(declared, &marked);
    refused[12] = 225;
    no_child(&found(&refused), REQUIREMENT);
    let mut huge_dictionary = zws(declared, &marked);
    huge_dictionary[13..17].fill(0xff);
    no_child(&found(&huge_dictionary), REQUIREMENT);

    let whole = zws(declared, &marked);
    for length in [11, 12] {
        no_child(&found(&whole[..length]), REQUIREMENT);
    }
    for length in [15, 17] {
        assert_child_is(
            &found(&whole[..length]),
            &header(*b"FWS", declared),
            REQUIREMENT,
        );
    }

    let mut corrupt = whole.clone();
    let middle = 17 + marked.data.len() / 2;
    for byte in &mut corrupt[middle..middle + 16] {
        *byte ^= 0xa5;
    }
    no_child(&found(&corrupt), REQUIREMENT);

    let long = body_of(100_000);
    let long_declared = declared_for(&long);
    let long_stream = lzma(&long, true);
    let mut corrupt_late = zws(long_declared, &long_stream);
    let late = 17 + long_stream.data.len() / 2;
    for byte in &mut corrupt_late[late..late + 16] {
        *byte ^= 0xa5;
    }
    let late_found = found(&corrupt_late);
    let child = the_child(&late_found, REQUIREMENT);
    let kept = usize::try_from(child["size"].as_u64().unwrap()).unwrap() - HEADER_BYTES;
    assert!(
        kept > 0 && kept.is_multiple_of(PIECE) && kept < long.len(),
        "{REQUIREMENT}: {kept} bytes kept"
    );
    assert_eq!(
        child["sha256"],
        sha256(&uncompressed(long_declared, &long[..kept])),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_compressed_flash_files_body_is_cut_to_fit_the_size_limits() {
    const REQUIREMENT: &str = "A Compressed Flash File's Body Is Cut To Fit The Size Limits";
    let (directory, compiled) = databases("flash-limits");
    let body = body_of(200_000);
    let declared = declared_for(&body);
    let limit = SIZE_LIMIT.to_string();

    for file in [
        cws(declared, &zlib(&body)),
        zws(declared, &lzma(&body, true)),
    ] {
        for options in [
            vec!["--max-file-size", limit.as_str(), "--alert-exceeds-max"],
            vec!["--max-scan-size", limit.as_str(), "--alert-exceeds-max"],
        ] {
            let found = objects(&directory, &compiled.image, &file, &options);
            let child = the_child(&found, REQUIREMENT);
            let size = usize::try_from(child["size"].as_u64().unwrap()).unwrap();
            let room = if options[0] == "--max-file-size" {
                SIZE_LIMIT
            } else {
                SIZE_LIMIT - file.len()
            };
            assert!(
                size <= room && size + PIECE > room,
                "{REQUIREMENT}: {size} bytes kept within {room} under {options:?}"
            );
            assert_eq!(
                child["sha256"],
                sha256(&uncompressed(declared, &body[..size - HEADER_BYTES])),
                "{REQUIREMENT}"
            );
            assert!(
                detections(&found[0])
                    .iter()
                    .any(|name| name.starts_with("Heuristics.Limits.Exceeded.")),
                "{REQUIREMENT}: {found:?}"
            );
        }
        let found = objects(
            &directory,
            &compiled.image,
            &file,
            &["--max-file-size", limit.as_str(), "--alert-exceeds-max"],
        );
        assert!(
            detections(&found[0])
                .iter()
                .any(|name| name == MAX_FILE_SIZE),
            "{REQUIREMENT}: {found:?}"
        );
    }
}
