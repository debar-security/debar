#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use crafted::{LzmaSymbols, cws as flash_cws, lcg, stored_zlib, zws as flash_zws};
use flate2::write::{DeflateEncoder, ZlibEncoder};
use flate2::{Compression, Decompress, FlushDecompress};
use lzma_rust2::{LzmaOptions, LzmaWriter};
use serde_json::{Value, json};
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
const EVERY_OBJECT_DIGESTED: &str =
    "0000000000000000000000000000000000000000000000000000000000000000:*:Test.Digested:73\n";
const BODY: &str = "Test.Body.UNOFFICIAL";
const TAIL: &str = "Test.Tail.UNOFFICIAL";
const UNCOMPRESSED: &str = "Test.Uncompressed.UNOFFICIAL";
const ZLIB: &str = "Test.Zlib.UNOFFICIAL";
const LZMA: &str = "Test.Lzma.UNOFFICIAL";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const FLASH_READING_OFF: &[u8] = b"DOCUMENT:0x7BF\n";
const VERSION: u8 = 10;
const HEADER_BYTES: usize = 8;
const PIECE: usize = 8192;
const SIZE_LIMIT: usize = 50_000;
const DICTIONARY: u32 = 1 << 16;
const END_OF_DATA_CASES: &[&str] = &["e_", "t_cut", "k_", "c09"];
const CORRUPT_DATA_CASES: &[&str] = &["c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08"];
const SIZE_LIMIT_CASES: &[&str] = &["l0", "z0"];
const FAR_MATCH_FROM: usize = 1_200_000;
const FAR_MATCH_DISTANCE: usize = 1_100_000;
const FAR_MATCH_LENGTH: usize = 200;
const FAR_MATCH_DICTIONARY: u32 = 2 << 20;
const NEAR_MATCH_FROM: usize = 3000;
const NEAR_MATCH_DISTANCE: usize = 2047;

fn databases(test: &str) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [
        ("types.ftm", FILE_TYPES),
        ("local.ndb", MARKS),
        ("local.hsb", EVERY_OBJECT_DIGESTED),
    ] {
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
    a_compressed_file_not_opened_is_named(REQUIREMENT, &body, declared);
}

fn a_compressed_file_not_opened_is_named(requirement: &str, body: &[u8], declared: u32) {
    let directory = scratch_directory("flash-switched-off").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("daily.cfg"), FLASH_READING_OFF).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let input = directory.join("input");
    for (case, file, named) in [
        (
            "zlib",
            cws(declared, &zlib(body)),
            vec![json!("compressed-flash-file")],
        ),
        (
            "LZMA",
            zws(declared, &lzma(body, true)),
            vec![json!("compressed-flash-file")],
        ),
        ("uncompressed", uncompressed(declared, body), vec![]),
    ] {
        write_file(&input, &file).unwrap();
        let scanned = native_verdict(&compiled.image, &input).unwrap();
        let verdict = if named.is_empty() {
            "clean"
        } else {
            "incomplete"
        };
        assert_eq!(
            (scanned.verdict, scanned.not_scanned),
            (json!(verdict), named),
            "{requirement}: Flash reading switched off: {case}"
        );
    }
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

    let long = body_of(200_000);
    let long_declared = declared_for(&long);
    assert_child_is(
        &found(&cws(long_declared, &zlib(&long))),
        &uncompressed(long_declared, &long),
        REQUIREMENT,
    );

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

    check_measured_zlib_cuts(&directory, &compiled.image, REQUIREMENT);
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
    let mut unfinished = Lzma {
        properties: marked.properties.clone(),
        data: marked.data.clone(),
    };
    if let Some(last) = unfinished.data.last_mut() {
        *last ^= 1;
    }
    unfinished.data.extend_from_slice(&[0; 100]);
    assert_child_is(
        &found(&zws(8008, &unfinished)),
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

    let mut no_data = whole[..17].to_vec();
    assert_child_is(&found(&no_data), &header(*b"FWS", declared), REQUIREMENT);
    no_data[12] = 225;
    no_child(&found(&no_data), REQUIREMENT);

    check_measured(&directory, &compiled.image, END_OF_DATA_CASES, REQUIREMENT);
}

#[test]
fn corrupt_lzma_data_in_a_flash_file_keeps_the_body_decoded_before_its_decoding_pass() {
    const REQUIREMENT: &str =
        "Corrupt LZMA Data In A Flash File Keeps The Body Decoded Before Its Decoding Pass";
    let (directory, compiled) = databases("flash-lzma-corrupt");
    check_measured(&directory, &compiled.image, CORRUPT_DATA_CASES, REQUIREMENT);

    let found = |data: &[u8]| {
        objects(
            &directory,
            &compiled.image,
            &flash_zws(data, 1000, DICTIONARY),
            &[],
        )
    };
    for short_and_corrupt in [&[1u8][..], &[1, 0, 0]] {
        no_child(&found(short_and_corrupt), REQUIREMENT);
    }
    let header_alone = header(*b"FWS", 1000);
    for short_and_sound in [&[0u8][..], &[0, 0, 0]] {
        assert_child_is(&found(short_and_sound), &header_alone, REQUIREMENT);
    }
}

#[test]
fn memory_decoder_bounds_the_history_an_lzma_compressed_flash_file_is_decoded_with() {
    const REQUIREMENT: &str =
        "memory.decoder Bounds The History An LZMA-Compressed Flash File Is Decoded With";
    let (directory, compiled) = databases("flash-lzma-decoder");
    let before = lcg(FAR_MATCH_FROM, 41);
    let mut symbols = LzmaSymbols::new();
    symbols.literals(&before);
    symbols.copied_match(FAR_MATCH_DISTANCE, FAR_MATCH_LENGTH);
    symbols.literals(b"MARK-TAIL");
    symbols.end_marker();
    let body = symbols.decoded().to_vec();
    let file = flash_zws(&symbols.finish(), declared_for(&body), FAR_MATCH_DICTIONARY);

    let input = directory.join("far-match");
    write_file(&input, &file).unwrap();
    for (window, kept, limits) in [
        ("64MiB", &body, Vec::<&str>::new()),
        ("1MiB", &before, vec!["LargestDecoderHistory"]),
    ] {
        let seen = seen_with_decoder(&compiled.image, &input, window);
        let expected = uncompressed(declared_for(&body), kept);
        let content = seen
            .iter()
            .find(|line| line["depth"] == 1 && line["sight"] == "matched")
            .unwrap();
        assert_eq!(content["length"], expected.len(), "{REQUIREMENT}: {window}");
        assert_eq!(
            digest_of_the_content(&seen),
            sha256(&expected),
            "{REQUIREMENT}: {window}"
        );
        let report = seen
            .iter()
            .find(|line| line.get("verdict").is_some())
            .unwrap();
        assert_eq!(
            report["limits"],
            serde_json::json!(limits),
            "{REQUIREMENT}: {window}"
        );
        assert!(
            !seen
                .iter()
                .any(|line| line.to_string().contains("BrokenStructure")),
            "{REQUIREMENT}: {window} reports no damage: {seen:?}"
        );
    }
    let mut near = LzmaSymbols::new();
    let near_before = lcg(NEAR_MATCH_FROM, 43);
    near.literals(&near_before);
    near.copied_match(NEAR_MATCH_DISTANCE, FAR_MATCH_LENGTH);
    near.literals(b"MARK-TAIL");
    near.end_marker();
    let near_body = near.decoded().to_vec();
    let near_input = directory.join("near-match");
    write_file(
        &near_input,
        &flash_zws(&near.finish(), declared_for(&near_body), DICTIONARY),
    )
    .unwrap();
    for (window, kept, limits) in [
        ("4KiB", &near_body, Vec::<&str>::new()),
        ("1KiB", &near_before, vec!["LargestDecoderHistory"]),
        ("0B", &near_before, vec!["LargestDecoderHistory"]),
    ] {
        let seen = seen_with_decoder(&compiled.image, &near_input, window);
        let expected = uncompressed(declared_for(&near_body), kept);
        let content = seen
            .iter()
            .find(|line| line["depth"] == 1 && line["sight"] == "matched")
            .unwrap();
        assert_eq!(content["length"], expected.len(), "{REQUIREMENT}: {window}");
        assert_eq!(
            digest_of_the_content(&seen),
            sha256(&expected),
            "{REQUIREMENT}: {window}"
        );
        let report = seen
            .iter()
            .find(|line| line.get("verdict").is_some())
            .unwrap();
        assert_eq!(
            report["limits"],
            serde_json::json!(limits),
            "{REQUIREMENT}: {window}"
        );
        assert!(
            !seen
                .iter()
                .any(|line| line.to_string().contains("BrokenStructure")),
            "{REQUIREMENT}: {window} reports no damage: {seen:?}"
        );
    }
}

fn digest_of_the_content(seen: &[Value]) -> String {
    let hashed = seen
        .iter()
        .find(|line| line["depth"] == 1 && line["sight"] == "hashed");
    assert!(hashed.is_some(), "the content was not digested: {seen:?}");
    hashed.unwrap()["sha256"].as_str().unwrap().to_owned()
}

fn seen_with_decoder(image: &Path, input: &Path, window: &str) -> Vec<Value> {
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg(format!("--memory.decoder={window}"))
        .arg(input))
    .unwrap();
    String::from_utf8_lossy(&output)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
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
        for (options, alert) in [
            (
                vec!["--max-file-size", limit.as_str(), "--alert-exceeds-max"],
                MAX_FILE_SIZE,
            ),
            (
                vec!["--max-scan-size", limit.as_str(), "--alert-exceeds-max"],
                MAX_SCAN_SIZE,
            ),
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
                detections(&found[0]).iter().any(|name| name == alert),
                "{REQUIREMENT}: {alert} under {options:?} in {found:?}"
            );
        }
    }
    check_measured(&directory, &compiled.image, SIZE_LIMIT_CASES, REQUIREMENT);
}

struct Measured {
    case: &'static str,
    sample_sha256: &'static str,
    child: Option<(&'static str, u64)>,
}

const MEASURED: [Measured; 120] = [
    Measured {
        case: "c01_bad_distance_bulk",
        sample_sha256: "65454bf0064729a1461a91fe45a6b625639adfeb809aa65881bb7e5150f63fa9",
        child: None,
    },
    Measured {
        case: "c02_bad_distance_third_call",
        sample_sha256: "5162d745990b61d538c8bcb941c6406262d9f45e64763b54d204153cb0942766",
        child: Some((
            "8fb8a8f9c03536c7dd462937178a6be18c6b33db5a2d157f8420c156a8485e04",
            16_180,
        )),
    },
    Measured {
        case: "c03_bad_distance_last_symbol",
        sample_sha256: "553cfcac88fabbe2b76dfbebc5e530d46d759e600d21309af85fb5f6a551c3b3",
        child: Some((
            "7d95b01d1fb88c0719c63dd7c921b04f9f1ee5ac21f7990b5bac944cdeb1391b",
            3008,
        )),
    },
    Measured {
        case: "c04_bad_distance_past_dictionary",
        sample_sha256: "d028ca1132328c85e675cc67f0ab7cedd5257c7407e80c487a289afc43e2a366",
        child: Some((
            "c5925954d3e83194f15cb26d957acf732711747f3b91ec701283907f64174a94",
            4104,
        )),
    },
    Measured {
        case: "c05_bad_distance_after_dictionary_boundary",
        sample_sha256: "590573f7b3253c4473bb8b61f1f6414f7226dbfd876464717465c3405b0a4a1a",
        child: Some((
            "d558fc56606877b963e5087f57537b1acab1dac24778b4bb5bfa34d573e8089a",
            4104,
        )),
    },
    Measured {
        case: "c06_bad_distance_second_read",
        sample_sha256: "84af822c667d7810aebb0d9586e56013187b8e2f366f0b2a4bbbf352465988f7",
        child: Some((
            "2fb19e9a0b1bbe3c250b14bdfab2ce32a70c54287985503ccb7237279128d536",
            8091,
        )),
    },
    Measured {
        case: "c07_rep_at_start",
        sample_sha256: "3a30fa925811bab79f1ee0afbceb84aef9b3311c01941c039f2cbd5e4803c998",
        child: None,
    },
    Measured {
        case: "c08_first_byte_not_zero",
        sample_sha256: "05e3a0a35ab0fe698e317c034d479c1aa348db7053e5a2dd56c0ac75780e5843",
        child: None,
    },
    Measured {
        case: "c09_marker_control",
        sample_sha256: "f37975644936f9218abf4a8371201f97d420f1abef4d065eae8494c927269e96",
        child: Some((
            "1fa9bc00232e87a9f1073076a139d4b05b771dc09873b2848a5f845408bd10ca",
            3008,
        )),
    },
    Measured {
        case: "e_n001_s11",
        sample_sha256: "f924aecad144bc18ddc59582090f9b78edf30aedaf598a2dc78fd0367f8cc789",
        child: Some((
            "a5ac5d013be7853053fce7b481b10b9f0acd1c4eb1f7c6ead89b64250747907b",
            9,
        )),
    },
    Measured {
        case: "e_n001_s12",
        sample_sha256: "043e8531eda4061ea16af44c4b701a6907a269f05bea4fd726ebc896e64804a4",
        child: Some((
            "bb07ee0416a81754ce7a9cb69c5e68f16e37b1d1f366280955a456d7bb5e0d1e",
            9,
        )),
    },
    Measured {
        case: "e_n002_s11",
        sample_sha256: "5b178d668e0bbbe52f0f81ae29a8e8d638138b6f60e12652c9d6df801186a4f6",
        child: Some((
            "40cddfe7b13b49a2ffead9456b3a4a59259bea3bafc9dcd308e80345e1b099f4",
            10,
        )),
    },
    Measured {
        case: "e_n002_s12",
        sample_sha256: "b60478426cbbfa6838755005a2462b5fa46bf0e2cc737e01e7200958cb7dc5fd",
        child: Some((
            "8c9a45dbfe9427cabbd53f1c72009fe3d3619e77f18c74b7572feb53b26f5528",
            10,
        )),
    },
    Measured {
        case: "e_n003_s11",
        sample_sha256: "018607477d68f178babea3e27fb2d8ec73b18e0883485e61db24f75c91f754cf",
        child: Some((
            "4e91ab0ffc7881d71c0eee8dda07006cb16e281b3fd8d64f3bf4498a3d43c6e7",
            11,
        )),
    },
    Measured {
        case: "e_n003_s12",
        sample_sha256: "34795dbbb56ec681d2dfc7c9be7da0486cb9cf3e97560159f30edcbe6a758a78",
        child: Some((
            "56f16c7dab14e07886d0fed0a244119db6aa429b1cf85b020dcc79f031657dd2",
            11,
        )),
    },
    Measured {
        case: "e_n005_s11",
        sample_sha256: "d6c4999b209782e084a5e56367d3a6d465e78d559ed714e92f659b42351e3eed",
        child: Some((
            "b16ea0181aea3414b9963c556ee973f1fe1e723accc23fa5181e3577942f2cd5",
            13,
        )),
    },
    Measured {
        case: "e_n005_s12",
        sample_sha256: "c00fd7b64681a694bb04ce0b240eac129ad7051eaaaf780a00b1d24563dcb6bd",
        child: Some((
            "600f81fa8d2b8c7b21816e54f58b6e3bc342083b191dc7f8755f16b1ad98e20e",
            13,
        )),
    },
    Measured {
        case: "e_n008_s11",
        sample_sha256: "02cd98f71efab9dda6e44527f7a4de348552886b0a67fe2f85db39a7fc74287b",
        child: Some((
            "d09d8d0083f2d02b41b2b0e30176688384d78eda3f0763871de38ff128a72130",
            16,
        )),
    },
    Measured {
        case: "e_n008_s12",
        sample_sha256: "5e0edced713db67781eb49804bcd2c8520e6d4257d054cc171f31d70abe4216f",
        child: Some((
            "86aeea9b3380b62e37b846e1d97f5b964d48f33ff2b8014faa9ada0d88f66b9f",
            16,
        )),
    },
    Measured {
        case: "e_n013_s11",
        sample_sha256: "e592e9852916d65e6bb86ec92d987cf99bdfea556fcb22366551a5e1aef02046",
        child: Some((
            "01f34adbf9774756183f39d02874204c943ba737e3ebb373cbe0a4488a71b15b",
            21,
        )),
    },
    Measured {
        case: "e_n013_s12",
        sample_sha256: "56491392d76debb6688fa919475af5caaa64774862cdb87b0c19daf63c33828f",
        child: Some((
            "1c8b3f51ab8ec13cca891ec7a8fb3bc1679497aed724052fc2942014899c255c",
            21,
        )),
    },
    Measured {
        case: "e_n021_s11",
        sample_sha256: "e799172de600a0d2926efccde01b9a7f5b1481b4711cbc26e362cd73ad544c21",
        child: Some((
            "41792f7390214a7bc063104a8d5c2b6636910d932091095d8537b74a6d454b25",
            29,
        )),
    },
    Measured {
        case: "e_n021_s12",
        sample_sha256: "b6b22481c215b0240c459820a5378ed8e4b90815164a799c9110b3af9b310ae1",
        child: Some((
            "027966df614b8e423e9073680654841cf63a35c363cf06442cf3f8efbff6adf5",
            29,
        )),
    },
    Measured {
        case: "e_n034_s11",
        sample_sha256: "1ff22589e6ec4126602522006601c2ef4fc611a1a422cca6b7a04968364bbee7",
        child: Some((
            "70b89613298e4d6737c3db0910c39ce73099cb9db2d1f990661c4ffb18c9bbf7",
            42,
        )),
    },
    Measured {
        case: "e_n034_s12",
        sample_sha256: "c7875abd61af4e10d9e8ab0054fa75e7583a40b70817c3670223c34f6ee187b4",
        child: Some((
            "2055511464379f2aae02ffffe2f9b51557593c04c569322c4c885a82a85720b1",
            42,
        )),
    },
    Measured {
        case: "e_n055_s11",
        sample_sha256: "94894c2dd55e6f5a80204f47fcb3121b040346f367fe352d24d0fa74ad86a2fe",
        child: Some((
            "c373a7d84856880ee5d53effe267e1a7ada4a771db7d9d995dd17dc46c3d1471",
            63,
        )),
    },
    Measured {
        case: "e_n055_s12",
        sample_sha256: "2479a1c20cf21b7d6037c626310fd4aa031f02422fcd540d0f10d01bfa100368",
        child: Some((
            "c8b9c5e2d4001cbb37ccd794081f288b3c6ed3ae98c62f47cba0818b59994042",
            63,
        )),
    },
    Measured {
        case: "e_n089_s11",
        sample_sha256: "a088356330d5d5a0b7e29fde845536b4b6851b41511a454695e5a49388eafeb1",
        child: Some((
            "26cd704113cd6ad62570dbc1b03e78c64639fe6a0a8d96f238b32316880da875",
            97,
        )),
    },
    Measured {
        case: "e_n089_s12",
        sample_sha256: "59bcc25e21ce66f56bf500246db4ade85bf71c44759a9ae51c61b0cf166bd184",
        child: Some((
            "d59795439e1fd23398becb91b95d8e94794d912584510795dc9a9be272b0bbc6",
            97,
        )),
    },
    Measured {
        case: "e_n144_s11",
        sample_sha256: "548f2c70cede32b6bd4cd1c98400561466212a6f6fa6c8895c015fd7e280d6db",
        child: Some((
            "91d79c155dcc5f9801cc7897b25bf41ab2751a6da114139a8f60b7847b1eaf52",
            152,
        )),
    },
    Measured {
        case: "e_n144_s12",
        sample_sha256: "8ccb1e13e701314fcdda310d6d5c66582bbe545789b67269422ed73653a057db",
        child: Some((
            "7eee8a6dad84a8dc3b429d6da3553c4eff2b6d1cf7245ba8e116b563eddf3225",
            152,
        )),
    },
    Measured {
        case: "e_n233_s11",
        sample_sha256: "ca6cc0fdeaf494a462498f96536af66637fe7e8e78c6fefa8d24c673e513d42e",
        child: Some((
            "35bb8246883a2f869e6030a63bd1f44ce79a0233b298dee3f2d346ff5ecf21fd",
            241,
        )),
    },
    Measured {
        case: "e_n233_s12",
        sample_sha256: "4aec212e5c9b29c2d03689d8d738920b1a3959cceffc49eb679bf7b1d40a3844",
        child: Some((
            "b84f37d529c4c0c3ade31035b09290f9d6ba97091f769ce9c393fb6fd1090c4a",
            241,
        )),
    },
    Measured {
        case: "k_exact_n034_s11",
        sample_sha256: "12fcce266566cddfe5fbd11b535e47e94bd74cd89b0598c1ed7f12d4788dbf56",
        child: Some((
            "bbd6ba161886109645758582db6f8e3a45cce743f0d989928ee15ee731e93954",
            42,
        )),
    },
    Measured {
        case: "k_exact_n055_s12",
        sample_sha256: "98c5e9e789fe7557dd33634bce3b471c82ef35754fb18ea483d9c879a23e6ba8",
        child: Some((
            "9916455eb1397d0237ce759bfc72370ab64cd972665b12727d73f1b9f1ca0b2a",
            63,
        )),
    },
    Measured {
        case: "k_exact_n064_s21",
        sample_sha256: "57925a17e2a30475015e5c7f2ba901ca6aa783abb77220962139ccdb54eca8c2",
        child: Some((
            "6d7a1c15f94f679b1578b01a4db275b727aac7a56b8259bad39cf58be8de8973",
            72,
        )),
    },
    Measured {
        case: "k_plus8_n034_s11",
        sample_sha256: "5b53bddf5fc4e3f9357ae6f711d2eed09aad3cc01bcfa5394926d01b97611f4e",
        child: Some((
            "a69e6cc82c1673f394c970930fb7d7fd87afc7d0783a6f34a1e5ba1e7a64054f",
            42,
        )),
    },
    Measured {
        case: "k_plus8_n055_s12",
        sample_sha256: "1d16c51dd9568baa823fda44c6952f5d383294c4bdeaac21409522f7ba37b6e7",
        child: Some((
            "7f37374c70bc7fef9a71fd8d84ddd05dfba3884d69e4c42e699b82313b88bded",
            63,
        )),
    },
    Measured {
        case: "k_plus8_n064_s21",
        sample_sha256: "c54fc6763ac2a7826b2a3c74bc946999472ebc3973b0760b6e7c1f75ababa8b7",
        child: Some((
            "429ac7b8e9a65471c7c50d51f9e7719aad7c55d9dcd8f4cf714a9b3e5bc27976",
            72,
        )),
    },
    Measured {
        case: "l01_two_bit_literals_max_filesize",
        sample_sha256: "d6e29a5bac0d6208537b35de8b71b43712e85638103845ce0a5a9b3c81175ddf",
        child: Some((
            "204a079ef83377f2c0eca3e62e8c248ffc1e4fadf652495e59ea9ac5cc1c69ec",
            54_546,
        )),
    },
    Measured {
        case: "l02_literals_40000_max_scansize",
        sample_sha256: "9d9bf36a1ac3bded8a25c3d20f0edeed947c7d337f5f2ae91aa947d6d6a27b1e",
        child: Some((
            "e78825a0a122f9c06d0db4976b67e08c16a06aa546c312c8f3b01a7159d3f637",
            24_266,
        )),
    },
    Measured {
        case: "l03_literals_40000_full",
        sample_sha256: "9d9bf36a1ac3bded8a25c3d20f0edeed947c7d337f5f2ae91aa947d6d6a27b1e",
        child: Some((
            "56a0b45e4cef3770c8a6f9d76df1fbb1a65d9b0fff2cc5d2ca032b32fe119910",
            40_008,
        )),
    },
    Measured {
        case: "l04_matches_max_filesize",
        sample_sha256: "18919b9c4fde1c5fbeade21d06623fcc6cd94f68de8cb5a49b0a2cc7782ba260",
        child: Some((
            "c91122b0debfafddaa0e831f403e7ed92f62c27a60f549059e222e6632600b80",
            57_352,
        )),
    },
    Measured {
        case: "l05_matches_full",
        sample_sha256: "18919b9c4fde1c5fbeade21d06623fcc6cd94f68de8cb5a49b0a2cc7782ba260",
        child: Some((
            "6b64147af254a4d395ee13ba04241f8a6c151d9acec4f62f9e41b2d713a3921d",
            112_608,
        )),
    },
    Measured {
        case: "l06_mixed_max_scansize",
        sample_sha256: "a3caa7345e095981a9873c20d1d76d9729a527e79eb850e55854dabcc1a55620",
        child: Some((
            "cb821d334bc93309fca678d7ac549d5eef83bdc7c6e43cd32481e72ea5445083",
            48_943,
        )),
    },
    Measured {
        case: "t_cut005",
        sample_sha256: "d6416f863afbbfd904853073cc194f20566fefe593b5494ef65aec147f98e45e",
        child: Some((
            "b491f8f287cfb371fb1c16b30dc622dafd02c8553622895c5db15b519f149c35",
            8,
        )),
    },
    Measured {
        case: "t_cut006",
        sample_sha256: "6369c64081995d4e0d8d2148d76a105a298ef4c15d3bb39501574781c4708550",
        child: Some((
            "b118ace532ce667440e8b0877014004a7e2c9b7e4b260e8f59b2e484e0df1d6e",
            9,
        )),
    },
    Measured {
        case: "t_cut007",
        sample_sha256: "e6a053ffe7cc7e3ef98cbdfa47eea76912160e3b8c7d2d23808769c252045668",
        child: Some((
            "3b69d6a2921f68a32e5197b84faf05e8d8b33d6a02fa2b124e18a20e7059143c",
            10,
        )),
    },
    Measured {
        case: "t_cut008",
        sample_sha256: "18e23ab038398384f008690a9626555e86290e6704c9be4d0fdac2dc7bac5397",
        child: Some((
            "9f080aec3e78402cf637be3d3af9c13aa16bb09948d96df08ff0148ce85e9ff7",
            11,
        )),
    },
    Measured {
        case: "t_cut009",
        sample_sha256: "cace8c32f741443806e3bfb7a30249b771c35a207e5462b3f6989863c5e7cc02",
        child: Some((
            "e8837ef0a7afc6adecb25fc9d328f39fca7e072dc3bd79e0d633c52349e69caa",
            12,
        )),
    },
    Measured {
        case: "t_cut010",
        sample_sha256: "ba6ea838c8f5438ca5caa448c21642a4188c6d198b1ac6b0936fae95403db785",
        child: Some((
            "2b9b060e6056f7408da363711ae1a63395a2c8d177c8a8567d7a2b21610d5012",
            13,
        )),
    },
    Measured {
        case: "t_cut011",
        sample_sha256: "14bb7086aaecd8c0c32e1511900883902a22bdf1860ae4c746a8a643aa6454e1",
        child: Some((
            "9db3509569c86a442fb9616ce2f1df4ca7fd82458db34763602da208474aafdf",
            14,
        )),
    },
    Measured {
        case: "t_cut012",
        sample_sha256: "32f1d07c281711359c6195def0bb3bfe08e93844b0d949feb3f0ccaa852038f5",
        child: Some((
            "e6c99e14ff8f6ee9a37836d3af3501468041d723863e6902b0e67e2fd1ff8a09",
            15,
        )),
    },
    Measured {
        case: "t_cut013",
        sample_sha256: "10fcda0935797edfd267e775aedd8ab16cd4993e4a6cd78a74ece4c55f0c2d53",
        child: Some((
            "1e447a2cf3da046ffc52e68cbcf31f429b985e5ed54f35c7325338a00cb6dcec",
            16,
        )),
    },
    Measured {
        case: "t_cut014",
        sample_sha256: "689f39a01ea28f436178dd000f56b866e8b4d81dbc83642ad1e0812166e2ca60",
        child: Some((
            "1e447a2cf3da046ffc52e68cbcf31f429b985e5ed54f35c7325338a00cb6dcec",
            16,
        )),
    },
    Measured {
        case: "t_cut015",
        sample_sha256: "45e15e4d0f93266eb44ad5c7305d6bb217154e745b8c13fa5fe25dbbaf60bdd3",
        child: Some((
            "7d8f7c2ca62b220893a14ba3eed0f98ff931be9cf8b733a03f3ed3a6b4994284",
            17,
        )),
    },
    Measured {
        case: "t_cut016",
        sample_sha256: "b958cf994749d37dd107a60cc1f4bb78250f4605569735c5e172240edda97ce2",
        child: Some((
            "106dc66f4e49c178e67dd1f2a89ebfff25b447b64926240cba9deec2f166b708",
            18,
        )),
    },
    Measured {
        case: "t_cut017",
        sample_sha256: "7a2ded75f304da2e568b8420bd17d3b7ec9c7aacc2903e602bb4ca8279f02e07",
        child: Some((
            "e133179a40ec3957d234e7edb6655d927854766bdd2bee350f3d91fb35d2cfa1",
            19,
        )),
    },
    Measured {
        case: "t_cut018",
        sample_sha256: "6c07ff4e2caf47e006791893ed8936db4b0b73d9d65b9dc67c8da0a4d6c61280",
        child: Some((
            "f8fcb8a49400abf29b397a0dbd207500bf26f5193688e34a77eed1fe1bf0677e",
            20,
        )),
    },
    Measured {
        case: "t_cut019",
        sample_sha256: "be046eefb06cd54acd0a8f11875c77f5d3fb811b07b8428c10ab80db4f7dc15a",
        child: Some((
            "6deb45760a2ca8cb633179119ea279336c4ce69545b1d0e7535090fbcc409100",
            21,
        )),
    },
    Measured {
        case: "t_cut020",
        sample_sha256: "afc5f1274d00165d5423267d29a391679212ad6ffa745f6f8bbb395bf30db67b",
        child: Some((
            "2ae42edf11c30e9af0017b85aed73816a9a3d864db80293acf8c868b9b67b83f",
            22,
        )),
    },
    Measured {
        case: "t_cut021",
        sample_sha256: "b3f2b06fcd9319c41572cd35a1657227a3346e5d6ccbcb42847ca2ada59615e2",
        child: Some((
            "75268610c8bf6900b0d27cda7f7277b749425d921510d6016d9ff1240048a607",
            23,
        )),
    },
    Measured {
        case: "t_cut022",
        sample_sha256: "85bacac705aff4384b81352a686a6a0df432ce64c18d3cbfee33bd812263f0e2",
        child: Some((
            "164444f4fd7f58453bd05212588a2d5770316d1bdeb55664257ba973aebc70ef",
            24,
        )),
    },
    Measured {
        case: "t_cut023",
        sample_sha256: "8947c166d50ccebb142a60352b1026adfc39c49b586eb9529c8ba3802ee31fe8",
        child: Some((
            "164444f4fd7f58453bd05212588a2d5770316d1bdeb55664257ba973aebc70ef",
            24,
        )),
    },
    Measured {
        case: "t_cut024",
        sample_sha256: "499f46b9b4d6436472c6705446a6d7e0ba7074de1c07a41802a87c03ddf7a16a",
        child: Some((
            "1e33db902c63215efa7bf8e58e77d003eded38dd7f49ed601fd29c52a7b96262",
            25,
        )),
    },
    Measured {
        case: "t_cut025",
        sample_sha256: "3a50fae79703d9ab323356de292ca4ddf585788b2ef931757190be4cd32bb1f3",
        child: Some((
            "31b47c7d260be70b27aa47b3747f48c511b8f82e9f8d1b953f95f9ce5aac9bfe",
            26,
        )),
    },
    Measured {
        case: "t_cut026",
        sample_sha256: "617af9a468a5230b19c3161b6b6315a53eeced9ffc9b2b8c501b1a06d57955d5",
        child: Some((
            "3d755ea231965f423afbae9562d2124c21f3de8b25cb90624e4154320f8895bd",
            27,
        )),
    },
    Measured {
        case: "t_cut027",
        sample_sha256: "168fd6ccffb730f0a4f7ccd3247d85fdf128ce80ce2ca31649c5865498ae003b",
        child: Some((
            "edcfe190f46ad4c8c753f1a6753219b765fbbd2d7f5aa7da6e4c712a321a89f6",
            28,
        )),
    },
    Measured {
        case: "t_cut028",
        sample_sha256: "c568434ac66bb7398f5ed53a7a51d2e7c68760ff60cb62626b977a232b5dab94",
        child: Some((
            "3e1859b4b818754eafcf81b80e6be9e0203785749688df6322b19e8b275c5edd",
            29,
        )),
    },
    Measured {
        case: "t_cut029",
        sample_sha256: "36561e879e49b3ccdc7a37269940c435c8fde21b36e07c3e6230a01ba5549f7d",
        child: Some((
            "c85085a2a0558a2c702eee0c43292dc58755e11b64c2c8338a61590d0eea91e1",
            30,
        )),
    },
    Measured {
        case: "t_cut030",
        sample_sha256: "21fbc20e33db509b960b3b83c5c9dc6e1aa490285c85379fac91a29c7c0158bf",
        child: Some((
            "37a269196f10fa4be1a17c6952a0c4ccc27f391a86aedb00707f87bf9aa4670c",
            31,
        )),
    },
    Measured {
        case: "t_cut031",
        sample_sha256: "bc9eaea093ffc2f9aef04b5f5ac3b9cff287b1864dfee50175dcc6c1425f2992",
        child: Some((
            "81bd56fc9a5efac134ea4b4ec5da7ed5a82acafa5eb98388a19b5cb188cb0d3c",
            32,
        )),
    },
    Measured {
        case: "t_cut032",
        sample_sha256: "ed228bcc923b419fee1508dfc6643374c5878df247d7f4178bff9118b2eca08e",
        child: Some((
            "dd96c49f46c9a31f370af18957e30984f315f9ca580ce10c293a085c67c9872e",
            33,
        )),
    },
    Measured {
        case: "t_cut033",
        sample_sha256: "d447b51d89ac71330cedff6b17777b8ed92f23737c056ff62bf0aa8140acf2cb",
        child: Some((
            "ebe4b68b73d077387f1d9d95c88911fff2e995468a68060cafc48b126ae64bdf",
            34,
        )),
    },
    Measured {
        case: "t_cut034",
        sample_sha256: "debbeda174e7e0b5a3b7d5686bfa3c8f9a81c613749354f377cd13795e89a1bb",
        child: Some((
            "ebe4b68b73d077387f1d9d95c88911fff2e995468a68060cafc48b126ae64bdf",
            34,
        )),
    },
    Measured {
        case: "t_cut035",
        sample_sha256: "42b478ee8d5f58a0cd1922d60a8732adf8916b9d91232722e5548a0eda8e0411",
        child: Some((
            "d597f75cff67060c6e908ab1cb1a8cdd87fd3413183d3538a9bba35912eb4ab0",
            35,
        )),
    },
    Measured {
        case: "t_cut036",
        sample_sha256: "69be92a38ed54ad7beb0b249d4115f25f0292b1fba9a9ba1234683656d054238",
        child: Some((
            "59651a6ab188e01596fd01287b9e61788658e8a975c2246c07d03690e494ca7e",
            36,
        )),
    },
    Measured {
        case: "t_cut037",
        sample_sha256: "b1f01ba8608ec0822ba5cd220dfde9aef92308c372d079eabaf7297117a2943d",
        child: Some((
            "14a70abf221a4f1445f48b7442eba026b8139a7003c2f57cdddec52de6025227",
            37,
        )),
    },
    Measured {
        case: "t_cut038",
        sample_sha256: "38231cc7a5de4aa73b03ea34ac3f7f7b61930bc743680b37e27fb329cb0b2893",
        child: Some((
            "91348fcea5e4cc7171ccf15dc81620692627503904c25525be29f86c3ada8703",
            38,
        )),
    },
    Measured {
        case: "t_cut039",
        sample_sha256: "b236460c6c39ab1cd657167e6d983338cd484ef4cfb7b4d2048150c4e05d52cf",
        child: Some((
            "1661d3862b705cc1dd72776351de85eef973bc9de0c3e20b7dff02b626fc295e",
            39,
        )),
    },
    Measured {
        case: "t_cut040",
        sample_sha256: "d0193eadb0d4aa94227fe2b82d4c1399e47f6ed6053b24e382ad7f319984f252",
        child: Some((
            "ed0b266098592b655194f38f084fdd9f9d6ad3d73e93e8c7e5461761624f86fe",
            40,
        )),
    },
    Measured {
        case: "t_cut041",
        sample_sha256: "877b1b03fdefc96cb7985746bf094cc6d4af5445ad01c8a09e148030a9e613a6",
        child: Some((
            "b6b8ba73f9066045e777598d7dfbba11dd9c38f97d1374169e301bcd9585cb07",
            41,
        )),
    },
    Measured {
        case: "t_cut042",
        sample_sha256: "03090d2c1009c5e7d3e32a43f2a7a4178df44fb6e1a826f2e12744700dfeb0e1",
        child: Some((
            "898690c08ebdf7f90d5ca64c17f93f83bb23a1037392d0e38a4ee13b1b9ceff5",
            42,
        )),
    },
    Measured {
        case: "t_cut043",
        sample_sha256: "5bccccdb0a98d5b9908f8d086f2547dff45f624da591d3798f65f6f50e1b1204",
        child: Some((
            "33b22aa01c1f5294f85b0d5fd49f977ffb2b06cfba962caf31a64b56e9ff29a1",
            43,
        )),
    },
    Measured {
        case: "t_cut044",
        sample_sha256: "1c8b6e2b2dff18e53e0b23d2445df8ca73d43f5556f05b5d0de4f1d1f5b2ed58",
        child: Some((
            "980521a4041a54451f46fc7eedddbaebbcab14c1927efe38c68d40787f93ddc4",
            44,
        )),
    },
    Measured {
        case: "t_cut045",
        sample_sha256: "4c62444cd55e071a3d5d2d1ccf8626af99588285e4110e895b5665808a84a19b",
        child: Some((
            "980521a4041a54451f46fc7eedddbaebbcab14c1927efe38c68d40787f93ddc4",
            44,
        )),
    },
    Measured {
        case: "t_cut046",
        sample_sha256: "421b28f2e13a750b7b9931dc65681d5912ad1654ab17ef38cde379f96c584809",
        child: Some((
            "e0a1b7816c24385447144b26739f5c03ba7523238503ef6eb5778c345892efa7",
            45,
        )),
    },
    Measured {
        case: "t_cut047",
        sample_sha256: "9bd1bbdfb5e3200e2ed39d8cbd107f29420508ec10b077d56a12b34a3ccea2e2",
        child: Some((
            "c8e912669a0aced48bb61d6b08344ce61e1dcf6690c03e8d2ddfad3cf9191c54",
            46,
        )),
    },
    Measured {
        case: "t_cut048",
        sample_sha256: "2ec96dbded0fb5ec7c8d10254ceb57ea9c56d98f5a27aac231acc3383901eaf9",
        child: Some((
            "1e968280f45d44212a6e381fb72ab9f1b2878f490660754b0d362afeff9d15d2",
            47,
        )),
    },
    Measured {
        case: "t_cut049",
        sample_sha256: "6ca28dab0c9ba0c431e7a7d14754d1b106c70aa3dbb7e7951780a409bd84c0db",
        child: Some((
            "663387883d20f79816df8a7527dc414004bd558c140f3013026fd3ea817b4e13",
            48,
        )),
    },
    Measured {
        case: "t_cut050",
        sample_sha256: "190fdfd74f6540bd250d71cf40918846c36d4d1525a7d870cfeb7e2ab8d95e9c",
        child: Some((
            "a4b9cddeb79904f1d7d66f648a2bfae27ae24b47b80faff95f4fcc8310837ad4",
            49,
        )),
    },
    Measured {
        case: "t_cut051",
        sample_sha256: "ac5aa0d6eb4356ea1b832ccfc9d5e8cd8ae9b9f824dddc08492061180d760ecd",
        child: Some((
            "2825b91f7f6f1668d0e6583dd71e77517b944400c9cc93f45b11f600a5c3c2f7",
            50,
        )),
    },
    Measured {
        case: "t_cut052",
        sample_sha256: "0d99cf59273fb0bd8e17c218aeb67865633770a469e7e8cb0bff49156ce7e551",
        child: Some((
            "5f80882475d0075ce64afcdbf08c5d3e153ee878a248e98119947d77511fc84a",
            51,
        )),
    },
    Measured {
        case: "t_cut053",
        sample_sha256: "e398d09bf161bae3fbed6c9496fbb9a7f8eb9fa615c215f291d5a25d2d5028a4",
        child: Some((
            "a494fd392f98877aacc6bda91ccd754effa82bfc07316ad7449aaaf6fe5794c0",
            52,
        )),
    },
    Measured {
        case: "t_cut054",
        sample_sha256: "adc8872ff16dbccc701d46a587eda0eb47397d7f55c45806390e22c66c7420d9",
        child: Some((
            "8db620e3adb7fc5cebc84c647f33590dd2c8a399a23586a326c17b4aa050391e",
            53,
        )),
    },
    Measured {
        case: "t_cut055",
        sample_sha256: "48167cc39f7d621f9a290bfad7ebd1987d5cf8ab64b43c233b7cd86d7d1b59f9",
        child: Some((
            "d2ea54341518e7ccf12d855872c2c860dac39580021cb88b11778930bb7db94e",
            54,
        )),
    },
    Measured {
        case: "t_cut056",
        sample_sha256: "40eaeda83fbc7e97503d96a41c6d9d8361fe5bfda40615eb4103827b7f940073",
        child: Some((
            "77722de9786d90148a0c4ff4f4a2302fd397c932b69caa0cbcc26d1f1742bfa5",
            55,
        )),
    },
    Measured {
        case: "t_cut057",
        sample_sha256: "c2fe3697996cc525e95e0bfa28df3ae0166eb92fcc121ae2e4a89591fef69693",
        child: Some((
            "c95f53157029b8b06fa36cff40953a8c3d59ff4e60b67b092bc850ac8c75e7af",
            56,
        )),
    },
    Measured {
        case: "t_cut058",
        sample_sha256: "4a5bdd8e3e730f615671e71dec867da38b6a0b8d58365d7ebb220fccc6f48c53",
        child: Some((
            "c95f53157029b8b06fa36cff40953a8c3d59ff4e60b67b092bc850ac8c75e7af",
            56,
        )),
    },
    Measured {
        case: "t_cut059",
        sample_sha256: "0d0e5fd3a3fb6e6e77ada792f2c6c2fa7b51889f46c654916dab26615050ed7b",
        child: Some((
            "4c142a92238b99878d74f93b38cbb8d65ae52b93f5ffef2ac474f4b6527da4a4",
            57,
        )),
    },
    Measured {
        case: "t_cut060",
        sample_sha256: "bf5be382a954c6e3547381e36d1d37f4232a25095c25eec59b67bb1ec71c57c2",
        child: Some((
            "e3fc924572da90d95a2f953ca600a87c169bef362cdc8bb7d8f971b45347137b",
            58,
        )),
    },
    Measured {
        case: "t_cut061",
        sample_sha256: "7f95529e7c83725d54102905b0a0b2173028d8ed222b4d655534f83b2eec300a",
        child: Some((
            "04f74b69e1a52b6faf94a7d10a99407471e97c6eda0cd41c0dc70444316182b8",
            59,
        )),
    },
    Measured {
        case: "t_cut062",
        sample_sha256: "90efc9a19bdc03c31f4a224a5d6130ec0d51c9b7ea8674568e03799557c70505",
        child: Some((
            "f967c40db33649ef77cbc3b3264d621521e3703eef83bf184d01b54438de9574",
            60,
        )),
    },
    Measured {
        case: "t_cut063",
        sample_sha256: "cebf379d05e9da803e5de31f370547dafea54112bb717877c277cde8c66c843b",
        child: Some((
            "657b0278acb912a1fd542b6fc7e54cde092af6681499dad04219f4172dc76c36",
            61,
        )),
    },
    Measured {
        case: "t_cut064",
        sample_sha256: "a55c664bad69e7701dd1ff30a40f0ddc2e8d71561e794b0be3e7c4ce29604aaa",
        child: Some((
            "2f3c97a6528c16e8d7852609adab3fc3fe9e9b0fc3f110481562af0b303b4e50",
            62,
        )),
    },
    Measured {
        case: "t_cut065",
        sample_sha256: "40cda8f06814199a963e63df132a6708aeb28bb3bcbc396123a3bd4dfa7ef9e4",
        child: Some((
            "d781f21393f2ae8624c4376caba7e68da9c341917ed323b7abe609c90c30c704",
            63,
        )),
    },
    Measured {
        case: "t_cut066",
        sample_sha256: "a6900468ff4d571590b6ef5f57a27f93b26166938771d08f8a9ba8ec39c91aeb",
        child: Some((
            "c4253e61a360eb6d68a080056459bb0564f734287ae0163dff44b79db652e7d6",
            64,
        )),
    },
    Measured {
        case: "t_cut067",
        sample_sha256: "cf93d426f5fcadd736892a798eb97996d663c0fb53423c7dde055702c5eaba4b",
        child: Some((
            "a552890907b4f6e96d1b1c2b847ccebc75470f089885b48aba079ed20a35b65e",
            65,
        )),
    },
    Measured {
        case: "t_cut068",
        sample_sha256: "50efe56ba4282f9248bdb1dddfcdd3a883865d8aebd018c69a46d739ddb51a3c",
        child: Some((
            "cf3396af763119424e03963dec0c977edc017cddb926dbfb353cca14245a4f68",
            66,
        )),
    },
    Measured {
        case: "t_cut069",
        sample_sha256: "ced980f49cf06e401502be07d7c1fc7e696b85d04c4638771c6bddd785c53531",
        child: Some((
            "f5bf8b49cbea23f30b39e1d964586b26854fb9be23865b77f0594b6937bd15eb",
            67,
        )),
    },
    Measured {
        case: "t_cut070",
        sample_sha256: "a448d5f1eb48f1a19b2e2b2169bc7dd8a1f9c4deee30bb9d6a868d74497cf07e",
        child: Some((
            "11f180bf6dc11be21aa1ccda62eebc98d1c8c15adada4c9df47807a25cabd819",
            68,
        )),
    },
    Measured {
        case: "t_cut071",
        sample_sha256: "312e828682c6a5955d148319582024f9d4b4feba54fe43c301bc89e712653d63",
        child: Some((
            "7f4d43c654fe1560be17d4f7936e399e1eaa520354a00a6717104dd4630f56db",
            69,
        )),
    },
    Measured {
        case: "t_cut072",
        sample_sha256: "a9b5cf27d348cc318821f06dc091bec3bc0dde9ae4076244588756bea7c61bef",
        child: Some((
            "7f4d43c654fe1560be17d4f7936e399e1eaa520354a00a6717104dd4630f56db",
            69,
        )),
    },
    Measured {
        case: "t_cut073",
        sample_sha256: "8460bbf94ab9bbec618e3528e39b0d50d30cf0063c8517caa28a35d5b8eca2db",
        child: Some((
            "bbeda735bbc8fdf89539d1139a1492d149f3fcc00138ac692a45e86639b77d5a",
            70,
        )),
    },
    Measured {
        case: "t_cut074",
        sample_sha256: "8e3bc27455979247d88af0933730a9e07cb6e6d4ff49b86391c350b51072b3f1",
        child: Some((
            "fb7be3a031acafb56a6d93d657a1aeb18d35598a6656571611f6d135998f4346",
            71,
        )),
    },
    Measured {
        case: "t_cut075",
        sample_sha256: "a53faf43bdcc4ed78dc790f6eb0c2e0ff400da69bdbe7ce4bc5591abc6d48e44",
        child: Some((
            "aa68b73cf1379761ecc8d352e6772e4729fa8b941b2faffb0233439d716a64bd",
            72,
        )),
    },
    Measured {
        case: "z01_stored_one_block_max_scansize",
        sample_sha256: "2ccf2fe8e1c1dfcfac003c23abfa4f9c9c974b3395b48a7def7312b3897d426e",
        child: Some((
            "5ee779b4a22a2c2cdc317a34107317bc76f79497ed75a87c4ba9460998b47858",
            16_385,
        )),
    },
    Measured {
        case: "z02_stored_1000_blocks_max_scansize",
        sample_sha256: "d2fca6c76d516822d1fd213be8860bc8751dd078e5289d7400b00b5d6be22cf1",
        child: Some((
            "cab470607aa8feebed4b08f145cf252a08d9bdcb605b3e571a1b8cd90883378f",
            16_305,
        )),
    },
    Measured {
        case: "z03_stored_one_block_max_scansize",
        sample_sha256: "61f70078c0ce0bef03605546baff3cde4385f3bf9c38960b7c5141711a052d59",
        child: Some((
            "13ce26549cf308dbc144a71828c4aa767eb6cafbef41ccb7463839f63c798f11",
            24_577,
        )),
    },
    Measured {
        case: "z04_stored_5000_blocks_max_scansize",
        sample_sha256: "4273b9bec5d0f1053699c2a583b459bc55feb79974508602f7a87ac535df61a3",
        child: Some((
            "126c8fe8f585e71d0b390bf169a0499f71c84c7632673528c69e338df0042f97",
            24_557,
        )),
    },
];

fn number_after(case: &str, mark: &str) -> usize {
    let (_, rest) = case.split_once(mark).unwrap();
    rest.chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

fn literal_stream(count: usize, seed: u32) -> (Vec<u8>, usize) {
    let mut symbols = LzmaSymbols::new();
    symbols.literals(&lcg(count, seed));
    (symbols.finish(), count)
}

fn bad_distance(before: usize, back: isize, after: usize, dictionary: u32) -> Vec<u8> {
    let mut symbols = LzmaSymbols::new();
    symbols.literals(&lcg(before, 5));
    symbols.uncopied_match(before.checked_add_signed(back).unwrap(), 10);
    symbols.push_decoded(&[0; 10]);
    symbols.literals(&lcg(after, 6));
    let declared = u32::try_from(8 + before + 10 + after + 1000).unwrap();
    flash_zws(&symbols.finish(), declared, dictionary)
}

fn measured_sample(case: &str) -> Option<(Vec<u8>, Vec<String>)> {
    size_limit_sample(case)
        .or_else(|| end_of_data_sample(case))
        .or_else(|| corrupt_data_sample(case).map(|file| (file, Vec::new())))
}

fn size_limit_sample(case: &str) -> Option<(Vec<u8>, Vec<String>)> {
    let file_size = |limit: &str| vec!["--max-file-size".to_owned(), limit.to_owned()];
    let scan_size = |limit: String| vec!["--max-scan-size".to_owned(), limit];
    let declared = |length: usize| u32::try_from(length).unwrap();
    Some(match case {
        "l01_two_bit_literals_max_filesize" => {
            let mut symbols = LzmaSymbols::new();
            let body: Vec<u8> = lcg(120_000, 1).iter().map(|byte| byte & 3).collect();
            symbols.literals(&body);
            (
                flash_zws(&symbols.finish(), declared(8 + 120_000), DICTIONARY),
                file_size("60000"),
            )
        }
        "l02_literals_40000_max_scansize" | "l03_literals_40000_full" => {
            let (stream, _) = literal_stream(40_000, 1);
            let file = flash_zws(&stream, declared(8 + 40_000), DICTIONARY);
            let options = if case.starts_with("l02") {
                scan_size((file.len() + 25_000).to_string())
            } else {
                Vec::new()
            };
            (file, options)
        }
        "l04_matches_max_filesize" | "l05_matches_full" => {
            let mut symbols = LzmaSymbols::new();
            let body = lcg(3000, 2);
            symbols.literals(&body);
            for at in 0..400 {
                symbols.copied_match(2999 - (at % 7), 273);
                symbols.literal(body[at % 3000]);
            }
            let length = symbols.decoded().len();
            let file = flash_zws(&symbols.finish(), declared(8 + length), DICTIONARY);
            let options = if case.starts_with("l04") {
                file_size("60000")
            } else {
                Vec::new()
            };
            (file, options)
        }
        "l06_mixed_max_scansize" => {
            let mut symbols = LzmaSymbols::new();
            symbols.literals(&lcg(20_000, 3));
            for at in 0..300 {
                symbols.copied_match(19_000 + at, 200);
            }
            let length = symbols.decoded().len();
            let file = flash_zws(&symbols.finish(), declared(8 + length), DICTIONARY);
            let options = scan_size((file.len() + 50_000).to_string());
            (file, options)
        }
        _ if case.starts_with('z') => {
            let (data, block, declared_length, extra) = match case {
                "z01_stored_one_block_max_scansize" => (lcg(30_000, 31), 30_000, 30_008, 20_000),
                "z02_stored_1000_blocks_max_scansize" => (lcg(30_000, 31), 1000, 30_008, 20_000),
                "z03_stored_one_block_max_scansize" => (lcg(60_000, 32), 60_000, 60_008, 30_000),
                _ => (lcg(60_000, 32), 5000, 60_008, 30_000),
            };
            let stream = stored_zlib(&data, block);
            let file = flash_cws(&stream, declared(declared_length));
            let options = scan_size((file.len() + extra).to_string());
            (file, options)
        }
        _ => return None,
    })
}

fn end_of_data_sample(case: &str) -> Option<(Vec<u8>, Vec<String>)> {
    let declared = |length: usize| u32::try_from(length).unwrap();
    Some(match case {
        _ if case.starts_with("e_n") => {
            let count = number_after(case, "e_n");
            let seed = u32::try_from(number_after(case, "_s")).unwrap();
            let (stream, _) = literal_stream(count, seed);
            (
                flash_zws(&stream, declared(8 + count + 1000), DICTIONARY),
                Vec::new(),
            )
        }
        _ if case.starts_with("t_cut") => {
            let (stream, _) = literal_stream(64, 21);
            let cut = number_after(case, "t_cut");
            (
                flash_zws(&stream[..cut], declared(8 + 64 + 1000), DICTIONARY),
                Vec::new(),
            )
        }
        _ if case.starts_with("k_") => {
            let count = number_after(case, "_n");
            let seed = u32::try_from(number_after(case, "_s")).unwrap();
            let (stream, _) = literal_stream(count, seed);
            let length = if case.starts_with("k_exact") {
                count
            } else {
                8 + count
            };
            (flash_zws(&stream, declared(length), DICTIONARY), Vec::new())
        }
        "c09_marker_control" => {
            let mut symbols = LzmaSymbols::new();
            symbols.literals(&lcg(3000, 9));
            symbols.end_marker();
            (
                flash_zws(&symbols.finish(), declared(8 + 3000 + 1000), DICTIONARY),
                Vec::new(),
            )
        }
        _ => return None,
    })
}

fn corrupt_data_sample(case: &str) -> Option<Vec<u8>> {
    Some(match case {
        "c01_bad_distance_bulk" => bad_distance(3000, 100, 200, DICTIONARY),
        "c02_bad_distance_third_call" => bad_distance(20_000, 100, 500, DICTIONARY),
        "c03_bad_distance_last_symbol" => bad_distance(3000, 100, 0, DICTIONARY),
        "c04_bad_distance_past_dictionary" => bad_distance(6000, -1000, 300, 4096),
        "c05_bad_distance_after_dictionary_boundary" => bad_distance(4500, 100, 300, 4096),
        "c06_bad_distance_second_read" => bad_distance(12_000, 100, 300, DICTIONARY),
        "c07_rep_at_start" => {
            let mut symbols = LzmaSymbols::new();
            symbols.short_rep();
            symbols.literals(&lcg(100, 7));
            flash_zws(&symbols.finish(), 1000, DICTIONARY)
        }
        "c08_first_byte_not_zero" => {
            let (mut stream, _) = literal_stream(100, 8);
            stream[0] = 1;
            flash_zws(&stream, 1000, DICTIONARY)
        }
        _ => return None,
    })
}

fn check_measured(
    directory: &Path,
    image: &Path,
    prefixes: &[&str],
    requirement: &str,
) -> Vec<&'static str> {
    let rows: Vec<&'static str> = MEASURED
        .iter()
        .map(|measured| measured.case)
        .filter(|case| prefixes.iter().any(|prefix| case.starts_with(prefix)))
        .collect();
    let mut checked = Vec::new();
    for measured in MEASURED
        .iter()
        .filter(|measured| rows.contains(&measured.case))
    {
        let case = measured.case;
        let built = measured_sample(case);
        assert!(built.is_some(), "{requirement}: no recipe for {case}");
        let (sample, options) = built.unwrap();
        assert_eq!(
            sha256(&sample),
            measured.sample_sha256,
            "{requirement}: {case} rebuilt"
        );
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        let found = objects(directory, image, &sample, &options);
        match measured.child {
            None => no_child(&found, &format!("{requirement}: {case}")),
            Some((child_sha256, child_length)) => {
                let child = the_child(&found, &format!("{requirement}: {case}"));
                assert_eq!(child["size"], child_length, "{requirement}: {case}");
                assert_eq!(child["sha256"], child_sha256, "{requirement}: {case}");
            }
        }
        checked.push(case);
    }
    assert!(
        !rows.is_empty(),
        "{requirement}: no measured case among {prefixes:?}"
    );
    assert_eq!(
        checked, rows,
        "{requirement}: every row reached its assertions"
    );
    checked
}

const MEASURED_ZLIB_STREAMS: &str = include_str!("measured/flash-zlib-streams.tsv");
const MEASURED_ZLIB_CUTS: &str = include_str!("measured/flash-zlib-cut-cases.tsv");

struct MeasuredZlibStream {
    name: &'static str,
    body_length: u32,
    stream: Vec<u8>,
}

fn from_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn measured_zlib_streams() -> Vec<MeasuredZlibStream> {
    MEASURED_ZLIB_STREAMS
        .lines()
        .map(|line| {
            let [name, stream_sha256, body_length, hex] =
                <[&str; 4]>::try_from(line.split('\t').collect::<Vec<_>>()).unwrap();
            let stream = from_hex(hex);
            assert_eq!(
                sha256(&stream),
                stream_sha256,
                "measured zlib stream {name}"
            );
            MeasuredZlibStream {
                name,
                body_length: body_length.parse().unwrap(),
                stream,
            }
        })
        .collect()
}

fn check_measured_zlib_cuts(directory: &Path, image: &Path, requirement: &str) {
    let streams = measured_zlib_streams();
    let mut checked = Vec::new();
    for line in MEASURED_ZLIB_CUTS.lines() {
        let [
            case,
            stream_name,
            cut,
            sample_sha256,
            child_length,
            child_sha256,
        ] = <[&str; 6]>::try_from(line.split('\t').collect::<Vec<_>>()).unwrap();
        let measured = streams
            .iter()
            .find(|stream| stream.name == stream_name)
            .unwrap();
        let cut: usize = cut.parse().unwrap();
        let sample = cws(
            u32::try_from(HEADER_BYTES).unwrap() + measured.body_length,
            &measured.stream[..cut],
        );
        assert_eq!(
            sha256(&sample),
            sample_sha256,
            "{requirement}: {case} rebuilt"
        );
        let found = objects(directory, image, &sample, &[]);
        let child = the_child(&found, &format!("{requirement}: {case}"));
        assert_eq!(
            child["size"],
            child_length.parse::<u64>().unwrap(),
            "{requirement}: {case}"
        );
        assert_eq!(child["sha256"], child_sha256, "{requirement}: {case}");
        checked.push(case);
    }
    let rows: Vec<&str> = MEASURED_ZLIB_CUTS
        .lines()
        .filter_map(|line| line.split('\t').next())
        .collect();
    assert_eq!(rows.len(), 1201, "{requirement}: measured zlib cut rows");
    assert_eq!(
        checked, rows,
        "{requirement}: every zlib cut row reached its assertions"
    );
}

mod crafted {
    const STATES: usize = 12;
    const POSITION_STATES: usize = 16;
    const IS_MATCH: usize = 0;
    const IS_REP: usize = IS_MATCH + STATES * POSITION_STATES;
    const IS_REP_G0: usize = IS_REP + STATES;
    const IS_REP0_LONG: usize = IS_REP_G0 + STATES;
    const SLOTS: usize = IS_REP0_LONG + STATES * POSITION_STATES;
    const MODELLED_DISTANCES: usize = SLOTS + 4 * 64;
    const ALIGN: usize = MODELLED_DISTANCES + 115;
    const LENGTHS: usize = ALIGN + 16;
    const LOW_LENGTHS: usize = 2;
    const MIDDLE_LENGTHS: usize = LOW_LENGTHS + POSITION_STATES * 8;
    const HIGH_LENGTHS: usize = MIDDLE_LENGTHS + POSITION_STATES * 8;
    const LITERALS: usize = LENGTHS + HIGH_LENGTHS + 256;
    const TOP_OF_RANGE: u32 = 1 << 24;
    const END_MARKER_DISTANCE: usize = 0xFFFF_FFFF;

    #[must_use]
    pub fn lcg(count: usize, seed: u32) -> Vec<u8> {
        let mut state = u64::from(seed);
        (0..count)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7FFF_FFFF;
                u8::try_from((state >> 16) & 0xFF).unwrap_or(0)
            })
            .collect()
    }

    pub struct LzmaSymbols {
        literal_context_bits: u32,
        literal_position_bits: u32,
        position_bits: u32,
        probabilities: Vec<u16>,
        low: u64,
        range: u32,
        cache: u8,
        cache_size: u64,
        encoded: Vec<u8>,
        decoded: Vec<u8>,
        state: usize,
        rep0: usize,
    }

    impl Default for LzmaSymbols {
        fn default() -> Self {
            Self::new()
        }
    }

    impl LzmaSymbols {
        #[must_use]
        pub fn new() -> Self {
            let (literal_context_bits, literal_position_bits, position_bits) = (3, 0, 2);
            Self {
                literal_context_bits,
                literal_position_bits,
                position_bits,
                probabilities: vec![
                    1024;
                    LITERALS
                        + (0x300 << (literal_context_bits + literal_position_bits))
                ],
                low: 0,
                range: u32::MAX,
                cache: 0,
                cache_size: 1,
                encoded: Vec::new(),
                decoded: Vec::new(),
                state: 0,
                rep0: 1,
            }
        }

        #[must_use]
        pub fn decoded(&self) -> &[u8] {
            &self.decoded
        }

        pub fn literals(&mut self, bytes: &[u8]) {
            for &byte in bytes {
                self.literal(byte);
            }
        }

        pub fn literal(&mut self, byte: u8) {
            let position = self.decoded.len();
            let position_state = self.position_state();
            self.bit(IS_MATCH + (self.state << 4) + position_state, 0);
            let previous = self.decoded.last().copied().unwrap_or(0);
            let literal_state = ((position & ((1 << self.literal_position_bits) - 1))
                << self.literal_context_bits)
                + (usize::from(previous) >> (8 - self.literal_context_bits));
            let base = LITERALS + 0x300 * literal_state;
            if self.state < 7 {
                self.tree(base, 8, usize::from(byte));
                self.state = if self.state >= 4 { self.state - 3 } else { 0 };
            } else {
                let back = if self.rep0 > position {
                    position + position - self.rep0
                } else {
                    position - self.rep0
                };
                let mut match_byte = usize::from(self.decoded[back]);
                let mut offset = 0x100;
                let mut symbol = 1;
                for place in (0..8).rev() {
                    match_byte <<= 1;
                    let match_bit = match_byte & offset;
                    let bit = (usize::from(byte) >> place) & 1;
                    self.bit(base + offset + match_bit + symbol, bit);
                    symbol = (symbol << 1) | bit;
                    offset = if bit == 1 {
                        offset & match_bit
                    } else {
                        offset & !match_bit
                    };
                }
                self.state = if self.state < 10 {
                    self.state - 3
                } else {
                    self.state - 6
                };
            }
            self.decoded.push(byte);
        }

        pub fn copied_match(&mut self, distance: usize, length: usize) {
            self.encode_match(distance, length);
            for _ in 0..length {
                let byte = self.decoded[self.decoded.len() - self.rep0];
                self.decoded.push(byte);
            }
        }

        pub fn uncopied_match(&mut self, distance: usize, length: usize) {
            self.encode_match(distance, length);
        }

        pub fn push_decoded(&mut self, bytes: &[u8]) {
            self.decoded.extend_from_slice(bytes);
        }

        pub fn end_marker(&mut self) {
            self.encode_match(END_MARKER_DISTANCE, 2);
        }

        pub fn short_rep(&mut self) {
            let position_state = self.position_state();
            self.bit(IS_MATCH + (self.state << 4) + position_state, 1);
            self.bit(IS_REP + self.state, 1);
            self.bit(IS_REP_G0 + self.state, 0);
            self.bit(IS_REP0_LONG + (self.state << 4) + position_state, 0);
        }

        #[must_use]
        pub fn finish(mut self) -> Vec<u8> {
            for _ in 0..5 {
                self.shift_low();
            }
            self.encoded
        }

        fn position_state(&self) -> usize {
            self.decoded.len() & ((1 << self.position_bits) - 1)
        }

        fn encode_match(&mut self, distance: usize, length: usize) {
            let position_state = self.position_state();
            self.bit(IS_MATCH + (self.state << 4) + position_state, 1);
            self.bit(IS_REP + self.state, 0);
            let length_value = length - 2;
            if length_value < 8 {
                self.bit(LENGTHS, 0);
                self.tree(
                    LENGTHS + LOW_LENGTHS + (position_state << 3),
                    3,
                    length_value,
                );
            } else if length_value < 16 {
                self.bit(LENGTHS, 1);
                self.bit(LENGTHS + 1, 0);
                self.tree(
                    LENGTHS + MIDDLE_LENGTHS + (position_state << 3),
                    3,
                    length_value - 8,
                );
            } else {
                self.bit(LENGTHS, 1);
                self.bit(LENGTHS + 1, 1);
                self.tree(LENGTHS + HIGH_LENGTHS, 8, length_value - 16);
            }
            let slot = if distance < 4 {
                distance
            } else {
                let top = usize::try_from(usize::BITS - 1 - distance.leading_zeros()).unwrap_or(0);
                2 * top + ((distance >> (top - 1)) & 1)
            };
            self.tree(SLOTS + (length_value.min(3) << 6), 6, slot);
            if slot >= 4 {
                let direct_bits = (slot >> 1) - 1;
                let base = (2 | (slot & 1)) << direct_bits;
                let rest = distance - base;
                if slot < 14 {
                    self.reverse_tree(MODELLED_DISTANCES + base - slot - 1, direct_bits, rest);
                } else {
                    for place in (4..direct_bits).rev() {
                        self.direct((rest >> place) & 1);
                    }
                    self.reverse_tree(ALIGN, 4, rest & 15);
                }
            }
            self.state = if self.state < 7 { 7 } else { 10 };
            self.rep0 = distance.wrapping_add(1);
        }

        fn bit(&mut self, at: usize, bit: usize) {
            let chance = u32::from(self.probabilities[at]);
            let bound = (self.range >> 11) * chance;
            if bit == 0 {
                self.range = bound;
                self.probabilities[at] =
                    u16::try_from(chance + ((2048 - chance) >> 5)).unwrap_or(0);
            } else {
                self.low += u64::from(bound);
                self.range -= bound;
                self.probabilities[at] = u16::try_from(chance - (chance >> 5)).unwrap_or(0);
            }
            self.normalise();
        }

        fn direct(&mut self, bit: usize) {
            self.range >>= 1;
            if bit == 1 {
                self.low += u64::from(self.range);
            }
            self.normalise();
        }

        fn normalise(&mut self) {
            while self.range < TOP_OF_RANGE {
                self.range <<= 8;
                self.shift_low();
            }
        }

        fn tree(&mut self, base: usize, bits: usize, value: usize) {
            let mut node = 1;
            for place in (0..bits).rev() {
                let bit = (value >> place) & 1;
                self.bit(base + node, bit);
                node = (node << 1) | bit;
            }
        }

        fn reverse_tree(&mut self, base: usize, bits: usize, value: usize) {
            let mut node = 1;
            for place in 0..bits {
                let bit = (value >> place) & 1;
                self.bit(base + node, bit);
                node = (node << 1) | bit;
            }
        }

        fn shift_low(&mut self) {
            if self.low < 0xFF00_0000 || self.low >= 1 << 32 {
                let carry = u8::try_from(self.low >> 32).unwrap_or(0);
                let mut pending = self.cache;
                loop {
                    self.encoded.push(pending.wrapping_add(carry));
                    pending = 0xFF;
                    self.cache_size -= 1;
                    if self.cache_size == 0 {
                        break;
                    }
                }
                self.cache = u8::try_from((self.low >> 24) & 0xFF).unwrap_or(0);
            }
            self.cache_size += 1;
            self.low = (self.low & 0x00FF_FFFF) << 8;
        }
    }

    #[must_use]
    pub fn zws(stream: &[u8], declared: u32, dictionary: u32) -> Vec<u8> {
        let mut file = b"ZWS\x0a".to_vec();
        file.extend_from_slice(&declared.to_le_bytes());
        file.extend_from_slice(
            &u32::try_from(stream.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        file.push(0x5D);
        file.extend_from_slice(&dictionary.to_le_bytes());
        file.extend_from_slice(stream);
        file
    }

    #[must_use]
    pub fn cws(stream: &[u8], declared: u32) -> Vec<u8> {
        let mut file = b"CWS\x0a".to_vec();
        file.extend_from_slice(&declared.to_le_bytes());
        file.extend_from_slice(stream);
        file
    }

    #[must_use]
    pub fn stored_zlib(data: &[u8], block: usize) -> Vec<u8> {
        let mut stream = vec![0x78, 0x01];
        let blocks: Vec<&[u8]> = data.chunks(block).collect();
        for (at, chunk) in blocks.iter().enumerate() {
            stream.push(u8::from(at + 1 == blocks.len()));
            let length = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
            stream.extend_from_slice(&length.to_le_bytes());
            stream.extend_from_slice(&(length ^ 0xFFFF).to_le_bytes());
            stream.extend_from_slice(chunk);
        }
        let (mut low, mut high) = (1u32, 0u32);
        for &byte in data {
            low = (low + u32::from(byte)) % 65_521;
            high = (high + low) % 65_521;
        }
        stream.extend_from_slice(&((high << 16) | low).to_be_bytes());
        stream
    }
}

#[test]
fn every_measured_case_reaches_its_scan_and_assertions() {
    let (directory, compiled) = databases("flash-measured-cases");
    let mut checked: Vec<&str> = [END_OF_DATA_CASES, CORRUPT_DATA_CASES, SIZE_LIMIT_CASES]
        .iter()
        .flat_map(|prefixes| {
            check_measured(&directory, &compiled.image, prefixes, "every measured case")
        })
        .collect();
    checked.sort_unstable();
    let mut measured: Vec<&str> = MEASURED.iter().map(|measured| measured.case).collect();
    measured.sort_unstable();
    assert_eq!(checked, measured);
}
