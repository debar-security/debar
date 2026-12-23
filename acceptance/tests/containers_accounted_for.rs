#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

mod distribution;

use acceptance::hangul_document::{
    BYTES_BEFORE_THE_CIPHERED, COMPRESSED, document_information, header, raw_deflate,
};
use acceptance::hangul3_document::{
    HEADERS_END_AT, Hangul3Document, OLE2_BLOCK, SIGNATURE, block, body, drawing, paragraph,
    picture,
};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use distribution::distributed;

const MARKERS: [&[u8]; 5] = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:48575020446f63756d656e742046696c652056332e3030201a0102030405:HWP3:CL_TYPE_ANY:CL_TYPE_HWP3
";
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;
const KEY_SEED: u32 = 0x1234_567d;

struct Planted {
    name: &'static str,
    file: Vec<u8>,
    structure: Vec<Range<usize>>,
}

fn text_starting_with(marker: &[u8], length: usize) -> Vec<u8> {
    let mut text = marker.to_vec();
    let mut line = 0u32;
    while text.len() < length {
        text.extend_from_slice(format!(" line {line} of a part").as_bytes());
        line += 1;
    }
    text.truncate(length);
    text
}

fn numbers_after(marker: &[u8], length: usize) -> Vec<u8> {
    let mut number = 1u32;
    let mut numbers = marker.to_vec();
    while numbers.len() < length {
        number = number.wrapping_mul(0x9e37_79b1).rotate_left(7);
        numbers.extend_from_slice(format!("{number} ").as_bytes());
    }
    numbers
}

fn compressed_stream(text: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(
        u32::try_from(text.len()).unwrap().to_le_bytes().to_vec(),
        flate2::Compression::default(),
    );
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn planted_ole2_document() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let file = ole2_document(&[
        Node::stream("One", &text_starting_with(first, 200)),
        Node::storage(
            "Inner",
            vec![
                Node::stream("Two", &text_starting_with(second, LARGE_STREAM_BYTES)),
                Node::stream("Three", &text_starting_with(third, 700)),
            ],
        ),
        Node::stream("Four", &text_starting_with(fourth, LARGE_STREAM_BYTES)),
        Node::stream(
            "Compressed",
            &compressed_stream(&text_starting_with(fifth, LARGE_STREAM_BYTES)),
        ),
    ]);
    let first_stream_at = file
        .windows(first.len())
        .position(|window| window == first)
        .unwrap();
    Planted {
        name: "ole2",
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..first_stream_at).collect(),
    }
}

fn position_of(wanted: &[u8], file: &[u8]) -> usize {
    file.windows(wanted.len())
        .position(|window| window == wanted)
        .unwrap()
}

fn planted_hangul_document() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let small = |marker: &[u8]| raw_deflate(&text_starting_with(marker, 400));
    let large = |marker: &[u8]| raw_deflate(&numbers_after(marker, 3 * LARGE_STREAM_BYTES));
    let information = raw_deflate(&document_information(&[0x1a]));
    let view = distributed(&large(fourth), KEY_SEED);
    let file = ole2_document(&[
        Node::stream("FileHeader", &header(COMPRESSED)),
        Node::stream("DocInfo", &information),
        Node::storage(
            "BodyText",
            vec![
                Node::stream("Section0", &large(first)),
                Node::stream("Section1", &small(second)),
            ],
        ),
        Node::storage(
            "DocHistory",
            vec![Node::stream("VersionLog0", &small(third))],
        ),
        Node::storage("ViewText", vec![Node::stream("Section0", &view)]),
        Node::storage(
            "BinData",
            vec![Node::stream("BIN001A.txt", &text_starting_with(fifth, 300))],
        ),
    ]);
    let section_at = position_of(&large(first), &file);
    let view_at = position_of(&view, &file);
    let small_streams_at = position_of(&header(COMPRESSED), &file);
    let small_streams_end = position_of(&small(second), &file);
    assert!(small_streams_at < small_streams_end);
    Planted {
        name: "hangul",
        structure: vec![
            OLE2_MAGIC_BYTES..section_at.min(small_streams_at),
            small_streams_at..small_streams_end,
            view_at..view_at + BYTES_BEFORE_THE_CIPHERED,
        ],
        file,
    }
}

fn planted_hangul_3_document() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let starting_with = |marker: &[u8]| text_starting_with(marker, 300);
    let ole2 = ole2_document(&[Node::stream("Contents", &starting_with(second))]);
    let document = Hangul3Document {
        first_block: starting_with(fourth),
        behind_the_body: starting_with(fifth),
        ..Hangul3Document::compressed(body(
            &[
                paragraph(&drawing(&starting_with(first))),
                paragraph(b"m o r e "),
            ],
            &[picture(&starting_with(third)), block(OLE2_BLOCK, &ole2)],
        ))
    };
    Planted {
        name: "hangul-3",
        file: document.file(),
        structure: std::iter::once(SIGNATURE.len()..HEADERS_END_AT).collect(),
    }
}

fn scanner(directory: &Path) -> (Image, Scanner) {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let signatures: String = MARKERS
        .iter()
        .enumerate()
        .map(|(index, marker)| format!("Test.Marker{index}:0:0:{}\n", lowercase_hex(marker)))
        .collect::<Vec<String>>()
        .concat();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    let compiled = compile(&databases, directory, "markers").unwrap();
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
        ],
    })
    .unwrap();
    let image = Image::open(&compiled.image, &settings).unwrap();
    let scanner = Scanner::new(&image, settings).unwrap();
    (image, scanner)
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    EveryMarker,
    SomethingNamed,
    Silent,
}

fn seen(scanner: &Scanner, file: &[u8]) -> Seen {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("planted"));
    if result.detections().len() == MARKERS.len() {
        return Seen::EveryMarker;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } if not_scanned.is_empty() => Seen::Silent,
        FileResult::Scanned { .. } | FileResult::Failed { .. } => Seen::SomethingNamed,
        FileResult::Skipped { .. } => Seen::Silent,
    }
}

fn silent_losses(scanner: &Scanner, planted: &Planted) -> Vec<(usize, u8)> {
    assert_eq!(
        seen(scanner, &planted.file),
        Seen::EveryMarker,
        "{}: untouched",
        planted.name
    );
    let mut silent = Vec::new();
    let mut file = planted.file.clone();
    for at in planted.structure.iter().cloned().flatten() {
        let whole = file[at];
        for changed in [whole ^ 0x01, whole ^ 0x80, 0x00, 0xff] {
            if changed == whole {
                continue;
            }
            file[at] = changed;
            if seen(scanner, &file) == Seen::Silent {
                silent.push((at, changed));
            }
        }
        file[at] = whole;
    }
    silent
}

fn no_part_is_lost_silently(test: &str, planted: &Planted) {
    let directory = scratch_directory(test).unwrap();
    let (_image, scanner) = scanner(&directory);
    let silent = silent_losses(&scanner, planted);
    write_file(&directory.join(planted.name), &planted.file).unwrap();
    assert_eq!(silent, [], "{}", planted.name);
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    no_part_is_lost_silently("containers-accounted-for", &planted_ole2_document());
}

#[test]
fn a_hangul_document_damaged_in_one_byte_never_loses_a_part_silently() {
    no_part_is_lost_silently("hangul-accounted-for", &planted_hangul_document());
}

#[test]
fn a_hangul_3_document_damaged_in_one_byte_never_loses_a_part_silently() {
    no_part_is_lost_silently("hangul-3-accounted-for", &planted_hangul_3_document());
}
