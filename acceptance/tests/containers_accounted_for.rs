#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::szdd_file::{self, NO_LETTER, literals, szdd_file};
use acceptance::xar_archive::{Members, Method, archive_around, table_of_contents, zlib};
use acceptance::xml_document::{Language, base64_lines, file_types, stored_deflate};
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};

const MARKERS: [&[u8]; 5] = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:78617221:XAR:CL_TYPE_ANY:CL_TYPE_XAR
0:0:425a68:BZip2:CL_TYPE_ANY:CL_TYPE_BZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
";
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const OLE2_MAGIC_BYTES: usize = 8;
const XAR_MAGIC_BYTES: usize = 4;
const LZMA_HEADER_BYTES: usize = 13;
const EMBEDDED_FILE_BYTES: usize = 100;
const LARGE_STREAM_BYTES: usize = 5_000;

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

fn planted_xml_document(name: &'static str, language: Language, parts: [&str; 5]) -> Planted {
    let texts = MARKERS.map(|marker| text_starting_with(marker, EMBEDDED_FILE_BYTES));
    let mut file = Vec::new();
    let mut structure = Vec::new();
    let body = parts
        .iter()
        .zip(&texts)
        .map(|(part, text)| {
            part.replace("CODED", &base64_lines(text))
                .replace("PACKED", &base64_lines(&stored_deflate(text)))
                .replace("PLAIN", std::str::from_utf8(text).unwrap())
        })
        .collect::<String>();
    let document = language.document(&body);
    let mark_ends_at = document
        .windows(language.mark().len())
        .position(|window| window == language.mark().as_bytes())
        .unwrap()
        + language.mark().len();
    file.extend_from_slice(&document);
    let mut from = mark_ends_at;
    for (part, text) in parts.iter().zip(&texts) {
        let coded = [
            base64_lines(text),
            base64_lines(&stored_deflate(text)),
            std::str::from_utf8(text).unwrap().to_owned(),
        ]
        .into_iter()
        .zip(["CODED", "PACKED", "PLAIN"])
        .find_map(|(coded, stands_for)| part.contains(stands_for).then_some(coded))
        .unwrap();
        let at = from
            + file[from..]
                .windows(coded.len())
                .position(|window| window == coded.as_bytes())
                .unwrap();
        structure.push(from..at);
        from = at + coded.len();
    }
    structure.push(from..file.len());
    Planted {
        name,
        file,
        structure,
    }
}

fn planted_word_document() -> Planted {
    let picture = "<w:pict><w:binData w:name=\"wordml://1.jpg\">CODED</w:binData></w:pict>";
    planted_xml_document(
        "word-2003-xml",
        Language::Word,
        [
            picture,
            "<w:styles><w:binData>CODED</w:binData></w:styles>",
            "<w:p a=\"1\"><w:t>words &amp; more</w:t></w:p><w:binData>CODED</w:binData>",
            "<!-- a comment --><w:binData>CODED</w:binData>",
            picture,
        ],
    )
}

fn planted_hangul_document() -> Planted {
    planted_xml_document(
        "hwpml",
        Language::Hangul,
        [
            "<BINDATA Encoding=\"Base64\">CODED</BINDATA>",
            "<BINDATA Compress=\"true\" Encoding=\"Base64\">PACKED</BINDATA>",
            "<BODY><BINDATA Encoding=\"Base64\">CODED</BINDATA></BODY>",
            "<SCRIPTHEADER>PLAIN</SCRIPTHEADER>",
            "<BINDATA Encoding=\"Base64\" Compress=\"true\">PACKED</BINDATA>",
        ],
    )
}

fn planted_package() -> Planted {
    let chunk = "<pdf><document><chunk>CODED</chunk></document></pdf>";
    planted_xml_document(
        "xdp",
        Language::Package,
        [
            chunk,
            chunk,
            "<document><chunk>CODED</chunk></document>",
            chunk,
            chunk,
        ],
    )
}

fn planted_xar_archive() -> Planted {
    let texts = MARKERS.map(|marker| text_starting_with(marker, LARGE_STREAM_BYTES));
    let members: Vec<(Method, &[u8])> = Method::ALL
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    let members = Members::holding(&members).unwrap();
    let file = members.archive().unwrap();
    let heap_at = file.len() - members.heap.len();
    let packed = |method: Method, text: &[u8]| method.packed(text).unwrap().len();
    let stored_ends_at = heap_at + LARGE_STREAM_BYTES;
    let lzma_at = stored_ends_at + packed(Method::Zlib, &texts[1]);
    let lzma_ends_at = lzma_at + packed(Method::LzmaAlone, &texts[2]);
    Planted {
        name: "xar",
        structure: vec![
            XAR_MAGIC_BYTES..heap_at,
            stored_ends_at..lzma_at + LZMA_HEADER_BYTES,
            lzma_ends_at..file.len(),
        ],
        file,
    }
}

fn planted_szdd_file(name: &'static str, letter: u8) -> Planted {
    let contents = planted_ole2_document().file;
    let file = szdd_file(
        letter,
        u32::try_from(contents.len()).unwrap(),
        &szdd_file::data_of(&literals(&contents)),
    );
    let flags =
        (szdd_file::HEADER_BYTES..file.len()).step_by(BYTES_OF_EIGHT_LITERALS * ONE_FLAG_BYTE_IN);
    Planted {
        name,
        structure: std::iter::once(SZDD_MARK_BYTES..szdd_file::HEADER_BYTES)
            .chain(flags.map(|at| at..at + 1))
            .collect(),
        file,
    }
}

fn scanner(directory: &Path) -> (Image, Scanner) {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        (FILE_TYPES.to_owned() + &file_types()).as_bytes(),
    )
    .unwrap();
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

fn check_that_no_part_is_lost_silently(planted: &Planted) {
    let directory =
        scratch_directory(&format!("containers-accounted-for-{}", planted.name)).unwrap();
    let (_image, scanner) = scanner(&directory);
    let silent = silent_losses(&scanner, planted);
    write_file(&directory.join(planted.name), &planted.file).unwrap();
    assert_eq!(silent, [], "{}", planted.name);
}

#[test]
fn an_szdd_file_damaged_in_one_byte_never_loses_a_part_silently() {
    check_that_no_part_is_lost_silently(&planted_szdd_file("szdd", NO_LETTER));
    check_that_no_part_is_lost_silently(&planted_szdd_file("szdd-keeping-a-letter", b'l'));
}

#[test]
fn an_ole2_document_damaged_in_one_byte_never_loses_a_part_silently() {
    check_that_no_part_is_lost_silently(&planted_ole2_document());
}

#[test]
fn a_word_2003_xml_document_damaged_in_one_byte_never_loses_a_part_silently() {
    check_that_no_part_is_lost_silently(&planted_word_document());
}

#[test]
fn an_hwpml_document_damaged_in_one_byte_never_loses_a_part_silently() {
    check_that_no_part_is_lost_silently(&planted_hangul_document());
}

#[test]
fn an_xdp_package_damaged_in_one_byte_never_loses_a_part_silently() {
    check_that_no_part_is_lost_silently(&planted_package());
}

#[test]
fn a_xar_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    check_that_no_part_is_lost_silently(&planted_xar_archive());
}

#[test]
fn a_xar_archive_whose_table_is_changed_in_one_byte_never_loses_a_part_silently() {
    let texts = MARKERS.map(|marker| text_starting_with(marker, EMBEDDED_FILE_BYTES));
    let members: Vec<(Method, &[u8])> = Method::ALL
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    let members = Members::holding(&members).unwrap();
    let table = table_of_contents(&members.files);
    let directory = scratch_directory("containers-accounted-for-xar-table").unwrap();
    let (_image, scanner) = scanner(&directory);
    let mut silent = Vec::new();
    for at in 0..table.len() {
        for changed in [table[at] ^ 0x01, table[at] ^ 0x80, 0x00, b'<', b'9'] {
            if changed == table[at] {
                continue;
            }
            let mut damaged = table.clone();
            damaged[at] = changed;
            let archive = archive_around(&zlib(&damaged).unwrap(), damaged.len(), &members.heap);
            if seen(&scanner, &archive) == Seen::Silent {
                silent.push((at, changed));
            }
        }
    }
    assert_eq!(silent, []);
}
