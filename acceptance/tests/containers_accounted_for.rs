#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::help_file::{CONTENT, HelpFile};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::szdd_file::{self, NO_LETTER, literals, szdd_file};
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
0:0:49545346:MS CHM:CL_TYPE_ANY:CL_TYPE_MSCHM
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
";
const AT_THE_START: &str = "0";
const ANYWHERE: &str = "*";
const HELP_FILE_MAGIC_BYTES: usize = 4;
const HELP_FILE_CHUNK_BYTES: usize = 512;
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const OLE2_MAGIC_BYTES: usize = 8;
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

fn planted_help_file() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let mut help = HelpFile::of(&[
        ("/one.htm", &text_starting_with(first, 200)),
        ("/two.htm", &text_starting_with(second, 70_000)),
    ])
    .with_unlisted_compressed(&text_starting_with(third, 900))
    .with_compressed("/four.htm", &text_starting_with(fourth, 300))
    .with_stored("/#five", &text_starting_with(fifth, 60));
    help.chunk_bytes = HELP_FILE_CHUNK_BYTES;
    let written = help.written().unwrap();
    let structure = std::iter::once(HELP_FILE_MAGIC_BYTES..written.structure.end)
        .chain(
            written
                .system_files
                .into_iter()
                .filter(|(name, _)| *name != CONTENT)
                .map(|(_, at)| at),
        )
        .collect();
    Planted {
        name: "help file",
        file: written.bytes,
        structure,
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

fn scanner(directory: &Path, markers_at: &str) -> (Image, Scanner) {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let signatures: String = MARKERS
        .iter()
        .enumerate()
        .map(|(index, marker)| {
            format!(
                "Test.Marker{index}:0:{markers_at}:{}\n",
                lowercase_hex(marker)
            )
        })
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

fn is_never_lost_silently(directory: &str, markers_at: &str, planted: &Planted) {
    let directory = scratch_directory(directory).unwrap();
    let (_image, scanner) = scanner(&directory, markers_at);
    let silent = silent_losses(&scanner, planted);
    write_file(&directory.join(planted.name), &planted.file).unwrap();
    assert_eq!(silent, [], "{}", planted.name);
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    is_never_lost_silently(
        "containers-accounted-for",
        AT_THE_START,
        &planted_ole2_document(),
    );
}

#[test]
fn a_help_file_damaged_in_one_byte_never_loses_a_part_silently() {
    is_never_lost_silently("help-files-accounted-for", ANYWHERE, &planted_help_file());
}

#[test]
fn an_szdd_file_damaged_in_one_byte_never_loses_a_part_silently() {
    is_never_lost_silently(
        "szdd-files-accounted-for",
        AT_THE_START,
        &planted_szdd_file("szdd", NO_LETTER),
    );
}

#[test]
fn an_szdd_file_keeping_a_letter_damaged_in_one_byte_never_loses_a_part_silently() {
    is_never_lost_silently(
        "szdd-files-keeping-a-letter-accounted-for",
        AT_THE_START,
        &planted_szdd_file("szdd-keeping-a-letter", b'l'),
    );
}
