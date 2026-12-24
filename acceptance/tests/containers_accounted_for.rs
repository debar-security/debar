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
use acceptance::seven_zip_archive::{
    Archive as SevenZipArchive, Entry, Folder, Method, crc32, seven_zip_archive,
};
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
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
";
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const SEVEN_ZIP_MAGIC_BYTES: usize = 6;
const SEVEN_ZIP_START_HEADER_BYTES: usize = 32;
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;

struct Planted {
    name: &'static str,
    file: Vec<u8>,
    structure: Vec<Range<usize>>,
    resealed: fn(&mut [u8]),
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
        resealed: |_| {},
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
        resealed: |_| {},
    }
}

fn planted_7z_archive() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let written = seven_zip_archive(&SevenZipArchive::new(
        &[
            Folder::of(Method::Lzma2),
            Folder::of(Method::Copy),
            Folder::of(Method::Lzma),
        ],
        vec![
            Entry::file("one", &text_starting_with(first, 200), 0),
            Entry::file("two", &text_starting_with(second, 900), 0),
            Entry::file("three", &text_starting_with(third, 70), 1),
            Entry::file("four", &text_starting_with(fourth, 300), 1),
            Entry::file("five", &text_starting_with(fifth, 400), 2),
        ],
    ))
    .unwrap();
    Planted {
        name: "7z",
        structure: vec![
            SEVEN_ZIP_MAGIC_BYTES..SEVEN_ZIP_START_HEADER_BYTES,
            written.header,
        ],
        file: written.bytes,
        resealed: a_7z_archives_header_resealed,
    }
}

fn a_7z_archives_header_resealed(file: &mut [u8]) {
    let field = |file: &[u8], at: usize| {
        usize::try_from(u64::from_le_bytes(file[at..at + 8].try_into().unwrap())).ok()
    };
    let header = field(file, 12)
        .and_then(|offset| offset.checked_add(SEVEN_ZIP_START_HEADER_BYTES))
        .zip(field(file, 20))
        .and_then(|(start, length)| Some(start..start.checked_add(length)?));
    if let Some(header) = header.and_then(|header| file.get(header)) {
        let check = crc32(header).to_le_bytes();
        file[28..32].copy_from_slice(&check);
    }
    let check = crc32(&file[12..32]).to_le_bytes();
    file[8..12].copy_from_slice(&check);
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
            let mut resealed = file.clone();
            (planted.resealed)(&mut resealed);
            for damaged in [&file, &resealed] {
                if seen(scanner, damaged) == Seen::Silent {
                    silent.push((at, changed));
                }
            }
        }
        file[at] = whole;
    }
    silent
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let directory = scratch_directory("containers-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory);
    for planted in [
        planted_ole2_document(),
        planted_szdd_file("szdd", NO_LETTER),
        planted_szdd_file("szdd-keeping-a-letter", b'l'),
        planted_7z_archive(),
    ] {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}
