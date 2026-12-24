#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::install_shield::{
    EncodedFile, FILE_HEADER_BYTES, PACKAGE_HEADER_BYTES, PACKAGE_MARK, SETUP_STREAM_MARK,
    encoded_package, records, scrambled, setup_stream, zlib_stream,
};
use acceptance::install_shield_cabinets::{CabinetFile, CabinetSet, Edition, Packed};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::szdd_file::{self, NO_LETTER, literals, szdd_file};
use acceptance::windows_executable::program_with_resources;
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
0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:496e7374616c6c536869656c6400{292}0600000000000000????????????????0000000001:ISHIELD-MSI:CL_TYPE_ANY:CL_TYPE_ISHIELD_MSI
";
const MARK_GOES_ON_AT: usize = 260;
const LENGTH_WITHIN_THE_MARK: Range<usize> = 268..276;
const MARK_ENDS_AT: usize = 281;
const VERSION_ENDS_AT: usize = 8;
const FIRST_RECORD_NAMED_IN: usize = 35;
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;

struct Planted {
    name: String,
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
        name: "ole2".to_owned(),
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..first_stream_at).collect(),
    }
}

fn planted_parts() -> Vec<(String, Vec<u8>)> {
    MARKERS
        .iter()
        .zip([300, 12_000, 700, 25_000, 10_240])
        .enumerate()
        .map(|(place, (marker, length))| {
            (format!("{place}.exe"), text_starting_with(marker, length))
        })
        .collect()
}

fn behind_a_program(name: String, contents: &[u8], structure: Vec<Range<usize>>) -> Planted {
    let program = program_with_resources(&[]);
    let structure = structure
        .into_iter()
        .map(|range| range.start + program.len()..range.end + program.len())
        .collect();
    Planted {
        name,
        file: [program, contents.to_vec()].concat(),
        structure,
    }
}

fn places_of(file: &[u8], part: &[u8]) -> Range<usize> {
    let start = file
        .windows(part.len())
        .position(|window| window == part)
        .unwrap();
    start..start + part.len()
}

fn everything_but(file: &[u8], data: &[&[u8]]) -> Vec<Range<usize>> {
    let mut structure = Vec::new();
    let mut from = 0;
    for part in data {
        let place = places_of(file, part);
        structure.push(from..place.start);
        from = place.end;
    }
    structure.push(from..file.len());
    structure
}

fn after(start: usize, structure: Vec<Range<usize>>) -> Vec<Range<usize>> {
    structure
        .into_iter()
        .map(|range| range.start.max(start)..range.end)
        .collect()
}

fn planted_installshield_packages() -> Vec<Planted> {
    let parts = planted_parts();
    let files: Vec<EncodedFile> = parts
        .iter()
        .map(|(name, contents)| EncodedFile::holding(name, contents))
        .collect();
    let package = encoded_package(&files);
    let end_of_the_mark = PACKAGE_HEADER_BYTES + FILE_HEADER_BYTES;
    let mut structure = vec![
        PACKAGE_MARK.len()..PACKAGE_HEADER_BYTES + MARK_GOES_ON_AT,
        PACKAGE_HEADER_BYTES + LENGTH_WITHIN_THE_MARK.start
            ..PACKAGE_HEADER_BYTES + LENGTH_WITHIN_THE_MARK.end,
        PACKAGE_HEADER_BYTES + MARK_ENDS_AT..end_of_the_mark,
    ];
    let mut at = end_of_the_mark + files[0].stream.len();
    for file in &files[1..] {
        structure.push(at..at + FILE_HEADER_BYTES);
        at += FILE_HEADER_BYTES + file.stream.len();
    }
    let borrowed: Vec<(&str, &[u8])> = parts
        .iter()
        .map(|(name, contents)| (name.as_str(), contents.as_slice()))
        .collect();
    let stream = setup_stream(&borrowed);
    let data: Vec<Vec<u8>> = parts
        .iter()
        .map(|(name, contents)| scrambled(name.as_bytes(), &zlib_stream(contents)))
        .collect();
    let data: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let of_the_stream = after(SETUP_STREAM_MARK.len(), everything_but(&stream, &data));
    let named: Vec<(String, &[u8])> = parts
        .iter()
        .map(|(name, contents)| (name.clone(), contents.as_slice()))
        .collect();
    let plain = records(&named);
    let contents: Vec<&[u8]> = parts
        .iter()
        .map(|(_, contents)| contents.as_slice())
        .collect();
    let of_the_records = everything_but(&plain, &contents).split_off(1);
    vec![
        Planted {
            name: "installshield-package".to_owned(),
            file: package,
            structure,
        },
        behind_a_program("installshield-stream".to_owned(), &stream, of_the_stream),
        behind_a_program("installshield-records".to_owned(), &plain, of_the_records),
    ]
}

fn planted_installshield_cabinets(edition: Edition, packed: Packed) -> [Planted; 2] {
    let files: Vec<CabinetFile> = planted_parts()
        .iter()
        .map(|(name, contents)| CabinetFile::holding(name, contents, packed))
        .collect();
    let data: Vec<&[u8]> = files.iter().map(|file| file.data.as_slice()).collect();
    let whole = data.concat();
    let alone = CabinetSet::in_one_cabinet(edition, &files);
    let set = records(&CabinetSet::of(edition, &files, usize::MAX / 2).named());
    [
        Planted {
            name: format!("installshield-cabinet-{edition:?}-{packed:?}"),
            structure: after(VERSION_ENDS_AT, everything_but(&alone, &[&whole])),
            file: alone,
        },
        behind_a_program(
            format!("installshield-set-{edition:?}-{packed:?}"),
            &set,
            after(FIRST_RECORD_NAMED_IN, everything_but(&set, &[&whole])),
        ),
    ]
}

fn planted_szdd_file(name: &str, letter: u8) -> Planted {
    let contents = planted_ole2_document().file;
    let file = szdd_file(
        letter,
        u32::try_from(contents.len()).unwrap(),
        &szdd_file::data_of(&literals(&contents)),
    );
    let flags =
        (szdd_file::HEADER_BYTES..file.len()).step_by(BYTES_OF_EIGHT_LITERALS * ONE_FLAG_BYTE_IN);
    Planted {
        name: name.to_owned(),
        structure: std::iter::once(SZDD_MARK_BYTES..szdd_file::HEADER_BYTES)
            .chain(flags.map(|at| at..at + 1))
            .collect(),
        file,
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

fn nothing_is_lost_silently(directory_name: &str, all: &[Planted]) {
    let directory = scratch_directory(directory_name).unwrap();
    let (_image, scanner) = scanner(&directory);
    for planted in all {
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
    }
    let lost: Vec<_> = all
        .iter()
        .map(|planted| (&planted.name, silent_losses(&scanner, planted)))
        .filter(|(_, silent)| !silent.is_empty())
        .collect();
    assert!(lost.is_empty(), "{lost:?}");
}

fn no_cabinet_loses_a_file_silently(edition: Edition, packed: Packed) {
    nothing_is_lost_silently(
        &format!("installshield-accounted-for-{edition:?}-{packed:?}"),
        &planted_installshield_cabinets(edition, packed),
    );
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    nothing_is_lost_silently(
        "containers-accounted-for",
        &[
            planted_ole2_document(),
            planted_szdd_file("szdd", NO_LETTER),
            planted_szdd_file("szdd-keeping-a-letter", b'l'),
        ],
    );
}

#[test]
fn an_installshield_package_damaged_in_one_byte_never_loses_a_file_silently() {
    nothing_is_lost_silently(
        "installshield-packages-accounted-for",
        &planted_installshield_packages(),
    );
}

#[test]
fn an_installshield_cabinet_of_the_first_versions_holding_files_in_chunks_never_loses_one_silently()
{
    no_cabinet_loses_a_file_silently(Edition::FilesPointedAt, Packed::InChunks);
}

#[test]
fn an_installshield_cabinet_of_the_first_versions_holding_files_as_one_stream_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesPointedAt, Packed::AsOneStream);
}

#[test]
fn an_installshield_cabinet_of_the_first_versions_holding_files_as_they_are_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesPointedAt, Packed::NotAtAll);
}

#[test]
fn an_installshield_cabinet_of_the_later_versions_holding_files_in_chunks_never_loses_one_silently()
{
    no_cabinet_loses_a_file_silently(Edition::FilesInRecords, Packed::InChunks);
}

#[test]
fn an_installshield_cabinet_of_the_later_versions_holding_files_as_one_stream_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesInRecords, Packed::AsOneStream);
}

#[test]
fn an_installshield_cabinet_of_the_later_versions_holding_files_as_they_are_never_loses_one_silently()
 {
    no_cabinet_loses_a_file_silently(Edition::FilesInRecords, Packed::NotAtAll);
}
