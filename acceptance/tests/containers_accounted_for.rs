#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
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
0:0:45474741:EGG:CL_TYPE_ANY:CL_TYPE_EGG
0:0:414c5a01:ALZ:CL_TYPE_ANY:CL_TYPE_ALZ
";
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;
const EGG_MAGIC_BYTES: usize = 4;
const ALZ_MAGIC_BYTES: usize = 4;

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

fn planted_egg_archive() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let mut file = egg_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(EGG_MAGIC_BYTES..file.len()).collect();
    for (entry, comment) in [
        (
            egg_archive::Entry::stored("one", &text_starting_with(first, 300)),
            b"".as_slice(),
        ),
        (
            egg_archive::Entry::deflated("two", &text_starting_with(second, 900)).commented(third),
            third,
        ),
        (
            egg_archive::Entry::deflated("four", &text_starting_with(fourth, 500)),
            b"",
        ),
    ] {
        let header = entry.header();
        structure.extend(around_the_comment(file.len(), header.len(), comment));
        file.extend_from_slice(&header);
        file.extend_from_slice(&entry.blocks_bytes());
    }
    let ending = [egg_archive::comment(fifth), egg_archive::END_MARK.to_vec()].concat();
    structure.extend(around_the_comment(file.len(), ending.len(), fifth));
    file.extend_from_slice(&ending);
    Planted {
        name: "egg",
        file,
        structure,
    }
}

fn around_the_comment(at: usize, length: usize, comment: &[u8]) -> [Range<usize>; 2] {
    let end = at + length;
    let after = end - egg_archive::END_MARK.len();
    [at..after - comment.len(), after..end]
}

fn planted_solid_egg_archive() -> Planted {
    let texts: Vec<Vec<u8>> = MARKERS
        .iter()
        .map(|marker| text_starting_with(marker, 400))
        .collect();
    let files: Vec<(&str, &[u8])> = texts.iter().map(|text| ("file", text.as_slice())).collect();
    let run = egg_archive::Block::deflated(&texts.concat());
    let file = egg_archive::solid_egg_archive(&files, std::slice::from_ref(&run));
    let data_at = file.len() - egg_archive::END_MARK.len() - run.packed_size();
    let structure = [
        EGG_MAGIC_BYTES..data_at,
        file.len() - egg_archive::END_MARK.len()..file.len(),
    ];
    Planted {
        name: "solid-egg",
        file,
        structure: structure.into(),
    }
}

fn planted_alz_archive() -> Planted {
    let mut file = alz_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(ALZ_MAGIC_BYTES..file.len()).collect();
    for (marker, is_stored) in MARKERS.iter().zip([true, false, false, true, false]) {
        let contents = text_starting_with(marker, 500);
        let entry = if is_stored {
            alz_archive::Entry::stored("file", &contents)
        } else {
            alz_archive::Entry::deflated("file", &contents)
        };
        structure.push(file.len()..file.len() + entry.header().len());
        file.extend_from_slice(&entry.bytes());
    }
    let ending = alz_archive::ending();
    structure.push(file.len()..file.len() + ending.len());
    file.extend_from_slice(&ending);
    Planted {
        name: "alz",
        file,
        structure,
    }
}

fn small_egg_archive(name: &'static str, head: Vec<u8>) -> Planted {
    let mut file = head;
    let mut structure: Vec<Range<usize>> = std::iter::once(EGG_MAGIC_BYTES..file.len()).collect();
    for marker in MARKERS {
        for entry in [
            egg_archive::Entry::of("a", Vec::new()).packed_on_windows(true),
            egg_archive::Entry::stored("b", marker),
        ] {
            let packed = if entry.blocks_bytes().is_empty() {
                0
            } else {
                marker.len()
            };
            let bytes = entry.bytes();
            structure.push(file.len()..file.len() + bytes.len() - packed);
            file.extend_from_slice(&bytes);
        }
    }
    file.extend_from_slice(&egg_archive::END_MARK);
    Planted {
        name,
        file,
        structure,
    }
}

fn small_alz_archive() -> Planted {
    let mut file = alz_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(ALZ_MAGIC_BYTES..file.len()).collect();
    for marker in MARKERS {
        file.extend_from_slice(&alz_archive::Entry::directory("a").bytes());
        let entry = alz_archive::Entry::stored("b", marker);
        file.extend_from_slice(&entry.bytes());
        let header = entry.header().len() + alz_archive::Entry::directory("a").bytes().len();
        let end = file.len() - marker.len();
        structure.push(end - header..end);
    }
    file.extend_from_slice(&alz_archive::ending());
    Planted {
        name: "small-alz",
        file,
        structure,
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

fn seen(scanner: &Scanner, file: &[u8], markers: &[&[u8]]) -> Seen {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("planted"));
    if result.detections().len() == markers.len() {
        return Seen::EveryMarker;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } if not_scanned.is_empty() => Seen::Silent,
        FileResult::Scanned { .. } | FileResult::Failed { .. } => Seen::SomethingNamed,
        FileResult::Skipped { .. } => Seen::Silent,
    }
}

fn few_values(whole: u8) -> Vec<u8> {
    vec![whole ^ 0x01, whole ^ 0x80, 0x00, 0xff]
}

fn every_value(_whole: u8) -> Vec<u8> {
    (0..=u8::MAX).collect()
}

fn silent_losses(
    scanner: &Scanner,
    planted: &Planted,
    values: fn(u8) -> Vec<u8>,
) -> Vec<(usize, u8)> {
    assert_eq!(
        seen(scanner, &planted.file, &MARKERS),
        Seen::EveryMarker,
        "{}: untouched",
        planted.name
    );
    let mut silent = Vec::new();
    let mut file = planted.file.clone();
    for at in planted.structure.iter().cloned().flatten() {
        let whole = file[at];
        for changed in values(whole) {
            if changed == whole {
                continue;
            }
            file[at] = changed;
            if seen(scanner, &file, &MARKERS) == Seen::Silent {
                silent.push((at, changed));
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
        planted_egg_archive(),
        planted_solid_egg_archive(),
        planted_alz_archive(),
    ] {
        let silent = silent_losses(&scanner, &planted, few_values);
        write_file(&directory.join(planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

#[test]
fn a_small_archive_with_a_byte_of_any_other_value_never_loses_a_file_silently() {
    let directory = scratch_directory("small-archives-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory);
    for planted in [
        small_egg_archive("small-egg", egg_archive::head()),
        small_egg_archive("small-solid-egg", egg_archive::head_of_a_solid_archive(&[])),
        small_alz_archive(),
    ] {
        let silent = silent_losses(&scanner, &planted, every_value);
        write_file(&directory.join(planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

fn an_egg_of(head: Vec<u8>, marker: &[u8]) -> Vec<u8> {
    [
        head,
        egg_archive::Entry::stored("a", marker).bytes(),
        egg_archive::Entry::of("b", Vec::new()).bytes(),
        egg_archive::END_MARK.to_vec(),
    ]
    .concat()
}

fn a_plain_egg_of(marker: &[u8]) -> Vec<u8> {
    an_egg_of(egg_archive::head(), marker)
}

fn a_solid_egg_of(marker: &[u8]) -> Vec<u8> {
    an_egg_of(egg_archive::head_of_a_solid_archive(&[]), marker)
}

fn an_alz_of(marker: &[u8]) -> Vec<u8> {
    alz_archive::alz_archive(&[
        alz_archive::Entry::stored("a", marker),
        alz_archive::Entry::directory("b"),
    ])
}

#[test]
fn three_archives_behind_each_other_never_lose_a_file_silently() {
    let directory = scratch_directory("three-archives-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory);
    let kinds = [a_plain_egg_of, a_solid_egg_of, an_alz_of];
    let [first, second, third, ..] = MARKERS;
    for (one, two, three) in kinds.iter().flat_map(|one| {
        let others = kinds.iter().flat_map(|two| kinds.map(|three| (two, three)));
        others.map(move |(two, three)| (one, two, three))
    }) {
        let before = one(first);
        let marker_at = before
            .windows(first.len())
            .position(|bytes| bytes == first)
            .unwrap();
        let mut file = [before.clone(), two(second), three(third)].concat();
        let its_structure =
            (EGG_MAGIC_BYTES..marker_at).chain(marker_at + first.len()..before.len());
        for at in its_structure {
            let whole = file[at];
            for changed in every_value(whole) {
                file[at] = changed;
                assert_ne!(
                    seen(&scanner, &file, &[first, second, third]),
                    Seen::Silent,
                    "byte {at} is {changed} in {}",
                    lowercase_hex(&file)
                );
            }
            file[at] = whole;
        }
    }
}
