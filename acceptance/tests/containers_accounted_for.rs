#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use lha_archive::Entry as LhaEntry;

const MARKERS: [&[u8]; 5] = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:2:2d6c68:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
";
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;
const LHA_MARK: Range<usize> = 2..7;

struct Planted {
    name: String,
    markers: usize,
    file: Vec<u8>,
    structure: Vec<Range<usize>>,
    where_bytes_come_and_go: Vec<Range<usize>>,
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
        name: "ole2".to_owned(),
        markers: MARKERS.len(),
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..first_stream_at).collect(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_lha_archives(level: u8, joined: &[usize]) -> Planted {
    const COMMENT: u8 = 0x3f;
    let [first, second, third, fourth, fifth] = MARKERS;
    let stored = LhaEntry::stored("one", &text_starting_with(second, 300)).at_level(level);
    let entries = [
        if level == 0 {
            stored.with_bytes_beside_the_name(first)
        } else {
            stored.extended_by(COMMENT, first)
        },
        LhaEntry::compressed("two", "-lh5-", &text_starting_with(third, 900)).at_level(level),
        LhaEntry::compressed("three", "-lh1-", &text_starting_with(fourth, 500)).at_level(level),
        LhaEntry::compressed("four", "-lhx-", &text_starting_with(fifth, 700)).at_level(level),
    ]
    .map(LhaEntry::with_a_checked_header);
    let mut file = Vec::new();
    let mut structure = Vec::new();
    let mut left = &entries[..];
    for files in joined {
        let (these, more) = left.split_at(*files);
        for entry in these {
            structure.push(file.len()..file.len() + entry.header_length());
            file.extend_from_slice(&entry.bytes());
        }
        structure.push(file.len()..file.len() + 1);
        file.push(0);
        left = more;
    }
    assert!(left.is_empty());
    let comment_at = file
        .windows(first.len())
        .position(|window| window == first)
        .unwrap();
    let behind_the_comment = comment_at + first.len()..structure[0].end;
    structure[0] = LHA_MARK.end..comment_at;
    structure.push(behind_the_comment);
    let where_bytes_come_and_go = structure.clone();
    structure.push(0..LHA_MARK.start);
    let archives = joined.len();
    Planted {
        name: format!("lha-level-{level}-in-{archives}"),
        markers: MARKERS.len(),
        file,
        structure,
        where_bytes_come_and_go,
        resealed: lha_headers_resealed,
    }
}

fn planted_lha_archives_behind_an_end_mark() -> Vec<Planted> {
    const ON_AN_AMIGA: u8 = b'A';
    const ON_UNIX: u8 = b'U';
    const COMMENT: u8 = 0x3f;
    const FIRST_FILE: &str = "first";
    let [marker, ..] = MARKERS;
    let text = text_starting_with(marker, 300);
    let file = |name: &str| LhaEntry::compressed(name, "-lh5-", &text);
    let ends_in_zeros = [&text[..], &[0; 40]].concat();
    let commented = "name\0and a comment";
    let stating_two_bytes_less = {
        let mut bytes = file("name").at_level(2).extended_by(COMMENT, b"").bytes();
        bytes[0] -= 2;
        bytes
    };
    let before = LhaEntry::stored(FIRST_FILE, &text_starting_with(b"nothing", 100)).bytes();
    [
        (
            "an Amiga comment, level 0",
            file(commented).made_on(ON_AN_AMIGA).bytes(),
            &b"\0"[..],
        ),
        (
            "an Amiga comment, level 1",
            file(commented).made_on(ON_AN_AMIGA).at_level(1).bytes(),
            b"\0",
        ),
        (
            "data that ends in zeros",
            LhaEntry::packed_as("name", "-lz4-", &ends_in_zeros, ends_in_zeros.clone())
                .at_level(2)
                .bytes(),
            b"\0",
        ),
        (
            "text behind its end",
            file("name").at_level(3).bytes(),
            b"\0a line of text\r\n",
        ),
        (
            "no name",
            file("")
                .made_on(ON_UNIX)
                .with_bytes_beside_the_name(&[7; 11])
                .bytes(),
            b"\0",
        ),
        ("a size of two bytes less", stating_two_bytes_less, b"\0"),
    ]
    .into_iter()
    .map(|(name, second, behind)| {
        let archive_at = before.len() + 1;
        let mark = archive_at + LHA_MARK.start - 1..archive_at + LHA_MARK.end;
        let file = [&before[..], b"\0", &second, behind].concat();
        Planted {
            name: format!("lha-behind-{name}"),
            markers: 1,
            file,
            structure: vec![mark.clone()],
            where_bytes_come_and_go: vec![mark],
            resealed: lha_headers_resealed,
        }
    })
    .collect()
}

fn lha_headers_resealed(file: &mut [u8]) {
    for at in 0..file.len().saturating_sub(40) {
        if file[at + 2..at + 4] == *b"-l" && file[at + 6] == b'-' {
            lha_archive::reseal(&mut file[at..]);
        }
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

fn seen(scanner: &Scanner, file: &[u8], markers: usize) -> Seen {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("planted"));
    if result.detections().len() == markers {
        return Seen::EveryMarker;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } if not_scanned.is_empty() => Seen::Silent,
        FileResult::Scanned { .. } | FileResult::Failed { .. } => Seen::SomethingNamed,
        FileResult::Skipped { .. } => Seen::Silent,
    }
}

fn silent_losses(scanner: &Scanner, planted: &Planted) -> Vec<(&'static str, usize, u8)> {
    assert_eq!(
        seen(scanner, &planted.file, planted.markers),
        Seen::EveryMarker,
        "{}: untouched",
        planted.name
    );
    let mut silent = Vec::new();
    let mut judge = |how: &'static str, at: usize, byte: u8, damaged: &[u8]| {
        if seen(scanner, damaged, planted.markers) == Seen::Silent {
            silent.push((how, at, byte));
        }
    };
    let mut file = planted.file.clone();
    for at in planted.structure.iter().cloned().flatten() {
        let whole = file[at];
        for changed in [whole ^ 0x01, whole ^ 0x80, 0x00, 0xff] {
            if changed == whole {
                continue;
            }
            file[at] = changed;
            judge("changed", at, changed, &file);
            let mut resealed = file.clone();
            (planted.resealed)(&mut resealed);
            judge("changed and resealed", at, changed, &resealed);
        }
        file[at] = whole;
    }
    for at in planted.where_bytes_come_and_go.iter().cloned().flatten() {
        let (before, from_here) = planted.file.split_at(at);
        for more in [b'x', 0xff] {
            judge("inserted", at, more, &[before, &[more], from_here].concat());
        }
        judge("deleted", at, 0, &[before, &from_here[1..]].concat());
        if let [one, two, behind @ ..] = from_here {
            judge(
                "changed with the next",
                at,
                0,
                &[before, &[one ^ 0x50, two ^ 0x50], behind].concat(),
            );
        }
    }
    silent
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let directory = scratch_directory("containers-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory);
    let mut every = vec![planted_ole2_document()];
    for level in [0, 1, 2, 3] {
        every.push(planted_lha_archives(level, &[4]));
        every.push(planted_lha_archives(level, &[1, 3]));
    }
    every.extend(planted_lha_archives_behind_an_end_mark());
    for planted in every {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}
