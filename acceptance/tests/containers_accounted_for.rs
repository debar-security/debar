#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::szdd_file::{self, NO_LETTER, literals, szdd_file};
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use autoit_script::{
    BEFORE_THE_SCRIPT, EQUALS, Member, PLAIN_SCRIPT, TOKENISED_SCRIPT, Version, autoit_archive,
    quoted, script, variable,
};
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
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
";
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const AUTOIT_MARK_BYTES: usize = 24;
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;

struct Planted {
    name: &'static str,
    file: Vec<u8>,
    structure: Vec<Range<usize>>,
    fields_at_every_value: Vec<Range<usize>>,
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
        fields_at_every_value: Vec::new(),
    }
}

fn planted_autoit_script(version: Version) -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let packed =
        |kind, marker, length| Member::packed(version, kind, &text_starting_with(marker, length));
    let script = match version {
        Version::Ea05 => packed(PLAIN_SCRIPT, third, 600),
        Version::Ea06 => Member::packed(
            version,
            TOKENISED_SCRIPT,
            &script(&[vec![
                variable("LINE"),
                EQUALS,
                quoted(&String::from_utf8(text_starting_with(third, 300)).unwrap()),
            ]]),
        ),
    };
    let written = autoit_archive(
        version,
        &[
            packed("FILE", first, 200),
            Member::stored("FILE", &text_starting_with(second, 60)),
            Member::stored(BEFORE_THE_SCRIPT, b"no command line"),
            script,
            Member::stored("FILE", &text_starting_with(fourth, 300)),
            packed("FILE", fifth, 900),
        ],
    );
    let headers = written
        .members
        .iter()
        .zip(&written.data)
        .map(|(member, data)| member.start..data.start);
    let bytes_of_file = match version {
        Version::Ea05 => 4,
        Version::Ea06 => 8,
    };
    let fields = [0, 4]
        .into_iter()
        .flat_map(|index| {
            let (starts_at, data_at) = (written.members[index].start, written.data[index].start);
            let name_length_at = starts_at + 8 + bytes_of_file;
            [
                starts_at..starts_at + 8,
                name_length_at..name_length_at + 4,
                data_at - 29..data_at - 20,
            ]
        })
        .collect();
    Planted {
        name: match version {
            Version::Ea05 => "autoit-ea05",
            Version::Ea06 => "autoit-ea06",
        },
        structure: std::iter::once(AUTOIT_MARK_BYTES..written.members[0].start)
            .chain(headers)
            .chain(written.data.clone())
            .collect(),
        fields_at_every_value: fields,
        file: written.bytes,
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
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let signatures: String = MARKERS
        .iter()
        .enumerate()
        .map(|(index, marker)| format!("Test.Marker{index}:0:*:{}\n", lowercase_hex(marker)))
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
    let a_few_values = planted
        .structure
        .iter()
        .cloned()
        .flatten()
        .map(|at| (at, vec![file[at] ^ 0x01, file[at] ^ 0x80, 0x00, 0xff]));
    let every_value = planted
        .fields_at_every_value
        .iter()
        .cloned()
        .flatten()
        .map(|at| (at, (0..=0xff).collect()));
    let changes: Vec<(usize, Vec<u8>)> = a_few_values.chain(every_value).collect();
    for (at, values) in changes {
        let whole = file[at];
        for changed in values {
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

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let directory = scratch_directory("containers-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory);
    for planted in [
        planted_ole2_document(),
        planted_szdd_file("szdd", NO_LETTER),
        planted_szdd_file("szdd-keeping-a-letter", b'l'),
        planted_autoit_script(Version::Ea05),
        planted_autoit_script(Version::Ea06),
    ] {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}
