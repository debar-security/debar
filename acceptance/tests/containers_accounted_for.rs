#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::szdd_file::{self, NO_LETTER, literals, szdd_file};
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use iso_9660_image::{Contents, FIRST_DESCRIPTOR_AT, iso_9660_image};
use udf_image::{DELETED, UdfFile, UdfNode, Volume, udf_image};

const MARKERS: [&[u8]; 5] = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
1:*:014344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
1:0,32768:004245413031:UDF:CL_TYPE_ANY:CL_TYPE_UDF
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
";
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const OLE2_MAGIC_BYTES: usize = 8;
const DISK_IMAGE_MARK_BYTES: usize = 6;
const BYTES_CHANGED_BESIDE_WHAT_IS_STORED: usize = 8;
const UDF_SECTOR_BYTES: usize = 512;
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

fn planted_iso_9660_image() -> Planted {
    let [first, second, third, fourth, fifth] =
        MARKERS.map(|marker| text_starting_with(marker, 100));
    let file = iso_9660_image(&Contents {
        primary: vec![
            iso_9660_image::Node::file("ONE.TXT;1", &first),
            iso_9660_image::Node::directory(
                "INNER",
                vec![iso_9660_image::Node::file("TWO.TXT;1", &second)],
            ),
            iso_9660_image::Node::file("THREE.TXT;1", &third),
        ],
        joliet: vec![iso_9660_image::Node::file("only here.txt", &fourth)],
        boot_image: Some(fifth),
        ..Contents::default()
    });
    Planted {
        name: "iso-9660",
        structure: structure_before(&first, &file),
        file,
    }
}

fn planted_udf_image() -> Planted {
    let [first, second, third, fourth, fifth] =
        MARKERS.map(|marker| text_starting_with(marker, 100));
    let file = udf_image(
        Volume {
            sector_bytes: UDF_SECTOR_BYTES,
            reserve_sequence: false,
            ..Volume::default()
        },
        &[
            UdfNode::file("one", &first),
            UdfNode::directory("inner", vec![UdfNode::file("two", &second)]),
            UdfNode::file("three", &third),
            UdfNode::File(UdfFile {
                characteristics: DELETED,
                ..UdfFile::new("four", &fourth)
            }),
            UdfNode::file("five", &fifth),
        ],
    );
    Planted {
        name: "udf",
        structure: structure_before(&first, &file),
        file,
    }
}

fn structure_before(first_file: &[u8], image: &[u8]) -> Vec<Range<usize>> {
    let first_file_at = image
        .windows(first_file.len())
        .position(|window| window == first_file)
        .unwrap();
    let near_something_stored = |at: usize| {
        image[at.saturating_sub(BYTES_CHANGED_BESIDE_WHAT_IS_STORED)
            ..image.len().min(at + BYTES_CHANGED_BESIDE_WHAT_IS_STORED)]
            .iter()
            .any(|byte| *byte != 0)
    };
    let mark = FIRST_DESCRIPTOR_AT..FIRST_DESCRIPTOR_AT + DISK_IMAGE_MARK_BYTES;
    (FIRST_DESCRIPTOR_AT..first_file_at)
        .filter(|at| !mark.contains(at) && near_something_stored(*at))
        .map(|at| at..at + 1)
        .collect()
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

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let directory = scratch_directory("containers-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory);
    for planted in [
        planted_ole2_document(),
        planted_iso_9660_image(),
        planted_udf_image(),
        planted_szdd_file("szdd", NO_LETTER),
        planted_szdd_file("szdd-keeping-a-letter", b'l'),
    ] {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}
