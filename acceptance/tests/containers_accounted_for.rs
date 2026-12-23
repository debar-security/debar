#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "builders/rar_of_each_version.rs"]
#[allow(dead_code)]
mod rar_of_each_version;

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::cabinet::{Compression, File, Folder as CabinetFolder, cabinet_listing};
use acceptance::lzx_compression::LzxBlocks;
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::quantum_compression::QuantumMatches;
use acceptance::seven_zip_archive::{
    Archive as SevenZipArchive, Entry, Folder, Method, crc32, seven_zip_archive,
};
use acceptance::tar_archive;
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use cpio_archive::{Variant, cpio_archive};
use rar_archive::Format;
use rar_of_each_version::PackedBy;
use rar14_archive::{Archive14, Entry14};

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
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:c771:CPIO-OLD-LE:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:71c7:CPIO-OLD-BE:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:303730373037:CPIO-ODC:CL_TYPE_ANY:CL_TYPE_CPIO_ODC
0:0:303730373031:CPIO-NEWC:CL_TYPE_ANY:CL_TYPE_CPIO_NEWC
0:0:303730373032:CPIO-CRC:CL_TYPE_ANY:CL_TYPE_CPIO_CRC
";
const SEVEN_ZIP_MAGIC_BYTES: usize = 6;
const SEVEN_ZIP_START_HEADER_BYTES: usize = 32;
const OLE2_MAGIC_BYTES: usize = 8;
const LARGE_STREAM_BYTES: usize = 5_000;

struct Planted {
    name: String,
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
        name: "ole2".to_owned(),
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..first_stream_at).collect(),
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
        name: "7z".to_owned(),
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

const RAR4_MARKER_BYTES: usize = 7;
const RAR5_MARKER_BYTES: usize = 8;
const RAR_SIGNATURE_BYTES: usize = 4;

fn texts_starting_with_each_marker() -> Vec<Vec<u8>> {
    MARKERS
        .iter()
        .zip([200, 900, 70, 300, 400])
        .map(|(marker, length)| text_starting_with(marker, length))
        .collect()
}

fn planted_rar_archive(packed_by: PackedBy) -> Planted {
    let texts = texts_starting_with_each_marker();
    let texts: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
    let archive = packed_by.archive(&texts);
    let file = archive.bytes();
    let (first_block, resealed): (usize, fn(&mut [u8])) = match packed_by.format() {
        Format::Rar4 => (RAR4_MARKER_BYTES, rar4_headers_resealed),
        Format::Rar5 => (RAR5_MARKER_BYTES, rar5_headers_resealed),
    };
    let block_of = match packed_by.format() {
        Format::Rar4 => rar4_block,
        Format::Rar5 => rar5_block,
    };
    let mut structure = std::iter::once(RAR_SIGNATURE_BYTES..first_block).collect::<Vec<_>>();
    let mut at = first_block;
    while let Some((header, next)) = block_of(&file, at) {
        structure.push(header);
        at = next;
    }
    assert_eq!(at, file.len());
    Planted {
        name: format!("{packed_by:?}"),
        file,
        structure,
        resealed,
    }
}

fn planted_rar14_archive() -> Planted {
    const PREFIX: &[u8] = b"Rar!\0\0\0";
    const MAIN_HEADER: usize = 7;
    const FILE_HEADER: usize = 21;
    const NAME: &str = "one";
    let mut structure =
        std::iter::once(PREFIX.len()..PREFIX.len() + MAIN_HEADER).collect::<Vec<_>>();
    let mut at = PREFIX.len() + MAIN_HEADER;
    let mut entries = Vec::new();
    for (number, contents) in texts_starting_with_each_marker().iter().enumerate() {
        let packed = if number % 2 == 0 {
            contents.clone()
        } else {
            rar15_compression::Writer::new().entry(&rar15_compression::literals(contents))
        };
        let header = at..at + FILE_HEADER + NAME.len();
        at = header.end + packed.len();
        structure.push(header);
        let entry = Entry14::stored(NAME, contents);
        entries.push(if number % 2 == 0 {
            entry
        } else {
            entry.packed_as(packed)
        });
    }
    let file = Archive14::new(&entries).behind(PREFIX).bytes();
    assert_eq!(at, file.len());
    Planted {
        name: "rar14".to_owned(),
        file,
        structure,
        resealed: |_| {},
    }
}

fn planted_tar_archive() -> Planted {
    const MAGIC: Range<usize> = 257..262;
    const HEADER: usize = 512;
    let mut structure = Vec::new();
    let mut at = 0;
    let entries: Vec<tar_archive::Entry> = texts_starting_with_each_marker()
        .iter()
        .map(|contents| tar_archive::Entry::file("one", contents))
        .collect();
    for entry in &entries {
        structure.push(at..at + HEADER);
        at += entry.record().len();
    }
    structure[0] = 0..MAGIC.start;
    structure.push(MAGIC.end..HEADER);
    Planted {
        name: "tar".to_owned(),
        file: tar_archive::tar_archive(&entries),
        structure,
        resealed: |_| {},
    }
}

fn planted_cabinet(name: &str, compression: Compression) -> Planted {
    const SIGNATURE: usize = 8;
    const BLOCK_HEADER: usize = 8;
    let files: Vec<File> = texts_starting_with_each_marker()
        .iter()
        .map(|contents| File::new("one", contents))
        .collect();
    let (first, second) = files.split_at(3);
    let folders = [first, second].map(|files| CabinetFolder::of(compression, files.to_vec()));
    let listing = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1)];
    let built = cabinet_listing(&folders, &listing).unwrap();
    let blocks = built.layout.blocks_at.concat();
    let mut structure = std::iter::once(SIGNATURE..blocks[0]).collect::<Vec<_>>();
    structure.extend(blocks.iter().map(|block| *block..block + BLOCK_HEADER));
    Planted {
        name: name.to_owned(),
        file: built.bytes,
        structure,
        resealed: |_| {},
    }
}

fn planted_cpio_archive(variant: Variant) -> Planted {
    let magic = match variant {
        Variant::OldBinaryLittleEndian | Variant::OldBinaryBigEndian => 2,
        Variant::Odc | Variant::Newc | Variant::Crc => 6,
    };
    let entries: Vec<cpio_archive::Entry> = texts_starting_with_each_marker()
        .iter()
        .map(|contents| cpio_archive::Entry::file("one", contents))
        .collect();
    let mut structure = Vec::new();
    let mut at = 0;
    for entry in &entries {
        let record = entry.record(variant).len();
        structure.push(at..at + variant.header_bytes() + "one".len());
        at += record;
    }
    structure[0].start = magic;
    let file = cpio_archive(variant, &entries);
    structure.push(at..file.len());
    Planted {
        name: format!("cpio-{variant:?}"),
        file,
        structure,
        resealed: |_| {},
    }
}

fn rar4_block(file: &[u8], at: usize) -> Option<(Range<usize>, usize)> {
    const DATA_FOLLOWS: u16 = 0x8000;
    let base = file.get(at..at + 7)?;
    let size = usize::from(u16::from_le_bytes([base[5], base[6]]));
    if size < base.len() {
        return None;
    }
    let data = if u16::from_le_bytes([base[3], base[4]]) & DATA_FOLLOWS == 0 {
        0
    } else {
        let field = file.get(at + 7..at + 11)?;
        usize::try_from(u32::from_le_bytes(field.try_into().unwrap())).unwrap()
    };
    let header = at..at + size;
    file.get(header.clone())?;
    let next = header.end + data;
    Some((header, next))
}

fn vint(file: &[u8], at: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..56).step_by(7) {
        let byte = *file.get(*at)?;
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn rar5_block(file: &[u8], start: usize) -> Option<(Range<usize>, usize)> {
    const HAS_EXTRA: usize = 1;
    const HAS_DATA: usize = 2;
    let mut at = start + 4;
    let size = vint(file, &mut at)?;
    let end = at + size;
    let _kind = vint(file, &mut at)?;
    let flags = vint(file, &mut at)?;
    if flags & HAS_EXTRA != 0 {
        vint(file, &mut at)?;
    }
    let data = if flags & HAS_DATA == 0 {
        0
    } else {
        vint(file, &mut at)?
    };
    file.get(start..end)?;
    Some((start..end, end + data))
}

fn rar4_headers_resealed(file: &mut [u8]) {
    let mut at = RAR4_MARKER_BYTES;
    while let Some((header, next)) = rar4_block(file, at) {
        let check = crc32(&file[header.start + 2..header.end]).to_le_bytes();
        file[header.start..header.start + 2].copy_from_slice(&check[..2]);
        at = next;
    }
}

fn rar5_headers_resealed(file: &mut [u8]) {
    let mut at = RAR5_MARKER_BYTES;
    while let Some((header, next)) = rar5_block(file, at) {
        let check = crc32(&file[header.start + 4..header.end]).to_le_bytes();
        file[header.start..header.start + 4].copy_from_slice(&check);
        at = next;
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
    let mut every = vec![
        planted_ole2_document(),
        planted_7z_archive(),
        planted_rar14_archive(),
        planted_tar_archive(),
        planted_cabinet("cab-stored", Compression::Stored),
        planted_cabinet("cab-mszip", Compression::Mszip),
        planted_cabinet("cab-lzx", Compression::lzx(15, LzxBlocks::Verbatim)),
        planted_cabinet(
            "cab-quantum",
            Compression::quantum(15, QuantumMatches::WithinTheWindow),
        ),
    ];
    every.extend(Variant::ALL.map(planted_cpio_archive));
    every.extend(PackedBy::ALL.map(planted_rar_archive));
    for planted in every {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}
