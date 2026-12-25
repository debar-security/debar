#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use crate::install_shield::{
    EncodedFile, encoded_package, encoded_package_declaring, record, record_at, records,
    setup_stream,
};
use crate::install_shield_cabinets::{CabinetFile, CabinetSet, Edition, Packed, raw_stream};
use crate::windows_executable::program_with_resources;

const BYTES_FOR_ONE: usize = 256;
const COUNT_IN_THE_TABLES_AT: usize = 512 + 0x28;
const LONGEST_STRING: usize = 2000;
const MARKS_LIE_APART: usize = 512;
const COUNT_OF_A_STREAM_AT: usize = 14;
const VERSION_AT: usize = 4;
const TABLES_LENGTH_AT: usize = 16;
const ONE_OF_ITS_CHUNKS: usize = 16;
const SMALLEST_CERTIFICATE: [u8; 16] = [10, 0, 0, 0, 0, 2, 2, 0, 0x30, 0, 0, 0, 0, 0, 0, 0];

pub struct HostileFile {
    pub shape: &'static str,
    pub bytes: Vec<u8>,
}

fn unlike_anything(length: usize) -> Vec<u8> {
    let mut state = 7u32;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_le_bytes()[2] | 1
        })
        .collect()
}

fn named(count: usize) -> Vec<String> {
    (0..count).map(|place| format!("{place}.exe")).collect()
}

fn packages(count: usize) -> Vec<(&'static str, Vec<u8>)> {
    let noise = unlike_anything(count * BYTES_FOR_ONE);
    let tiny: Vec<EncodedFile> = named(count)
        .iter()
        .map(|name| EncodedFile::holding(name, b"tiny file"))
        .collect();
    let empty = vec![EncodedFile::of_the_stream("none.txt", Vec::new()); count];
    let damaged = vec![EncodedFile::of_the_stream("bad.exe", vec![0xff; 12]); count];
    let long_name = "n".repeat(250);
    vec![
        ("a package of tiny files", encoded_package(&tiny)),
        ("a package of empty files", encoded_package(&empty)),
        ("a package of damaged files", encoded_package(&damaged)),
        (
            "a package declaring more files than it holds",
            encoded_package_declaring(u32::MAX, &tiny),
        ),
        (
            "a package of a file that does not compress",
            encoded_package(&[EncodedFile::holding(&long_name, &noise)]),
        ),
        (
            "a package of a file that expands a thousandfold",
            encoded_package(&[EncodedFile::holding(
                "a.exe",
                &vec![0; count * BYTES_FOR_ONE * 32],
            )]),
        ),
    ]
}

fn setup_streams(count: usize) -> Vec<(&'static str, Vec<u8>)> {
    let noise = unlike_anything(count * BYTES_FOR_ONE);
    let names = named(count);
    let tiny: Vec<(&str, &[u8])> = names
        .iter()
        .map(|name| (name.as_str(), b"tiny file".as_slice()))
        .collect();
    vec![
        ("a setup stream of tiny files", setup_stream(&tiny)),
        (
            "a setup stream of a file that does not compress",
            setup_stream(&[("a.exe", &noise)]),
        ),
        (
            "a setup stream with other data after its files",
            [setup_stream(&tiny[..1]), noise].concat(),
        ),
    ]
}

fn records_after_a_program(count: usize) -> Vec<(&'static str, Vec<u8>)> {
    let noise = unlike_anything(count * BYTES_FOR_ONE);
    let plain = |contents: &[u8]| -> Vec<u8> {
        named(count)
            .iter()
            .flat_map(|name| record(name, contents))
            .collect()
    };
    let lying_cabinets: Vec<u8> = (0..count)
        .flat_map(|place| record(&format!("data{}.cab", place % 7), b"ISc(\0\0\0\x01"))
        .collect();
    let cabinets_of_one_each: Vec<u8> = (0..count)
        .flat_map(|place| record(&format!("data{place}.cab"), &noise[..64]))
        .collect();
    let long = "n".repeat(LONGEST_STRING);
    let of_strings = |strings: [&str; 4]| -> Vec<u8> {
        let one: Vec<u8> = strings
            .iter()
            .flat_map(|text| text.bytes().chain([0]))
            .chain(*b"tiny file")
            .collect();
        one.repeat(count / 8)
    };
    let numbered = format!("data{}1.cab", "0".repeat(LONGEST_STRING - 9));
    let zeros = format!("{}9", "0".repeat(LONGEST_STRING - 1));
    let blanks = format!("{}9", " ".repeat(LONGEST_STRING - 1));
    vec![
        (
            "records of long strings",
            of_strings([&long, &long, &long, "9"]),
        ),
        (
            "records whose lengths have many digits",
            of_strings(["a.exe", "p", "v", &zeros]),
        ),
        (
            "records whose lengths follow many blanks",
            of_strings(["a.exe", "p", "v", &blanks]),
        ),
        (
            "records of cabinets whose numbers have many digits",
            of_strings([&numbered, "p", "v", "9"]),
        ),
        ("records of tiny files", plain(b"tiny file")),
        ("records of empty files", plain(b"")),
        ("one name without an end", noise.clone()),
        ("records of cabinets sharing their numbers", lying_cabinets),
        ("records of many cabinets", cabinets_of_one_each),
        (
            "zeros after the records",
            [record("a.exe", b"file"), vec![0; noise.len()]].concat(),
        ),
        (
            "other data after the records",
            [record("a.exe", b"file"), vec![0], noise].concat(),
        ),
    ]
}

fn cabinets(edition: Edition, count: usize) -> Vec<(&'static str, Vec<u8>)> {
    let noise = unlike_anything(count * BYTES_FOR_ONE);
    let tiny = |packed: Packed| -> Vec<CabinetFile> {
        named(count)
            .iter()
            .map(|name| CabinetFile::holding(name, b"tiny file", packed))
            .collect()
    };
    let cabinet = |files: &[CabinetFile]| CabinetSet::in_one_cabinet(edition, files);
    let one = |packed: Packed| cabinet(&[CabinetFile::holding("a.exe", &noise, packed)]);
    let chunks = |chunk: &[u8], holds: usize| {
        cabinet(&[CabinetFile::of_the_chunks(
            "a.exe",
            &vec![chunk.to_vec(); count * ONE_OF_ITS_CHUNKS],
            u64::try_from(holds * count * ONE_OF_ITS_CHUNKS).unwrap_or(u64::MAX),
        )])
    };
    let mut declaring_most = cabinet(&tiny(Packed::InChunks));
    declaring_most[COUNT_IN_THE_TABLES_AT..COUNT_IN_THE_TABLES_AT + 4].fill(0xff);
    let mut listing_none = cabinet(&tiny(Packed::InChunks));
    listing_none[COUNT_IN_THE_TABLES_AT..COUNT_IN_THE_TABLES_AT + 4].fill(0);
    let larger = tiny(Packed::NotAtAll)
        .into_iter()
        .map(|file| CabinetFile {
            expanded: 2,
            ..file
        })
        .collect::<Vec<_>>();
    vec![
        ("a cabinet of tiny files", cabinet(&tiny(Packed::InChunks))),
        (
            "a cabinet of tiny files in one stream each",
            cabinet(&tiny(Packed::AsOneStream)),
        ),
        (
            "a cabinet of tiny stored files",
            cabinet(&tiny(Packed::NotAtAll)),
        ),
        ("a cabinet with a gap after each file", cabinet(&larger)),
        ("a cabinet declaring the most files", declaring_most),
        ("a cabinet whose tables list no file", listing_none),
        ("a cabinet of one file in chunks", one(Packed::InChunks)),
        (
            "a cabinet of one file in one stream",
            one(Packed::AsOneStream),
        ),
        (
            "a cabinet of one scrambled file",
            cabinet(&[CabinetFile::holding("a.exe", &noise, Packed::NotAtAll).scrambled()]),
        ),
        (
            "a cabinet of chunks of a byte",
            chunks(&raw_stream(b"x"), 1),
        ),
        ("a cabinet of empty chunks", chunks(b"", 1)),
        ("a cabinet of damaged chunks", chunks(&[0xff; 4], 1)),
        (
            "a cabinet of chunks expanding a thousandfold",
            chunks(&raw_stream(&[0; 10_240]), 10_240),
        ),
    ]
}

fn whose_tables_are_claimed(edition: Edition, count: usize) -> Vec<(&'static str, Vec<u8>)> {
    const DATA_LENGTH: usize = 100;
    const CLAIMED_FOR_ONE: usize = 1 << 16;
    let noise = unlike_anything(DATA_LENGTH);
    let files: Vec<CabinetFile> = named(CLAIMED_FOR_ONE / BYTES_FOR_ONE)
        .iter()
        .map(|name| CabinetFile::holding(name, &noise, Packed::InChunks))
        .collect();
    let set = CabinetSet::of(edition, &files, usize::MAX / 2);
    let with_volumes = |claimed: &[u8]| -> Vec<u8> {
        let mut holder = records(&set.named());
        for number in 0..count / 32 {
            holder.extend(record(&format!("data{}.cab", number + 2), claimed));
        }
        holder
    };
    let mut nearly = set.header.clone();
    if let Some(last) = nearly.last_mut() {
        *last ^= 1;
    }
    vec![
        ("copies of the tables", with_volumes(&set.header)),
        ("tables all but copied", with_volumes(&nearly)),
    ]
}

fn setups_far_behind(count: usize) -> Vec<(&'static str, Vec<u8>)> {
    let empty = [
        record_at("", "", b"").repeat(8),
        SMALLEST_CERTIFICATE.to_vec(),
    ]
    .concat();
    let cut_short = record("data1.cab", b"ISc(\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0");
    let end = setup_stream(&[("a.exe", b"tiny file")]);
    let files = [
        record_at("a.exe", "", b"file"),
        SMALLEST_CERTIFICATE.to_vec(),
    ]
    .concat()
    .repeat(count);
    vec![
        (
            "certificates between empty records",
            [empty.repeat(count), end.clone()].concat(),
        ),
        (
            "certificates between files without a path",
            [files.clone(), end].concat(),
        ),
        ("certificates between files and no mark", files),
        (
            "cabinets cut short",
            cut_short[..cut_short.len() - 1].repeat(count),
        ),
    ]
}

fn cabinet_sets(edition: Edition, count: usize) -> Vec<(&'static str, Vec<u8>)> {
    let noise = unlike_anything(count * BYTES_FOR_ONE);
    let one = [CabinetFile::holding("a.exe", &noise, Packed::InChunks)];
    let many: Vec<CabinetFile> = named(count)
        .iter()
        .map(|name| CabinetFile::holding(name, &noise[..100], Packed::InChunks))
        .collect();
    vec![
        (
            "a file cut over many cabinets",
            records(&CabinetSet::of(edition, &one, BYTES_FOR_ONE).named()),
        ),
        (
            "files over many cabinets",
            records(&CabinetSet::of(edition, &many, BYTES_FOR_ONE).named()),
        ),
    ]
}

#[must_use]
pub fn hostile_marks(count: usize) -> Vec<HostileFile> {
    let noise = unlike_anything(100);
    let stream = setup_stream(&[("a.exe", &noise)]);
    let cabinet = CabinetSet::in_one_cabinet(
        Edition::FilesInRecords,
        &[CabinetFile::holding("a.exe", &noise, Packed::InChunks)],
    );
    let mut counting_none = stream.clone();
    counting_none[COUNT_OF_A_STREAM_AT] = 0;
    let mut counting_most = stream.clone();
    counting_most[COUNT_OF_A_STREAM_AT..][..2].fill(0xff);
    let mut of_no_version = cabinet.clone();
    of_no_version[VERSION_AT..][..4].fill(0x77);
    let mut without_tables = cabinet.clone();
    without_tables[TABLES_LENGTH_AT..][..4].fill(0);
    [
        ("marks alone", b"ISSetupStream\0".to_vec()),
        ("marks of a stream that counts no file", counting_none),
        (
            "marks of a stream that counts the most files",
            counting_most,
        ),
        ("marks of whole streams", stream),
        (
            "marks of packages cut short",
            encoded_package(&[EncodedFile::holding("a.exe", &noise)]),
        ),
        ("marks of cabinets of no version", of_no_version),
        ("marks of cabinets without tables", without_tables),
        ("marks of cabinets cut short", cabinet),
    ]
    .into_iter()
    .map(|(shape, one)| {
        let mut one = one;
        one.resize(MARKS_LIE_APART, 1);
        HostileFile {
            shape,
            bytes: one.repeat(count),
        }
    })
    .collect()
}

#[must_use]
pub fn hostile_files(count: usize) -> Vec<HostileFile> {
    let program = program_with_resources(&[]);
    let read_as_a_setup = setup_streams(count)
        .into_iter()
        .chain(whose_tables_are_claimed(Edition::FilesInRecords, count))
        .chain(records_after_a_program(count));
    let alone = packages(count).into_iter().chain(read_as_a_setup).chain(
        [Edition::FilesPointedAt, Edition::FilesInRecords]
            .into_iter()
            .flat_map(|edition| cabinets(edition, count)),
    );
    let after_a_program = setup_streams(count)
        .into_iter()
        .chain(records_after_a_program(count))
        .chain(cabinet_sets(Edition::FilesPointedAt, count))
        .chain(cabinet_sets(Edition::FilesInRecords, count))
        .chain(whose_tables_are_claimed(Edition::FilesPointedAt, count))
        .chain(whose_tables_are_claimed(Edition::FilesInRecords, count))
        .chain(setups_far_behind(count))
        .map(|(shape, bytes)| (shape, [program.as_slice(), &bytes].concat()));
    alone
        .chain(after_a_program)
        .map(|(shape, bytes)| HostileFile { shape, bytes })
        .collect()
}
