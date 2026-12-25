use std::ops::Range;

use acceptance::install_shield::{
    EncodedFile, FILE_HEADER_BYTES, PACKAGE_HEADER_BYTES, PACKAGE_MARK, SETUP_STREAM_MARK,
    encoded_package, records, scrambled, setup_stream, zlib_stream,
};
use acceptance::install_shield_cabinets::{CabinetFile, CabinetSet};
pub use acceptance::install_shield_cabinets::{Edition, Packed};
use acceptance::windows_executable::program_with_resources;

use super::{
    BEHIND_THE_END_OF_ANOTHER, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with,
};

pub const PACKAGE: Format = Format {
    name: "installshield-package",
    samples: |marks| {
        planted_installshield_packages(marks)
            .into_iter()
            .take(1)
            .collect()
    },
    holding: |file| encoded_package(&[EncodedFile::holding("file", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: None,
        read_only_at_the_end: None,
        pairs: &[],
    },
};
pub const CABINET: Format = Format {
    name: "installshield-cabinet",
    samples: |marks| {
        planted_installshield_cabinets(marks, Edition::FilesInRecords, Packed::InChunks)
            .into_iter()
            .take(1)
            .collect()
    },
    holding: |file| {
        let files = [CabinetFile::holding("file", file, Packed::InChunks)];
        CabinetSet::in_one_cabinet(Edition::FilesInRecords, &files)
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_THE_END_OF_ANOTHER),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const PARTS: usize = 5;
const MARK_GOES_ON_AT: usize = 260;
const LENGTH_WITHIN_THE_MARK: Range<usize> = 268..276;
const MARK_ENDS_AT: usize = 281;
const VERSION_ENDS_AT: usize = 8;
const FIRST_RECORD_NAMED_IN: usize = 35;

fn planted_parts(marks: &Marks) -> Vec<(String, Vec<u8>)> {
    marks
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
        markers: PARTS,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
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

pub fn planted_installshield_packages(marks: &Marks) -> Vec<Planted> {
    let parts = planted_parts(marks);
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
            markers: PARTS,
            fields_at_every_value: Vec::new(),
            where_bytes_come_and_go: Vec::new(),
            resealed: |_| {},
        },
        behind_a_program("installshield-stream".to_owned(), &stream, of_the_stream),
        behind_a_program("installshield-records".to_owned(), &plain, of_the_records),
    ]
}

pub fn planted_installshield_cabinets(
    marks: &Marks,
    edition: Edition,
    packed: Packed,
) -> [Planted; 2] {
    let files: Vec<CabinetFile> = planted_parts(marks)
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
            markers: PARTS,
            fields_at_every_value: Vec::new(),
            where_bytes_come_and_go: Vec::new(),
            resealed: |_| {},
        },
        behind_a_program(
            format!("installshield-set-{edition:?}-{packed:?}"),
            &set,
            after(FIRST_RECORD_NAMED_IN, everything_but(&set, &[&whole])),
        ),
    ]
}
