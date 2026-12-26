use std::ops::Range;

pub use acceptance::symbian::Packing;
use acceptance::symbian::{
    Edition as PackageEdition, OldSymbianPackage, SymbianPackageOfFields,
    zlib_stream as packed_stream,
};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "symbian",
    samples: |marks| planted_symbian_packages(marks, Packing::Compressed).into(),
    holding: |file| OldSymbianPackage::holding(&[file]).bytes(),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const OLD_IDENTIFIER_AT: usize = 8;
const OLD_IDENTIFIER_ENDS_AT: usize = 12;
const FIELDS_IDENTIFIER_ENDS_AT: usize = 4;
const FIRST_VERSION_RECORD_BYTES: usize = 36;
const LATER_VERSION_RECORD_BYTES: usize = 48;
const PLACE_WITHIN_A_RECORD: usize = 32;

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

fn without(structure: Vec<Range<usize>>, left_out: &Range<usize>) -> Vec<Range<usize>> {
    structure
        .into_iter()
        .flat_map(|range| {
            [
                range.start..range.end.min(left_out.start),
                range.start.max(left_out.end)..range.end,
            ]
        })
        .collect()
}

pub fn planted_symbian_packages(marks: &Marks, packing: Packing) -> [Planted; 3] {
    let parts = planted_parts(marks);
    let files: Vec<&[u8]> = parts
        .iter()
        .map(|(_, contents)| contents.as_slice())
        .collect();
    let stored = |contents: &[u8]| match packing {
        Packing::Compressed => packed_stream(contents),
        Packing::Stored => contents.to_vec(),
    };
    let data: Vec<Vec<u8>> = files.iter().map(|file| stored(file)).collect();
    let data: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();

    let older = |edition| {
        let mut package = OldSymbianPackage::holding(&files);
        package.packing = packing;
        package.edition = edition;
        let file = package.bytes();
        let held: Vec<Vec<u8>> = files.iter().map(|file| package.stored_form(file)).collect();
        let held: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
        let mut structure: Vec<Range<usize>> = std::iter::once(0..OLD_IDENTIFIER_AT).collect();
        structure.extend(after(OLD_IDENTIFIER_ENDS_AT, everything_but(&file, &held)));
        if edition == PackageEdition::First || packing == Packing::Stored {
            let record_bytes = match edition {
                PackageEdition::First => FIRST_VERSION_RECORD_BYTES,
                PackageEdition::Later => LATER_VERSION_RECORD_BYTES,
            };
            for record in 0..files.len() {
                let place = package.records_at() + record * record_bytes + PLACE_WITHIN_A_RECORD;
                structure = without(structure, &(place..place + 4));
            }
        }
        Planted {
            name: format!("symbian-{edition:?}-{packing:?}"),
            file,
            structure,
            markers: marks.len(),
            fields_at_every_value: Vec::new(),
            where_bytes_come_and_go: Vec::new(),
            resealed: |_| {},
        }
    };
    let mut package = SymbianPackageOfFields::holding(files[0], &files[1..]);
    package.packing = packing;
    let file = package.bytes();
    let of_fields = Planted {
        name: format!("symbian-of-fields-{packing:?}"),
        structure: after(FIELDS_IDENTIFIER_ENDS_AT, everything_but(&file, &data)),
        file,
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    };
    [
        older(PackageEdition::First),
        older(PackageEdition::Later),
        of_fields,
    ]
}
