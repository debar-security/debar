use acceptance::seven_zip_archive::{
    Archive as SevenZipArchive, Entry, Folder, Method, crc32, seven_zip_archive,
};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "seven_zip",
    samples: |marks| vec![planted_7z_archive(marks)],
    holding: |file| {
        seven_zip_archive(&SevenZipArchive::new(
            &[Folder::of(Method::Copy)],
            vec![Entry::file("held", file, 0)],
        ))
        .unwrap()
        .bytes
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: None,
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "seven_zip",
            second: "seven_zip",
            unread: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        }],
    },
};

const SEVEN_ZIP_MAGIC_BYTES: usize = 6;
const SEVEN_ZIP_START_HEADER_BYTES: usize = 32;

pub fn planted_7z_archive(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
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
        markers: marks.len(),
        structure: vec![
            SEVEN_ZIP_MAGIC_BYTES..SEVEN_ZIP_START_HEADER_BYTES,
            written.header,
        ],
        file: written.bytes,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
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
