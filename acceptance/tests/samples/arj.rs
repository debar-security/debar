#[path = "../builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;

use std::ops::Range;

use super::{BesideOthers, Format, Marks, Planted, text_starting_with};

pub const FORMAT: Format = Format {
    name: "arj",
    samples: |marks| vec![planted_arj_archive(marks)],
    holding: Some(|file| {
        [
            arj_archive::main_header(b""),
            arj_archive::Entry::stored("held", file).bytes(),
            arj_archive::END_MARK.to_vec(),
        ]
        .concat()
    }),
    beside_others: BesideOthers {
        names_what_follows: false,
        unread_behind: &[(
            "zip",
            "docs/not-scanned/not-yet/what-lies-behind-the-end-of-a-zip-archive.md",
        )],
        unread_before_other_bytes: None,
    },
};

const ARJ_MARK_BYTES: usize = 2;

pub fn planted_arj_archive(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let main_header = arj_archive::main_header(first);
    let mut structure: Vec<Range<usize>> =
        std::iter::once(ARJ_MARK_BYTES..main_header.len()).collect();
    let mut file = main_header;
    for entry in [
        arj_archive::Entry::stored("two", &text_starting_with(second, 300)),
        arj_archive::Entry::compressed("three", 1, &text_starting_with(third, 900)),
        arj_archive::Entry::compressed("four", 4, &text_starting_with(fourth, 500))
            .extended_by(b"an extended header"),
        arj_archive::Entry::compressed("five", 3, &text_starting_with(fifth, 200)),
    ] {
        structure.push(file.len()..file.len() + entry.header_length());
        file.extend_from_slice(&entry.bytes());
    }
    structure.push(file.len()..file.len() + arj_archive::END_MARK.len());
    file.extend_from_slice(&arj_archive::END_MARK);
    Planted {
        name: "arj".to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
