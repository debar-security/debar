use std::ops::Range;

use acceptance::onenote_file::{section_on_disk, section_saved_online};

use super::ole2::planted_ole2_document;
use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
};

pub const FORMAT: Format = Format {
    name: "onenote",
    samples: |marks| vec![planted_section_saved_online(marks)],
    holding: |file| section_saved_online(&[file]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "onenote",
            second: "autoit",
            unread: None,
        }],
    },
};

const SECTION_MARK_BYTES: usize = 16;

fn planted_section(
    marks: &Marks,
    name: &'static str,
    file: Vec<u8>,
    embedded: &Range<usize>,
) -> Planted {
    Planted {
        name: name.to_owned(),
        markers: marks.len(),
        structure: vec![SECTION_MARK_BYTES..embedded.start, embedded.end..file.len()],
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn planted_section_kept_on_disk(marks: &Marks) -> Planted {
    let section = section_on_disk(&[&planted_ole2_document(marks).file]);
    planted_section(
        marks,
        "onenote-on-disk",
        section.bytes,
        &section.file_data[0],
    )
}

pub fn planted_section_saved_online(marks: &Marks) -> Planted {
    let embedded = planted_ole2_document(marks).file;
    let file = section_saved_online(&[&embedded]);
    let at = file
        .windows(embedded.len())
        .position(|window| window == embedded)
        .unwrap();
    planted_section(
        marks,
        "onenote-saved-online",
        file,
        &(at..at + embedded.len()),
    )
}
