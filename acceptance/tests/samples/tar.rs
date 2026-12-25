use std::ops::Range;

use acceptance::tar_archive;

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "tar",
    samples: |marks| vec![planted_tar_archive(marks)],
    holding: |file| tar_archive::tar_archive(&[tar_archive::Entry::file("held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "tar",
            second: "autoit",
            unread: None,
        }],
    },
};

pub fn planted_tar_archive(marks: &Marks) -> Planted {
    const MAGIC: Range<usize> = 257..262;
    const HEADER: usize = 512;
    let mut structure = Vec::new();
    let mut at = 0;
    let entries: Vec<tar_archive::Entry> = texts_starting_with_each_marker(marks)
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
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
