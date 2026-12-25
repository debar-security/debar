#[path = "../builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;

use std::ops::Range;

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "alz",
    samples: |marks| vec![planted_alz_archive(marks)],
    holding: |file| alz_archive::alz_archive(&[alz_archive::Entry::stored("held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "alz",
                second: "alz",
                unread: None,
            },
            Pair {
                first: "alz",
                second: "egg",
                unread: None,
            },
        ],
    },
};

const ALZ_MAGIC_BYTES: usize = 4;

pub fn planted_alz_archive(marks: &Marks) -> Planted {
    let mut file = alz_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(ALZ_MAGIC_BYTES..file.len()).collect();
    for (marker, is_stored) in marks.iter().zip([true, false, false, true, false]) {
        let contents = text_starting_with(marker, 500);
        let entry = if is_stored {
            alz_archive::Entry::stored("file", &contents)
        } else {
            alz_archive::Entry::deflated("file", &contents)
        };
        structure.push(file.len()..file.len() + entry.header().len());
        file.extend_from_slice(&entry.bytes());
    }
    let ending = alz_archive::ending();
    structure.push(file.len()..file.len() + ending.len());
    file.extend_from_slice(&ending);
    Planted {
        name: "alz".to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn small_alz_archive(marks: &Marks) -> Planted {
    let mut file = alz_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(ALZ_MAGIC_BYTES..file.len()).collect();
    for marker in *marks {
        file.extend_from_slice(&alz_archive::Entry::directory("a").bytes());
        let entry = alz_archive::Entry::stored("b", marker);
        file.extend_from_slice(&entry.bytes());
        let header = entry.header().len() + alz_archive::Entry::directory("a").bytes().len();
        let end = file.len() - marker.len();
        structure.push(end - header..end);
    }
    file.extend_from_slice(&alz_archive::ending());
    Planted {
        name: "small-alz".to_owned(),
        markers: marks.len(),
        file,
        structure: Vec::new(),
        fields_at_every_value: structure,
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn an_alz_of(marker: &[u8]) -> Vec<u8> {
    alz_archive::alz_archive(&[
        alz_archive::Entry::stored("a", marker),
        alz_archive::Entry::directory("b"),
    ])
}
