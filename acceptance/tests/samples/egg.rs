#[path = "../builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;

use std::ops::Range;

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "egg",
    samples: |marks| vec![planted_egg_archive(marks), planted_solid_egg_archive(marks)],
    holding: |file| egg_archive::egg_archive(&[egg_archive::Entry::stored("held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "egg",
                second: "egg",
                unread: None,
            },
            Pair {
                first: "egg",
                second: "alz",
                unread: None,
            },
        ],
    },
};

pub const EGG_MAGIC_BYTES: usize = 4;

pub fn planted_egg_archive(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let mut file = egg_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(EGG_MAGIC_BYTES..file.len()).collect();
    for (entry, comment) in [
        (
            egg_archive::Entry::stored("one", &text_starting_with(first, 300)),
            b"".as_slice(),
        ),
        (
            egg_archive::Entry::deflated("two", &text_starting_with(second, 900)).commented(third),
            third,
        ),
        (
            egg_archive::Entry::deflated("four", &text_starting_with(fourth, 500)),
            b"",
        ),
    ] {
        let header = entry.header();
        structure.extend(around_the_comment(file.len(), header.len(), comment));
        file.extend_from_slice(&header);
        file.extend_from_slice(&entry.blocks_bytes());
    }
    let ending = [egg_archive::comment(fifth), egg_archive::END_MARK.to_vec()].concat();
    structure.extend(around_the_comment(file.len(), ending.len(), fifth));
    file.extend_from_slice(&ending);
    Planted {
        name: "egg".to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn around_the_comment(at: usize, length: usize, comment: &[u8]) -> [Range<usize>; 2] {
    let end = at + length;
    let after = end - egg_archive::END_MARK.len();
    [at..after - comment.len(), after..end]
}

pub fn planted_solid_egg_archive(marks: &Marks) -> Planted {
    let texts: Vec<Vec<u8>> = marks
        .iter()
        .map(|marker| text_starting_with(marker, 400))
        .collect();
    let files: Vec<(&str, &[u8])> = texts.iter().map(|text| ("file", text.as_slice())).collect();
    let run = egg_archive::Block::deflated(&texts.concat());
    let file = egg_archive::solid_egg_archive(&files, std::slice::from_ref(&run));
    let data_at = file.len() - egg_archive::END_MARK.len() - run.packed_size();
    let structure = [
        EGG_MAGIC_BYTES..data_at,
        file.len() - egg_archive::END_MARK.len()..file.len(),
    ];
    Planted {
        name: "solid-egg".to_owned(),
        markers: marks.len(),
        file,
        structure: structure.into(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn small_egg_archives(marks: &Marks) -> [Planted; 2] {
    [
        small_egg_archive(marks, "small-egg", egg_archive::head()),
        small_egg_archive(
            marks,
            "small-solid-egg",
            egg_archive::head_of_a_solid_archive(&[]),
        ),
    ]
}

fn small_egg_archive(marks: &Marks, name: &'static str, head: Vec<u8>) -> Planted {
    let mut file = head;
    let mut structure: Vec<Range<usize>> = std::iter::once(EGG_MAGIC_BYTES..file.len()).collect();
    for marker in *marks {
        for entry in [
            egg_archive::Entry::of("a", Vec::new()).packed_on_windows(true),
            egg_archive::Entry::stored("b", marker),
        ] {
            let packed = if entry.blocks_bytes().is_empty() {
                0
            } else {
                marker.len()
            };
            let bytes = entry.bytes();
            structure.push(file.len()..file.len() + bytes.len() - packed);
            file.extend_from_slice(&bytes);
        }
    }
    file.extend_from_slice(&egg_archive::END_MARK);
    Planted {
        name: name.to_owned(),
        markers: marks.len(),
        file,
        structure: Vec::new(),
        fields_at_every_value: structure,
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn an_egg_of(head: Vec<u8>, marker: &[u8]) -> Vec<u8> {
    [
        head,
        egg_archive::Entry::stored("a", marker).bytes(),
        egg_archive::Entry::of("b", Vec::new()).bytes(),
        egg_archive::END_MARK.to_vec(),
    ]
    .concat()
}

pub fn a_plain_egg_of(marker: &[u8]) -> Vec<u8> {
    an_egg_of(egg_archive::head(), marker)
}

pub fn a_solid_egg_of(marker: &[u8]) -> Vec<u8> {
    an_egg_of(egg_archive::head_of_a_solid_archive(&[]), marker)
}
