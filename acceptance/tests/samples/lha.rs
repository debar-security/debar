#[path = "../builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;

use std::ops::Range;

use lha_archive::Entry as LhaEntry;

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "lha",
    samples: |marks| {
        vec![
            planted_lha_archives(marks, 1, &[4]),
            planted_lha_archives(marks, 2, &[4]),
        ]
    },
    holding: |file| [LhaEntry::stored("held", file).bytes(), vec![0]].concat(),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "lha",
            second: "lha",
            unread: None,
        }],
    },
};

pub fn stored_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive: Vec<u8> = files
        .iter()
        .flat_map(|(name, file)| LhaEntry::stored(name, file).bytes())
        .collect();
    archive.push(0);
    archive
}

pub fn archive_packed_by(method: &str, file: &[u8]) -> Vec<u8> {
    [LhaEntry::compressed("one", method, file).bytes(), vec![0]].concat()
}

const LHA_MARK: Range<usize> = 2..7;

pub fn planted_lha_archives(marks: &Marks, level: u8, joined: &[usize]) -> Planted {
    const COMMENT: u8 = 0x3f;
    let [first, second, third, fourth, fifth] = *marks;
    let stored = LhaEntry::stored("one", &text_starting_with(second, 300)).at_level(level);
    let entries = [
        if level == 0 {
            stored.with_bytes_beside_the_name(first)
        } else {
            stored.extended_by(COMMENT, first)
        },
        LhaEntry::compressed("two", "-lh5-", &text_starting_with(third, 900)).at_level(level),
        LhaEntry::compressed("three", "-lh1-", &text_starting_with(fourth, 500)).at_level(level),
        LhaEntry::compressed("four", "-lhx-", &text_starting_with(fifth, 700)).at_level(level),
    ]
    .map(LhaEntry::with_a_checked_header);
    let mut file = Vec::new();
    let mut structure = Vec::new();
    let mut left = &entries[..];
    for files in joined {
        let (these, more) = left.split_at(*files);
        for entry in these {
            structure.push(file.len()..file.len() + entry.header_length());
            file.extend_from_slice(&entry.bytes());
        }
        structure.push(file.len()..file.len() + 1);
        file.push(0);
        left = more;
    }
    assert!(left.is_empty());
    let comment_at = file
        .windows(first.len())
        .position(|window| window == first)
        .unwrap();
    let behind_the_comment = comment_at + first.len()..structure[0].end;
    structure[0] = LHA_MARK.end..comment_at;
    structure.push(behind_the_comment);
    let where_bytes_come_and_go = structure.clone();
    structure.push(0..LHA_MARK.start);
    let archives = joined.len();
    Planted {
        name: format!("lha-level-{level}-in-{archives}"),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go,
        resealed: lha_headers_resealed,
    }
}

pub fn planted_lha_archives_behind_an_end_mark(marks: &Marks) -> Vec<Planted> {
    const ON_AN_AMIGA: u8 = b'A';
    const ON_UNIX: u8 = b'U';
    const COMMENT: u8 = 0x3f;
    const FIRST_FILE: &str = "first";
    let [marker, ..] = *marks;
    let text = text_starting_with(marker, 300);
    let file = |name: &str| LhaEntry::compressed(name, "-lh5-", &text);
    let ends_in_zeros = [&text[..], &[0; 40]].concat();
    let commented = "name\0and a comment";
    let stating_two_bytes_less = {
        let mut bytes = file("name").at_level(2).extended_by(COMMENT, b"").bytes();
        bytes[0] -= 2;
        bytes
    };
    let before = LhaEntry::stored(FIRST_FILE, &text_starting_with(b"nothing", 100)).bytes();
    [
        (
            "an Amiga comment, level 0",
            file(commented).made_on(ON_AN_AMIGA).bytes(),
            &b"\0"[..],
        ),
        (
            "an Amiga comment, level 1",
            file(commented).made_on(ON_AN_AMIGA).at_level(1).bytes(),
            b"\0",
        ),
        (
            "data that ends in zeros",
            LhaEntry::packed_as("name", "-lz4-", &ends_in_zeros, ends_in_zeros.clone())
                .at_level(2)
                .bytes(),
            b"\0",
        ),
        (
            "text behind its end",
            file("name").at_level(3).bytes(),
            b"\0a line of text\r\n",
        ),
        (
            "no name",
            file("")
                .made_on(ON_UNIX)
                .with_bytes_beside_the_name(&[7; 11])
                .bytes(),
            b"\0",
        ),
        ("a size of two bytes less", stating_two_bytes_less, b"\0"),
    ]
    .into_iter()
    .map(|(name, second, behind)| {
        let archive_at = before.len() + 1;
        let mark = archive_at + LHA_MARK.start - 1..archive_at + LHA_MARK.end;
        let file = [&before[..], b"\0", &second, behind].concat();
        Planted {
            name: format!("lha-behind-{name}"),
            markers: 1,
            file,
            structure: vec![mark.clone()],
            fields_at_every_value: Vec::new(),
            where_bytes_come_and_go: vec![mark],
            resealed: lha_headers_resealed,
        }
    })
    .collect()
}

fn lha_headers_resealed(file: &mut [u8]) {
    for at in 0..file.len().saturating_sub(40) {
        if file[at + 2..at + 4] == *b"-l" && file[at + 6] == b'-' {
            lha_archive::reseal(&mut file[at..]);
        }
    }
}
