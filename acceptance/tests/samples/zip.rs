use std::ops::Range;

use acceptance::zip_archive::{Member as ZipMember, zip_archive};
use acceptance::zip_encryption::{Locked, locked_archive};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with, texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "zip",
    samples: |marks| vec![planted_zip_archive(marks, b""), locked_zip_archive(marks)],
    holding: |file| zip_archive(&[ZipMember::stored("held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: None,
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "zip",
                second: "arj",
                unread: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
            Pair {
                first: "zip",
                second: "cabinet",
                unread: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
            Pair {
                first: "zip",
                second: "iso_9660",
                unread: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
            Pair {
                first: "zip",
                second: "seven_zip",
                unread: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
        ],
    },
};

const ZIP_MAGIC_BYTES: usize = 4;
pub const PASSWORD_LISTED: &str = "listed-for-the-samples";

fn locked_zip_archive(marks: &Marks) -> Planted {
    let members: Vec<Locked> = texts_starting_with_each_marker(marks)
        .iter()
        .enumerate()
        .map(|(number, text)| {
            let name = format!("{number}.txt");
            let password = PASSWORD_LISTED.as_bytes();
            if number == 1 {
                Locked::stored(&name, text, password)
            } else {
                Locked::deflated(&name, text, password)
                    .whose(|member| member.sizes_follow = number == 2)
            }
        })
        .collect();
    Planted {
        name: "zip-encrypted".to_owned(),
        markers: marks.len(),
        file: locked_archive(&members),
        structure: Vec::new(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn planted_zip_archive(marks: &Marks, inside: &[u8]) -> Planted {
    let members: Vec<ZipMember> = marks
        .iter()
        .zip([200, 900, 70, 5_000, 400])
        .enumerate()
        .map(|(number, (marker, length))| {
            let text = text_starting_with(marker, length);
            let name = format!("{number}.txt");
            if number == 1 {
                ZipMember::stored(&name, &text)
            } else {
                ZipMember::deflated(&name, &text)
            }
        })
        .collect();
    let archive = zip_archive(&members);
    let start = inside.len();
    let starts_with = |mark: &'static [u8], length: usize| {
        archive
            .windows(mark.len())
            .enumerate()
            .filter(move |(_, window)| *window == mark)
            .map(move |(at, _)| start + at..start + at + length)
    };
    let mut structure: Vec<Range<usize>> = starts_with(b"PK\x03\x04", 35)
        .chain(starts_with(b"PK\x01\x02", 51))
        .chain(starts_with(b"PK\x05\x06", 22))
        .collect();
    if inside.is_empty() {
        structure[0].start = ZIP_MAGIC_BYTES;
    }
    Planted {
        name: if inside.is_empty() {
            "zip".to_owned()
        } else {
            "zip-in-a-file".to_owned()
        },
        markers: marks.len(),
        resealed: |_| {},
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        structure,
        file: [inside, &archive, inside].concat(),
    }
}
