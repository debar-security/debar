use acceptance::binhex::{BinHexFile, notice_line};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "binhex",
    samples: |marks| vec![planted_binhex_file(marks)],
    holding: |file| BinHexFile::holding(file, b"").bytes(),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "cabinet",
                second: "binhex",
                unread: None,
            },
            Pair {
                first: "help_file",
                second: "binhex",
                unread: None,
            },
            Pair {
                first: "onenote",
                second: "binhex",
                unread: None,
            },
            Pair {
                first: "tar",
                second: "binhex",
                unread: None,
            },
            Pair {
                first: "xar_archive",
                second: "binhex",
                unread: None,
            },
        ],
    },
};

pub fn planted_binhex_file(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let fork = |marker| text_starting_with(marker, 30);
    let file = BinHexFile::holding(&fork(first), &fork(second));
    let mut bytes = file.bytes();
    for stream in [
        BinHexFile::holding(&fork(third), &fork(fourth)),
        BinHexFile::holding(&fork(fifth), b""),
    ] {
        bytes.extend(stream.stream());
        bytes.push(b'\n');
    }
    Planted {
        name: "binhex".to_owned(),
        structure: std::iter::once(notice_line(file.line_end).len()..bytes.len()).collect(),
        file: bytes,
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
