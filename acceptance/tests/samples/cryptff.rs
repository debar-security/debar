use acceptance::cryptff_file::{HEADER_BYTES, MARK, cryptff_file};

use super::ole2::planted_ole2_document;
use super::{BesideOthers, Format, Marks, Pair, Planted, WhatFollows};

pub const FORMAT: Format = Format {
    name: "cryptff",
    samples: |marks| vec![planted_cryptff_file(marks)],
    holding: cryptff_file,
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::Unread,
        unread_behind_another: Some(super::BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "cryptff",
                second: "nullsoft_installer",
                unread: Some(super::BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
            Pair {
                first: "cryptff",
                second: "xdp",
                unread: Some(super::BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
        ],
    },
};

pub fn planted_cryptff_file(marks: &Marks) -> Planted {
    Planted {
        name: "cryptff".to_owned(),
        markers: marks.len(),
        file: cryptff_file(&planted_ole2_document(marks).file),
        structure: std::iter::once(MARK.len()..HEADER_BYTES).collect(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
