pub use acceptance::szdd_file::NO_LETTER;
use acceptance::szdd_file::{self, literals, szdd_file};

use super::ole2::planted_ole2_document;
use super::{BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows};

pub const FORMAT: Format = Format {
    name: "szdd",
    samples: |marks| vec![planted_szdd_file(marks, "szdd", NO_LETTER)],
    holding: |file| {
        szdd_file(
            NO_LETTER,
            u32::try_from(file.len()).unwrap(),
            &szdd_file::data_of(&literals(file)),
        )
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;

pub fn planted_szdd_file(marks: &Marks, name: &'static str, letter: u8) -> Planted {
    let contents = planted_ole2_document(marks).file;
    let file = szdd_file(
        letter,
        u32::try_from(contents.len()).unwrap(),
        &szdd_file::data_of(&literals(&contents)),
    );
    let flags =
        (szdd_file::HEADER_BYTES..file.len()).step_by(BYTES_OF_EIGHT_LITERALS * ONE_FLAG_BYTE_IN);
    Planted {
        name: name.to_owned(),
        markers: marks.len(),
        structure: std::iter::once(SZDD_MARK_BYTES..szdd_file::HEADER_BYTES)
            .chain(flags.map(|at| at..at + 1))
            .collect(),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
