#[path = "../builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;

pub use cpio_archive::Variant;
use cpio_archive::cpio_archive;

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "cpio",
    samples: |marks| {
        Variant::ALL
            .map(|variant| planted_cpio_archive(marks, variant))
            .into()
    },
    holding: |file| cpio_archive(Variant::Newc, &[cpio_archive::Entry::file("held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

pub fn planted_cpio_archive(marks: &Marks, variant: Variant) -> Planted {
    let magic = match variant {
        Variant::OldBinaryLittleEndian | Variant::OldBinaryBigEndian => 2,
        Variant::Odc | Variant::Newc | Variant::Crc => 6,
    };
    let entries: Vec<cpio_archive::Entry> = texts_starting_with_each_marker(marks)
        .iter()
        .map(|contents| cpio_archive::Entry::file("one", contents))
        .collect();
    let mut structure = Vec::new();
    let mut at = 0;
    for entry in &entries {
        let record = entry.record(variant).len();
        structure.push(at..at + variant.header_bytes() + "one".len());
        at += record;
    }
    structure[0].start = magic;
    let file = cpio_archive(variant, &entries);
    structure.push(at..file.len());
    Planted {
        name: format!("cpio-{variant:?}"),
        file,
        structure,
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
