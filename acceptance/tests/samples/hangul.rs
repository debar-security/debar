#[path = "../distribution/mod.rs"]
mod distribution;

use acceptance::hangul_document::{
    BYTES_BEFORE_THE_CIPHERED, COMPRESSED, document_information, header, raw_deflate,
};
use acceptance::ole2_document::{Node, ole2_document};
use distribution::distributed;

use super::ole2::{LARGE_STREAM_BYTES, OLE2_MAGIC_BYTES};
use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    numbers_after, position_of, text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "hangul",
    samples: |marks| vec![planted_hangul_document(marks)],
    holding: |file| {
        ole2_document(&[
            Node::stream("FileHeader", &header(COMPRESSED)),
            Node::stream("DocInfo", &raw_deflate(&document_information(&[0x1a]))),
            Node::storage("BinData", vec![Node::stream("BIN001A.txt", file)]),
        ])
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const KEY_SEED: u32 = 0x1234_567d;

pub fn planted_hangul_document(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let small = |marker: &[u8]| raw_deflate(&text_starting_with(marker, 400));
    let large = |marker: &[u8]| raw_deflate(&numbers_after(marker, 3 * LARGE_STREAM_BYTES));
    let information = raw_deflate(&document_information(&[0x1a]));
    let view = distributed(&large(fourth), KEY_SEED);
    let file = ole2_document(&[
        Node::stream("FileHeader", &header(COMPRESSED)),
        Node::stream("DocInfo", &information),
        Node::storage(
            "BodyText",
            vec![
                Node::stream("Section0", &large(first)),
                Node::stream("Section1", &small(second)),
            ],
        ),
        Node::storage(
            "DocHistory",
            vec![Node::stream("VersionLog0", &small(third))],
        ),
        Node::storage("ViewText", vec![Node::stream("Section0", &view)]),
        Node::storage(
            "BinData",
            vec![Node::stream("BIN001A.txt", &text_starting_with(fifth, 300))],
        ),
    ]);
    let section_at = position_of(&large(first), &file);
    let view_at = position_of(&view, &file);
    let small_streams_at = position_of(&header(COMPRESSED), &file);
    let small_streams_end = position_of(&small(second), &file);
    assert!(small_streams_at < small_streams_end);
    Planted {
        name: "hangul".to_owned(),
        structure: vec![
            OLE2_MAGIC_BYTES..section_at.min(small_streams_at),
            small_streams_at..small_streams_end,
            view_at..view_at + BYTES_BEFORE_THE_CIPHERED,
        ],
        file,
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
