use acceptance::hangul3_document::{
    HEADERS_END_AT, Hangul3Document, OLE2_BLOCK, SIGNATURE as HANGUL_3_SIGNATURE, block, body,
    drawing, paragraph, picture,
};
use acceptance::ole2_document::{Node, ole2_document};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "hangul3_documents",
    samples: |marks| vec![a_document_that_ends_with_its_body(marks)],
    holding: |file| {
        Hangul3Document::compressed(body(&[paragraph(b"t e x t ")], &[picture(file)])).file()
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

fn a_document_that_ends_with_its_body(marks: &Marks) -> Planted {
    hangul_3_document(marks, Vec::new(), 4)
}

pub fn planted_hangul_3_document(marks: &Marks) -> Planted {
    hangul_3_document(marks, text_starting_with(marks[4], 300), marks.len())
}

fn hangul_3_document(marks: &Marks, behind_the_body: Vec<u8>, markers: usize) -> Planted {
    let [first, second, third, fourth, _] = *marks;
    let starting_with = |marker: &[u8]| text_starting_with(marker, 300);
    let ole2 = ole2_document(&[Node::stream("Contents", &starting_with(second))]);
    let document = Hangul3Document {
        first_block: starting_with(fourth),
        behind_the_body,
        ..Hangul3Document::compressed(body(
            &[
                paragraph(drawing(&starting_with(first))),
                paragraph(b"m o r e "),
            ],
            &[picture(&starting_with(third)), block(OLE2_BLOCK, &ole2)],
        ))
    };
    Planted {
        name: "hangul-3".to_owned(),
        file: document.file(),
        structure: std::iter::once(HANGUL_3_SIGNATURE.len()..HEADERS_END_AT).collect(),
        markers,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
