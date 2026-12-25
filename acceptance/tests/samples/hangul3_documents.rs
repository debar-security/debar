use acceptance::hangul3_document::{
    HEADERS_END_AT, Hangul3Document, OLE2_BLOCK, SIGNATURE as HANGUL_3_SIGNATURE, block, body,
    drawing, paragraph, picture,
};
use acceptance::ole2_document::{Node, ole2_document};

use super::{
    BEHIND_THE_END_OF_ANOTHER, BesideOthers, EVERY_FORMAT, Format, Marks, Planted,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "hangul3_documents",
    samples: |marks| vec![planted_hangul_3_document(marks)],
    holding: Some(|file| {
        Hangul3Document {
            behind_the_body: file.to_vec(),
            ..Hangul3Document::compressed(body(&[], &[]))
        }
        .file()
    }),
    beside_others: BesideOthers {
        names_what_follows: true,
        unread_behind: &[(EVERY_FORMAT, BEHIND_THE_END_OF_ANOTHER)],
        unread_before_other_bytes: None,
    },
};

pub fn planted_hangul_3_document(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let starting_with = |marker: &[u8]| text_starting_with(marker, 300);
    let ole2 = ole2_document(&[Node::stream("Contents", &starting_with(second))]);
    let document = Hangul3Document {
        first_block: starting_with(fourth),
        behind_the_body: starting_with(fifth),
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
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
