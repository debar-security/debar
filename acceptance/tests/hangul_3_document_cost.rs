#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod instructions_a_unit;

use acceptance::hangul3_document::{
    BOOKING_BLOCK, Hangul3Document, LINK_MACRO_BYTES, PREVIEW_PICTURE_BLOCK, block, body, drawing,
    links, paragraph, text_box,
};
use acceptance::ole2_document::{Node, ole2_document};
use instructions_a_unit::{Shape, assert_a_unit_costs_what_it_stands_for};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:48575020446f63756d656e742046696c652056332e3030201a0102030405:HWP3:CL_TYPE_ANY:CL_TYPE_HWP3
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const LEAST_SHARE: f64 = 1.0 / 8.0;
const UNKNOWN_BLOCK: u32 = 0x200;
const PARTS: usize = 700;

fn noise(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|part| Sha256::digest(part.to_le_bytes()))
        .take(length)
        .collect()
}

fn letters(length: usize) -> Vec<u8> {
    noise(length)
        .into_iter()
        .map(|byte| byte % 26 + b'a')
        .collect()
}

fn a_document_that_is_not_parsed(contents: Vec<u8>) -> Vec<u8> {
    Hangul3Document {
        body: contents,
        ..Hangul3Document::default()
    }
    .file()
}

fn shape(named: &'static str, compressed: bool, body: Vec<u8>) -> Shape {
    let unread = [&[0xff; 2][..], &body[2..]].concat();
    Shape {
        named,
        document: Hangul3Document {
            compressed,
            body,
            ..Hangul3Document::default()
        }
        .file(),
        the_same_objects_stored: if compressed {
            a_document_that_is_not_parsed(b"nothing".to_vec())
        } else {
            a_document_that_is_not_parsed(unread)
        },
        least_share_of_what_a_unit_stands_for: LEAST_SHARE,
    }
}

fn many_parts(named: &'static str, part: &[u8], body: Vec<u8>) -> Shape {
    let streams: Vec<Node> = (0..PARTS)
        .map(|number| Node::stream(&format!("P{number}"), part))
        .chain([Node::stream("Body", &body)])
        .collect();
    Shape {
        the_same_objects_stored: ole2_document(&streams),
        ..shape(named, false, body)
    }
}

fn paragraph_of_many_characters_each_with_its_shape() -> Vec<u8> {
    let [low, high] = u16::MAX.to_le_bytes();
    let mut paragraph = vec![1, low, high, 0, 0, 1];
    paragraph.resize(43, 0);
    paragraph.extend(std::iter::repeat_n(1, usize::from(u16::MAX)));
    paragraph.extend([13, 0]);
    paragraph
}

fn documents() -> Vec<Shape> {
    let text = letters(1_000_000);
    let booking = BOOKING_BLOCK.to_le_bytes();
    let nested = (0..15).fold(paragraph(b"d e e p "), |within, _| {
        paragraph(&text_box(&[within]))
    });
    let preview = block(PREVIEW_PICTURE_BLOCK, b"some text of a preview");
    vec![
        shape("compressed text", true, body(&[paragraph(&text)], &[])),
        shape("text", false, body(&[paragraph(&text)], &[])),
        shape(
            "compressed zeros behind the blocks",
            true,
            [body(&[], &[]), vec![0; 4_000_000]].concat(),
        ),
        shape(
            "empty paragraphs",
            false,
            body(&vec![paragraph(&[]); 20_000], &[]),
        ),
        shape(
            "special characters",
            false,
            body(&[paragraph(&[30, 0, 0, 0].repeat(200_000))], &[]),
        ),
        shape(
            "characters each with a shape",
            false,
            body(
                &vec![paragraph_of_many_characters_each_with_its_shape(); 15],
                &[],
            ),
        ),
        shape("boxes in boxes", false, body(&vec![nested; 400], &[])),
        shape(
            "a box of many cells",
            false,
            body(&[paragraph(&text_box(&vec![vec![]; 20_000]))], &[]),
        ),
        shape(
            "blocks of nothing",
            false,
            body(&[], &vec![block(UNKNOWN_BLOCK, &[]); 100_000]),
        ),
        shape("bookings", false, body(&[], &[booking.repeat(200_000)])),
        many_parts(
            "many blocks",
            b"some text of a block",
            body(
                &[],
                &vec![block(UNKNOWN_BLOCK, b"some text of a block"); PARTS],
            ),
        ),
        many_parts(
            "many links",
            &[b'l'; LINK_MACRO_BYTES],
            body(&[], &[links(&vec![[b'l'; LINK_MACRO_BYTES]; PARTS])]),
        ),
        many_parts(
            "many drawings",
            b"some text of a drawing",
            body(
                &vec![paragraph(&drawing(b"some text of a drawing")); PARTS],
                &[],
            ),
        ),
        many_parts(
            "many blocks behind the text",
            b"some text of a preview",
            [body(&[], &[]), preview.repeat(PARTS)].concat(),
        ),
    ]
}

#[test]
fn a_unit_of_work_on_a_hangul_3_document_costs_what_a_unit_stands_for() {
    assert_a_unit_costs_what_it_stands_for("hangul-3-document-cost", FILE_TYPES, &documents());
}
