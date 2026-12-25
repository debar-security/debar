#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod distribution;
mod instructions_a_unit;

use acceptance::hangul_document::{
    COMPRESSED, DISTRIBUTED, document_information, header, raw_deflate,
};
use acceptance::ole2_document::{Node, ole2_document};
use distribution::distributed;
use instructions_a_unit::{Shape, assert_a_unit_costs_what_it_stands_for};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const LEAST_SHARE_ON_LARGE_STREAMS: f64 = 1.0 / 5.0;
const LEAST_SHARE_ON_MANY_STREAMS: f64 = 1.0 / 16.0;

fn noise(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|part| Sha256::digest(part.to_le_bytes()))
        .take(length)
        .collect()
}

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a section\n").into_bytes())
        .take(length)
        .collect()
}

fn document(flags: u32, name: &str, streams: usize, contents: &[u8]) -> Vec<u8> {
    let named = |number: usize| Node::stream(&format!("{name}{number:04X}"), contents);
    ole2_document(
        &[
            Node::stream("FileHeader", &header(flags)),
            Node::stream("DocInfo", &raw_deflate(&document_information(&[1]))),
        ]
        .into_iter()
        .chain((0..streams).map(named))
        .collect::<Vec<_>>(),
    )
}

fn plain_document(streams: usize, contents: &[&[u8]]) -> Vec<u8> {
    let named = |(number, contents): (usize, &&[u8])| Node::stream(&format!("P{number}"), contents);
    let each = std::iter::repeat_n(contents, streams).flatten();
    ole2_document(&each.enumerate().map(named).collect::<Vec<_>>())
}

fn large(named: &'static str, document: Vec<u8>) -> Shape {
    Shape {
        named,
        document,
        the_same_objects_stored: plain_document(1, &[b"plain text"]),
        least_share_of_what_a_unit_stands_for: LEAST_SHARE_ON_LARGE_STREAMS,
    }
}

fn many(
    named: &'static str,
    flags: u32,
    name: &str,
    streams: usize,
    contents: &[u8],
    objects: &[&[u8]],
) -> Shape {
    Shape {
        named,
        document: document(flags, name, streams, contents),
        the_same_objects_stored: plain_document(streams, objects),
        least_share_of_what_a_unit_stands_for: LEAST_SHARE_ON_MANY_STREAMS,
    }
}

fn documents_of_large_streams() -> Vec<Shape> {
    let items: Vec<u16> = (0..=u16::MAX).cycle().take(150_000).collect();
    let copy = COMPRESSED | DISTRIBUTED;
    let of = |flags: u32, contents: &[u8]| document(flags, "Section", 1, contents);
    vec![
        large(
            "a section of text",
            of(COMPRESSED, &raw_deflate(&text(1_000_000))),
        ),
        large(
            "a section that does not compress",
            of(COMPRESSED, &raw_deflate(&noise(500_000))),
        ),
        large(
            "a section of zeros",
            of(COMPRESSED, &raw_deflate(&vec![0; 4_000_000])),
        ),
        large(
            "blocks of nothing",
            of(COMPRESSED, &[0, 0, 0, 0xff, 0xff].repeat(60_000)),
        ),
        large(
            "a stream of a distribution copy",
            of(copy, &distributed(&raw_deflate(&text(1_600_000)), 7)),
        ),
        large(
            "an enciphered stream that does not compress",
            of(DISTRIBUTED, &distributed(&noise(500_000), 7)),
        ),
        large(
            "a long list of items",
            ole2_document(&[
                Node::stream("FileHeader", &header(COMPRESSED)),
                Node::stream("DocInfo", &raw_deflate(&document_information(&items))),
                Node::stream("BIN0001.x", &[0xff; 100]),
            ]),
        ),
    ]
}

fn documents_of_many_streams() -> Vec<Shape> {
    let copy = COMPRESSED | DISTRIBUTED;
    let few = text(100);
    let deflated_few = raw_deflate(&few);
    let unlike_deflate = &noise(5_000)[1_000..1_600];
    let enciphered = distributed(&deflated_few, 7);
    vec![
        many(
            "many sections of a few bytes",
            COMPRESSED,
            "Section",
            1_500,
            &deflated_few,
            &[&few],
        ),
        many(
            "many items that do not inflate",
            COMPRESSED,
            "BIN",
            1_500,
            &[0xff; 70],
            &[&[0xff; 70]],
        ),
        many(
            "many streams of another name",
            COMPRESSED,
            "Other",
            700,
            &deflated_few,
            &[&deflated_few, &few],
        ),
        many(
            "many streams that are not compressed",
            0,
            "Other",
            700,
            unlike_deflate,
            &[unlike_deflate],
        ),
        many(
            "many short streams of a distribution copy",
            copy,
            "Other",
            700,
            &enciphered,
            &[&enciphered, &few],
        ),
    ]
}

#[test]
fn a_unit_of_work_on_a_hangul_document_costs_what_a_unit_stands_for() {
    let shapes = documents_of_large_streams()
        .into_iter()
        .chain(documents_of_many_streams())
        .collect::<Vec<_>>();
    assert_a_unit_costs_what_it_stands_for("hangul-document-cost", FILE_TYPES, &shapes);
}
