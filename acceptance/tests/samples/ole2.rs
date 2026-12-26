use std::io::Write;

use acceptance::office_pictures::{
    DRAWING_GROUP, ENHANCED, Metafile, StoreEntry, drawing_group_holding, word_document_streams,
    workbook_with,
};
use acceptance::ole2_document::{Node, ole2_document};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "ole2",
    samples: |marks| {
        vec![
            planted_ole2_document(marks),
            planted_pictures_of_a_workbook(marks),
            planted_pictures_of_a_word_document(marks),
        ]
    },
    holding: |file| ole2_document(&[Node::stream("Held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

pub const LARGE_STREAM_BYTES: usize = 5_000;
pub const OLE2_MAGIC_BYTES: usize = 8;
const OLE2_HEADER_BYTES: usize = 512;

fn compressed_stream(text: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(
        u32::try_from(text.len()).unwrap().to_le_bytes().to_vec(),
        flate2::Compression::default(),
    );
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

pub fn planted_ole2_document(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let file = ole2_document(&[
        Node::stream("One", &text_starting_with(first, 200)),
        Node::storage(
            "Inner",
            vec![
                Node::stream("Two", &text_starting_with(second, LARGE_STREAM_BYTES)),
                Node::stream("Three", &text_starting_with(third, 700)),
            ],
        ),
        Node::stream("Four", &text_starting_with(fourth, LARGE_STREAM_BYTES)),
        Node::stream(
            "Compressed",
            &compressed_stream(&text_starting_with(fifth, LARGE_STREAM_BYTES)),
        ),
    ]);
    let first_stream_at = file
        .windows(first.len())
        .position(|window| window == first)
        .unwrap();
    Planted {
        name: "ole2".to_owned(),
        markers: marks.len(),
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..first_stream_at).collect(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_pictures(name: &str, file: Vec<u8>, markers: usize) -> Planted {
    Planted {
        name: name.to_owned(),
        markers,
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..OLE2_HEADER_BYTES).collect(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn picture_of(mark: &[u8]) -> Vec<u8> {
    Metafile::compressed(ENHANCED, &text_starting_with(mark, LARGE_STREAM_BYTES)).record()
}

fn planted_pictures_of_a_workbook(marks: &Marks) -> Planted {
    let store: Vec<u8> = marks
        .iter()
        .flat_map(|mark| StoreEntry::embedding(ENHANCED.in_a_store, &picture_of(mark)).record())
        .collect();
    let workbook = workbook_with(DRAWING_GROUP, &drawing_group_holding(&store));
    let file = ole2_document(&[Node::stream("Workbook", &workbook)]);
    planted_pictures("ole2-pictures-of-a-workbook", file, marks.len())
}

fn planted_pictures_of_a_word_document(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let several =
        |marks: &[&[u8]]| -> Vec<u8> { marks.iter().flat_map(|mark| picture_of(mark)).collect() };
    let file = ole2_document(&word_document_streams(
        &several(&[first, second]),
        &several(&[third]),
        &several(&[fourth, fifth]),
    ));
    planted_pictures("ole2-pictures-of-a-word-document", file, marks.len())
}
