#[path = "../builders/default_password_document.rs"]
#[allow(dead_code)]
mod default_password_document;

use std::io::Write;

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::vba_project::{CacheNumbers, compressed, vba_project_stream_caching};
use acceptance::word_6_document::{WordBasicMacro, WordVersion, word_document_with_macros};
use acceptance::zip_archive::{Member, zip_archive};
use default_password_document::{INFORMATION_AT, default_password_document, package};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with, texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "ole2",
    samples: |marks| {
        vec![
            planted_ole2_document(marks),
            project_read_through_its_cache(marks),
            word_6_document_with_macros(marks),
            planted_default_password_document(marks),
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

pub const UNDER_THE_DEFAULT_PASSWORD: &str = "ole2-under-the-default-password";
pub const LARGE_STREAM_BYTES: usize = 5_000;
pub const OLE2_MAGIC_BYTES: usize = 8;
const LARGEST_SHORT_STREAM_BYTES: usize = 4_095;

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

fn project_read_through_its_cache(marks: &Marks) -> Planted {
    let names: Vec<String> = (1..=marks.len())
        .map(|number| format!("Module{number}"))
        .collect();
    let cached: Vec<(&str, u32)> = names.iter().map(|name| (name.as_str(), 0)).collect();
    let cache = vba_project_stream_caching(CacheNumbers::LittleEndian, &cached);
    let modules = names
        .iter()
        .zip(marks)
        .map(|(name, mark)| Node::stream(name, &compressed(&text_starting_with(mark, 700))));
    let project = std::iter::once(Node::stream("_VBA_PROJECT", &cache))
        .chain(modules)
        .collect();
    holding_macros(
        "ole2 with a VBA project read through its cache",
        &[Node::storage("VBA", project)],
        marks,
    )
}

fn word_6_document_with_macros(marks: &Marks) -> Planted {
    let macros: Vec<WordBasicMacro> = marks
        .iter()
        .zip(0x51..)
        .map(|(mark, key)| WordBasicMacro {
            text: text_starting_with(mark, 700),
            key,
        })
        .collect();
    let document = word_document_with_macros(WordVersion::Six, &[], &macros);
    holding_macros(
        "ole2 with a Word 6 document of macros",
        &[Node::stream("WordDocument", &document)],
        marks,
    )
}

fn holding_macros(name: &str, held: &[Node], marks: &Marks) -> Planted {
    Planted {
        name: name.to_owned(),
        markers: marks.len(),
        file: ole2_document(held),
        structure: Vec::new(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_default_password_document(marks: &Marks) -> Planted {
    let texts = texts_starting_with_each_marker(marks);
    let inside = zip_archive(&[
        Member::stored("one", &texts[0]),
        Member::stored("two", &texts[1]),
        Member::stored("three", &text_starting_with(marks[2], LARGE_STREAM_BYTES)),
    ]);
    let file = default_password_document(
        &package(&inside),
        &[
            ("Four", &texts[3]),
            (
                "Five",
                &text_starting_with(marks[4], LARGEST_SHORT_STREAM_BYTES),
            ),
        ],
    );
    Planted {
        name: UNDER_THE_DEFAULT_PASSWORD.to_owned(),
        markers: marks.len(),
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..INFORMATION_AT).collect(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
