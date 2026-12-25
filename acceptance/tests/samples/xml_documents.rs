use std::ops::Range;

use acceptance::xml_document::{Language, base64_lines, stored_deflate};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "xml_documents",
    samples: |marks| {
        vec![
            planted_word_document(marks),
            planted_hwpml_document_behind_a_byte_order_mark(marks),
        ]
    },
    holding: |file| Language::Word.document_holding(&[file]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

pub const XDP: Format = Format {
    name: "xdp",
    samples: |marks| vec![planted_package(marks)],
    holding: |file| Language::Package.document_holding(&[file]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "apple_disk_image",
                second: "xdp",
                unread: None,
            },
            Pair {
                first: "cabinet",
                second: "xdp",
                unread: None,
            },
            Pair {
                first: "help_file",
                second: "xdp",
                unread: None,
            },
            Pair {
                first: "onenote",
                second: "xdp",
                unread: None,
            },
            Pair {
                first: "tar",
                second: "xdp",
                unread: None,
            },
            Pair {
                first: "xar_archive",
                second: "xdp",
                unread: None,
            },
        ],
    },
};

const EMBEDDED_FILE_BYTES: usize = 100;
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

fn planted_xml_document(
    marks: &Marks,
    name: &'static str,
    language: Language,
    parts: [&str; 5],
) -> Planted {
    let texts = marks.map(|marker| text_starting_with(marker, EMBEDDED_FILE_BYTES));
    let mut file = Vec::new();
    let mut structure = Vec::new();
    let body = parts
        .iter()
        .zip(&texts)
        .map(|(part, text)| {
            part.replace("CODED", &base64_lines(text))
                .replace("PACKED", &base64_lines(&stored_deflate(text)))
                .replace("PLAIN", std::str::from_utf8(text).unwrap())
        })
        .collect::<String>();
    let document = language.document(&body);
    let mark_ends_at = document
        .windows(language.mark().len())
        .position(|window| window == language.mark().as_bytes())
        .unwrap()
        + language.mark().len();
    file.extend_from_slice(&document);
    let mut from = mark_ends_at;
    for (part, text) in parts.iter().zip(&texts) {
        let coded = [
            base64_lines(text),
            base64_lines(&stored_deflate(text)),
            std::str::from_utf8(text).unwrap().to_owned(),
        ]
        .into_iter()
        .zip(["CODED", "PACKED", "PLAIN"])
        .find_map(|(coded, stands_for)| part.contains(stands_for).then_some(coded))
        .unwrap();
        let at = from
            + file[from..]
                .windows(coded.len())
                .position(|window| window == coded.as_bytes())
                .unwrap();
        structure.push(from..at);
        from = at + coded.len();
    }
    structure.push(from..file.len());
    Planted {
        name: name.to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn planted_word_document(marks: &Marks) -> Planted {
    let picture = "<w:pict><w:binData w:name=\"wordml://1.jpg\">CODED</w:binData></w:pict>";
    planted_xml_document(
        marks,
        "word-2003-xml",
        Language::Word,
        [
            picture,
            "<w:styles><w:binData>CODED</w:binData></w:styles>",
            "<w:p a=\"1\"><w:t>words &amp; more</w:t></w:p><w:binData>CODED</w:binData>",
            "<!-- a comment --><w:binData>CODED</w:binData>",
            picture,
        ],
    )
}

pub fn planted_hwpml_document(marks: &Marks) -> Planted {
    planted_xml_document(
        marks,
        "hwpml",
        Language::Hangul,
        [
            "<BINDATA Encoding=\"Base64\">CODED</BINDATA>",
            "<BINDATA Compress=\"true\" Encoding=\"Base64\">PACKED</BINDATA>",
            "<BODY><BINDATA Encoding=\"Base64\">CODED</BINDATA></BODY>",
            "<SCRIPTHEADER>PLAIN</SCRIPTHEADER>",
            "<BINDATA Encoding=\"Base64\" Compress=\"true\">PACKED</BINDATA>",
        ],
    )
}

fn planted_hwpml_document_behind_a_byte_order_mark(marks: &Marks) -> Planted {
    let document = planted_hwpml_document(marks);
    let behind_the_mark = |range: &Range<usize>| {
        range.start + BYTE_ORDER_MARK.len()..range.end + BYTE_ORDER_MARK.len()
    };
    Planted {
        name: "hwpml-behind-a-byte-order-mark".to_owned(),
        file: [BYTE_ORDER_MARK, &document.file].concat(),
        structure: document.structure.iter().map(behind_the_mark).collect(),
        ..document
    }
}

pub fn planted_package(marks: &Marks) -> Planted {
    let chunk = "<pdf><document><chunk>CODED</chunk></document></pdf>";
    planted_xml_document(
        marks,
        "xdp",
        Language::Package,
        [
            chunk,
            chunk,
            "<document><chunk>CODED</chunk></document>",
            chunk,
            chunk,
        ],
    )
}
