use acceptance::xar_archive::{Members, Method};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "xar_archive",
    samples: |marks| vec![planted_xar_archive(marks)],
    holding: |file| {
        Members::holding(&[(Method::Stored, file)])
            .unwrap()
            .archive()
            .unwrap()
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "xar_archive",
            second: "autoit",
            unread: None,
        }],
    },
};

const XAR_MAGIC_BYTES: usize = 4;
const LZMA_HEADER_BYTES: usize = 13;
const MEMBER_BYTES: usize = 5_000;

pub fn members_of_every_method(marks: &Marks, bytes_of_each: usize) -> Members {
    let texts = marks.map(|marker| text_starting_with(marker, bytes_of_each));
    let members: Vec<(Method, &[u8])> = Method::ALL
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    Members::holding(&members).unwrap()
}

pub fn planted_xar_archive(marks: &Marks) -> Planted {
    let members = members_of_every_method(marks, MEMBER_BYTES);
    let file = members.archive().unwrap();
    let heap_at = file.len() - members.heap.len();
    let packed = |method: Method, marker| {
        let text = text_starting_with(marker, MEMBER_BYTES);
        method.packed(&text).unwrap().len()
    };
    let stored_ends_at = heap_at + MEMBER_BYTES;
    let lzma_at = stored_ends_at + packed(Method::Zlib, marks[1]);
    let lzma_ends_at = lzma_at + packed(Method::LzmaAlone, marks[2]);
    Planted {
        name: "xar".to_owned(),
        markers: marks.len(),
        structure: vec![
            XAR_MAGIC_BYTES..heap_at,
            stored_ends_at..lzma_at + LZMA_HEADER_BYTES,
            lzma_ends_at..file.len(),
        ],
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
