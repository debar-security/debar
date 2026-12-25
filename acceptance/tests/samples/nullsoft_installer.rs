use acceptance::nullsoft_installers::{
    CHECKSUM, FIRST_HEADER_BYTES, MARK, Method, block, installer, solid_installer,
};

use super::{
    BEHIND_THE_END_OF_ANOTHER, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    numbers_after, texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "nullsoft_installer",
    samples: |marks| {
        vec![
            planted_installer(marks, "nsis", Method::Deflate),
            planted_solid_installer(marks, "nsis-solid-lzma", Method::USUAL_LZMA),
            planted_solid_installer(marks, "nsis-solid-bzip2", Method::Bzip2),
        ]
    },
    holding: |file| installer(&[b"the header", file], Method::Stored).unwrap(),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::Unread,
        unread_behind_another: Some(BEHIND_THE_END_OF_ANOTHER),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "cabinet",
                second: "nullsoft_installer",
                unread: None,
            },
            Pair {
                first: "help_file",
                second: "nullsoft_installer",
                unread: None,
            },
            Pair {
                first: "onenote",
                second: "nullsoft_installer",
                unread: None,
            },
            Pair {
                first: "tar",
                second: "nullsoft_installer",
                unread: None,
            },
            Pair {
                first: "xar_archive",
                second: "nullsoft_installer",
                unread: None,
            },
        ],
    },
};

const BYTES_THAT_STAY_LONGER_THAN_THE_FIRST_BYTES_TYPED: usize = 4_000;

const FLAGS_BYTES: usize = 4;
const LENGTH_WORD_BYTES: usize = 4;
const STREAM_START_BYTES: usize = 16;

pub fn planted_installer(marks: &Marks, name: &'static str, method: Method) -> Planted {
    let texts = files_starting_with_each_marker(marks);
    let files: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
    let file = installer(&files, method).unwrap();
    let mut at = FIRST_HEADER_BYTES;
    let lengths_at = FLAGS_BYTES + MARK.len();
    let mut structure = vec![0..FLAGS_BYTES, lengths_at..FIRST_HEADER_BYTES];
    for contents in &files {
        structure.push(at..at + LENGTH_WORD_BYTES + stream_start_bytes(method));
        at += block(contents, method).unwrap().len();
    }
    structure.push(at..file.len());
    planted(marks, name, file, structure)
}

pub fn planted_solid_installer(marks: &Marks, name: &'static str, method: Method) -> Planted {
    let texts = files_starting_with_each_marker(marks);
    let files: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
    let file = solid_installer(&files, method).unwrap();
    let lengths_at = FLAGS_BYTES + MARK.len();
    let stream_at = FIRST_HEADER_BYTES + stream_start_bytes(method);
    let end = file.len() - CHECKSUM.len();
    let mut structure = vec![0..FLAGS_BYTES, lengths_at..stream_at, end..file.len()];
    if method == Method::Stored {
        let mut at = FIRST_HEADER_BYTES;
        for contents in &files {
            structure.push(at..at + LENGTH_WORD_BYTES);
            at += LENGTH_WORD_BYTES + contents.len();
        }
    } else {
        structure.push(end - STREAM_START_BYTES..end);
    }
    planted(marks, name, file, structure)
}

fn files_starting_with_each_marker(marks: &Marks) -> Vec<Vec<u8>> {
    let mut files = texts_starting_with_each_marker(marks);
    let [.., last] = *marks;
    files.pop();
    files.push(numbers_after(
        last,
        BYTES_THAT_STAY_LONGER_THAN_THE_FIRST_BYTES_TYPED,
    ));
    files
}

fn stream_start_bytes(method: Method) -> usize {
    if method == Method::Stored {
        0
    } else {
        STREAM_START_BYTES
    }
}

fn planted(
    marks: &Marks,
    name: &'static str,
    file: Vec<u8>,
    structure: Vec<std::ops::Range<usize>>,
) -> Planted {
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
