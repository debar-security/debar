use acceptance::uuencoded_text::uuencoded;

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "uuencoded_files",
    samples: |marks| vec![planted_uuencoded_file(marks)],
    holding: |file| uuencoded("file", file),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "cabinet",
                second: "uuencoded_files",
                unread: None,
            },
            Pair {
                first: "help_file",
                second: "uuencoded_files",
                unread: None,
            },
            Pair {
                first: "onenote",
                second: "uuencoded_files",
                unread: None,
            },
            Pair {
                first: "tar",
                second: "uuencoded_files",
                unread: None,
            },
            Pair {
                first: "xar_archive",
                second: "uuencoded_files",
                unread: None,
            },
            Pair {
                first: "uuencoded_files",
                second: "udf",
                unread: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
            },
        ],
    },
};

const BEFORE_THE_NAME: usize = "begin 644 ".len();
const NAME: &str = "file";
const LINES_AT_THE_END: &str = "`\nend\n";

pub fn planted_uuencoded_file(marks: &Marks) -> Planted {
    let mut file = Vec::new();
    let mut structure = Vec::new();
    for text in texts_starting_with_each_marker(marks) {
        let block = uuencoded(NAME, &text);
        let name = BEFORE_THE_NAME..BEFORE_THE_NAME + NAME.len();
        let ends = block.len() - LINES_AT_THE_END.len()..block.len();
        let line_starts = (name.end + 1..ends.start)
            .filter(|at| block[at - 1] == b'\n')
            .map(|at| at..at + 1);
        structure.extend(
            [name, ends]
                .into_iter()
                .chain(line_starts)
                .map(|part| file.len() + part.start..file.len() + part.end),
        );
        file.extend(block);
    }
    Planted {
        name: "uuencoded".to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
