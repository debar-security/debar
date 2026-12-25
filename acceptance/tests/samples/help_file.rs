use acceptance::help_file::{CONTENT, HelpFile};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "help_file",
    samples: |marks| vec![planted_help_file(marks, b"what no entry lists")],
    holding: |file| {
        HelpFile::of(&[("/held.htm", file)])
            .written()
            .unwrap()
            .bytes
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "help_file",
            second: "autoit",
            unread: None,
        }],
    },
};

const HELP_FILE_MAGIC_BYTES: usize = 4;
const HELP_FILE_CHUNK_BYTES: usize = 512;

pub fn planted_help_file(marks: &Marks, in_the_unlisted_stretch: &[u8]) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let mut help = HelpFile::of(&[
        ("/one.htm", &text_starting_with(first, 200)),
        ("/two.htm", &text_starting_with(second, 70_000)),
    ])
    .with_unlisted_compressed(&text_starting_with(in_the_unlisted_stretch, 900))
    .with_compressed("/three.htm", &text_starting_with(third, 400))
    .with_compressed("/four.htm", &text_starting_with(fourth, 300))
    .with_stored("/#five", &text_starting_with(fifth, 60));
    help.chunk_bytes = HELP_FILE_CHUNK_BYTES;
    let written = help.written().unwrap();
    let structure = std::iter::once(HELP_FILE_MAGIC_BYTES..written.structure.end)
        .chain(
            written
                .system_files
                .into_iter()
                .filter(|(name, _)| *name != CONTENT)
                .map(|(_, at)| at),
        )
        .collect();
    Planted {
        name: "help-file".to_owned(),
        markers: marks.len(),
        file: written.bytes,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
