#[path = "../builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;

pub use autoit_script::Version;
use autoit_script::{
    BEFORE_THE_SCRIPT, EQUALS, Member, PLAIN_SCRIPT, TOKENISED_SCRIPT, autoit_archive, quoted,
    script, variable,
};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "autoit",
    samples: |marks| vec![planted_autoit_script(marks, Version::Ea06)],
    holding: |file| {
        let line = script(&[vec![variable("LINE"), EQUALS, quoted("text")]]);
        autoit_archive(
            Version::Ea06,
            &[
                Member::stored("FILE", file),
                Member::stored(BEFORE_THE_SCRIPT, b"no command line"),
                Member::packed(Version::Ea06, TOKENISED_SCRIPT, &line),
            ],
        )
        .bytes
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "autoit",
                second: "autoit",
                unread: None,
            },
            Pair {
                first: "cabinet",
                second: "autoit",
                unread: None,
            },
            Pair {
                first: "help_file",
                second: "autoit",
                unread: None,
            },
            Pair {
                first: "onenote",
                second: "autoit",
                unread: None,
            },
            Pair {
                first: "tar",
                second: "autoit",
                unread: None,
            },
            Pair {
                first: "xar_archive",
                second: "autoit",
                unread: None,
            },
        ],
    },
};

const AUTOIT_MARK_BYTES: usize = 24;

pub fn planted_autoit_script(marks: &Marks, version: Version) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let packed =
        |kind, marker, length| Member::packed(version, kind, &text_starting_with(marker, length));
    let script = match version {
        Version::Ea05 => packed(PLAIN_SCRIPT, third, 600),
        Version::Ea06 => Member::packed(
            version,
            TOKENISED_SCRIPT,
            &script(&[vec![
                variable("LINE"),
                EQUALS,
                quoted(&String::from_utf8(text_starting_with(third, 300)).unwrap()),
            ]]),
        ),
    };
    let written = autoit_archive(
        version,
        &[
            packed("FILE", first, 200),
            Member::stored("FILE", &text_starting_with(second, 60)),
            Member::stored(BEFORE_THE_SCRIPT, b"no command line"),
            script,
            Member::stored("FILE", &text_starting_with(fourth, 300)),
            packed("FILE", fifth, 900),
        ],
    );
    let headers = written
        .members
        .iter()
        .zip(&written.data)
        .map(|(member, data)| member.start..data.start);
    let bytes_of_file = match version {
        Version::Ea05 => 4,
        Version::Ea06 => 8,
    };
    let fields = [0, 4]
        .into_iter()
        .flat_map(|index| {
            let (starts_at, data_at) = (written.members[index].start, written.data[index].start);
            let name_length_at = starts_at + 8 + bytes_of_file;
            [
                starts_at..starts_at + 8,
                name_length_at..name_length_at + 4,
                data_at - 29..data_at - 20,
            ]
        })
        .collect();
    Planted {
        name: match version {
            Version::Ea05 => "autoit-ea05".to_owned(),
            Version::Ea06 => "autoit-ea06".to_owned(),
        },
        markers: marks.len(),
        structure: std::iter::once(AUTOIT_MARK_BYTES..written.members[0].start)
            .chain(headers)
            .chain(written.data.clone())
            .collect(),
        fields_at_every_value: fields,
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
        file: written.bytes,
    }
}
