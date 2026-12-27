use acceptance::encoded_script::{END, MARK, encoded_script};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Pair, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "encoded_scripts",
    samples: |marks| vec![planted_encoded_script(marks)],
    holding: encoded_script,
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[
            Pair {
                first: "apple_disk_image",
                second: "encoded_scripts",
                unread: None,
            },
            Pair {
                first: "cabinet",
                second: "encoded_scripts",
                unread: None,
            },
            Pair {
                first: "encoded_scripts",
                second: "encoded_scripts",
                unread: None,
            },
            Pair {
                first: "help_file",
                second: "encoded_scripts",
                unread: None,
            },
            Pair {
                first: "onenote",
                second: "encoded_scripts",
                unread: None,
            },
            Pair {
                first: "tar",
                second: "encoded_scripts",
                unread: None,
            },
            Pair {
                first: "xar_archive",
                second: "encoded_scripts",
                unread: None,
            },
        ],
    },
};

const LENGTH_BYTES: usize = 8;

pub fn planted_encoded_script(marks: &Marks) -> Planted {
    let mut file = Vec::new();
    let mut structure = Vec::new();
    for marker in marks {
        let block = encoded_script(&text_starting_with(marker, 120));
        let start = file.len();
        let end = start + block.len();
        structure.push(start + MARK.len()..start + MARK.len() + LENGTH_BYTES);
        structure.push(end - END.len()..end);
        file.extend_from_slice(&block);
        file.extend_from_slice(b"\r\n");
    }
    Planted {
        name: "encoded_scripts".to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
