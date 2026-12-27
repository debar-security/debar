#[path = "../builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;

use std::ops::Range;

use iso_9660_image::{Contents, FIRST_DESCRIPTOR_AT, iso_9660_image};

use super::{BesideOthers, Format, Marks, Planted, WhatFollows, text_starting_with};

pub const FORMAT: Format = Format {
    name: "iso_9660",
    samples: |marks| vec![planted_iso_9660_image(marks)],
    holding: |file| {
        iso_9660_image(&Contents {
            primary: vec![iso_9660_image::Node::file("HELD;1", file)],
            ..Contents::default()
        })
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: None,
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const DISK_IMAGE_MARK_BYTES: usize = 6;
const BYTES_CHANGED_BESIDE_WHAT_IS_STORED: usize = 8;

pub fn planted_iso_9660_image(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = marks.map(|marker| text_starting_with(marker, 100));
    let file = iso_9660_image(&Contents {
        primary: vec![
            iso_9660_image::Node::file("ONE.TXT;1", &first),
            iso_9660_image::Node::directory(
                "INNER",
                vec![iso_9660_image::Node::file("TWO.TXT;1", &second)],
            ),
            iso_9660_image::Node::file("THREE.TXT;1", &third),
        ],
        joliet: vec![iso_9660_image::Node::file("only here.txt", &fourth)],
        boot_image: Some(fifth),
        ..Contents::default()
    });
    Planted {
        name: "iso-9660".to_owned(),
        markers: marks.len(),
        structure: structure_before(&first, &file),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

pub fn structure_before(first_file: &[u8], image: &[u8]) -> Vec<Range<usize>> {
    let first_file_at = image
        .windows(first_file.len())
        .position(|window| window == first_file)
        .unwrap();
    let near_something_stored = |at: usize| {
        image[at.saturating_sub(BYTES_CHANGED_BESIDE_WHAT_IS_STORED)
            ..image.len().min(at + BYTES_CHANGED_BESIDE_WHAT_IS_STORED)]
            .iter()
            .any(|byte| *byte != 0)
    };
    let mark = FIRST_DESCRIPTOR_AT..FIRST_DESCRIPTOR_AT + DISK_IMAGE_MARK_BYTES;
    (FIRST_DESCRIPTOR_AT..first_file_at)
        .filter(|at| !mark.contains(at) && near_something_stored(*at))
        .map(|at| at..at + 1)
        .collect()
}
