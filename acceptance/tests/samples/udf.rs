#[path = "../builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

use udf_image::{DELETED, UdfFile, UdfNode, Volume, udf_image};

use super::iso_9660::structure_before;
use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "udf",
    samples: |marks| vec![planted_udf_image(marks)],
    holding: |file| udf_image(Volume::default(), &[UdfNode::file("held", file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const UDF_SECTOR_BYTES: usize = 512;

pub fn planted_udf_image(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = marks.map(|marker| text_starting_with(marker, 100));
    let file = udf_image(
        Volume {
            sector_bytes: UDF_SECTOR_BYTES,
            reserve_sequence: false,
            ..Volume::default()
        },
        &[
            UdfNode::file("one", &first),
            UdfNode::directory("inner", vec![UdfNode::file("two", &second)]),
            UdfNode::file("three", &third),
            UdfNode::File(UdfFile {
                characteristics: DELETED,
                ..UdfFile::new("four", &fourth)
            }),
            UdfNode::file("five", &fifth),
        ],
    );
    Planted {
        name: "udf".to_owned(),
        markers: marks.len(),
        structure: structure_before(&first, &file),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
