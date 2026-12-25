use std::ops::Range;

use acceptance::zip_archive::{Member as ZipMember, zip_archive};

use super::{BesideOthers, Format, Marks, Planted, text_starting_with};

pub const FORMAT: Format = Format {
    name: "zip",
    samples: |marks| vec![planted_zip_archive(marks, b"")],
    holding: Some(|file| zip_archive(&[ZipMember::stored("held", file)])),
    beside_others: BesideOthers {
        names_what_follows: false,
        unread_behind: &[],
        unread_before_other_bytes: None,
    },
};

const ZIP_MAGIC_BYTES: usize = 4;

pub fn planted_zip_archive(marks: &Marks, inside: &[u8]) -> Planted {
    let members: Vec<ZipMember> = marks
        .iter()
        .zip([200, 900, 70, 5_000, 400])
        .enumerate()
        .map(|(number, (marker, length))| {
            let text = text_starting_with(marker, length);
            let name = format!("{number}.txt");
            if number == 1 {
                ZipMember::stored(&name, &text)
            } else {
                ZipMember::deflated(&name, &text)
            }
        })
        .collect();
    let archive = zip_archive(&members);
    let start = inside.len();
    let starts_with = |mark: &'static [u8], length: usize| {
        archive
            .windows(mark.len())
            .enumerate()
            .filter(move |(_, window)| *window == mark)
            .map(move |(at, _)| start + at..start + at + length)
    };
    let mut structure: Vec<Range<usize>> = starts_with(b"PK\x03\x04", 35)
        .chain(starts_with(b"PK\x01\x02", 51))
        .chain(starts_with(b"PK\x05\x06", 22))
        .collect();
    if inside.is_empty() {
        structure[0].start = ZIP_MAGIC_BYTES;
    }
    Planted {
        name: if inside.is_empty() {
            "zip".to_owned()
        } else {
            "zip-in-a-file".to_owned()
        },
        markers: marks.len(),
        resealed: |_| {},
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        structure,
        file: [inside, &archive, inside].concat(),
    }
}
