pub mod apple_disk_image;
pub mod arj;
pub mod autoit;
pub mod hangul;
pub mod hangul3_documents;
pub mod lha;
pub mod ole2;
pub mod rar;
pub mod seven_zip;
pub mod szdd;
pub mod tnef;
pub mod zip;

use std::ops::Range;

pub type Marks = [&'static [u8]; 5];

pub const BEHIND_THE_END_OF_ANOTHER: &str =
    "docs/not-scanned/not-yet/files-of-most-formats-behind-the-end-of-another.md";

pub const FORMATS: &[&Format] = &[
    &apple_disk_image::FORMAT,
    &arj::FORMAT,
    &autoit::FORMAT,
    &hangul::FORMAT,
    &hangul3_documents::FORMAT,
    &lha::FORMAT,
    &ole2::FORMAT,
    &rar::FORMAT,
    &rar::RAR14,
    &seven_zip::FORMAT,
    &szdd::FORMAT,
    &tnef::FORMAT,
    &zip::FORMAT,
];

pub type Holding = fn(&[u8]) -> Vec<u8>;

pub struct Format {
    pub name: &'static str,
    pub samples: fn(&Marks) -> Vec<Planted>,
    pub holding: Holding,
    pub holds_multiples_of: usize,
    pub beside_others: BesideOthers,
}

pub struct BesideOthers {
    pub names_what_follows: bool,
    pub unread_behind_another: Option<&'static str>,
    pub read_only_at_the_end: Option<&'static str>,
    pub pairs: &'static [Pair],
}

#[derive(Debug)]
pub struct Pair {
    pub first: &'static str,
    pub second: &'static str,
    pub unread: Option<&'static str>,
}

pub struct Planted {
    pub name: String,
    pub markers: usize,
    pub file: Vec<u8>,
    pub structure: Vec<Range<usize>>,
    pub fields_at_every_value: Vec<Range<usize>>,
    pub where_bytes_come_and_go: Vec<Range<usize>>,
    pub resealed: fn(&mut [u8]),
}

pub fn text_starting_with(marker: &[u8], length: usize) -> Vec<u8> {
    let mut text = marker.to_vec();
    let mut line = 0u32;
    while text.len() < length {
        text.extend_from_slice(format!(" line {line} of a part").as_bytes());
        line += 1;
    }
    text.truncate(length);
    text
}

pub fn numbers_after(marker: &[u8], length: usize) -> Vec<u8> {
    let mut number = 1u32;
    let mut numbers = marker.to_vec();
    while numbers.len() < length {
        number = number.wrapping_mul(0x9e37_79b1).rotate_left(7);
        numbers.extend_from_slice(format!("{number} ").as_bytes());
    }
    numbers
}

pub fn position_of(wanted: &[u8], file: &[u8]) -> usize {
    file.windows(wanted.len())
        .position(|window| window == wanted)
        .unwrap()
}
