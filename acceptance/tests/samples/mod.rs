pub mod alz;
pub mod apple_disk_image;
pub mod arj;
pub mod autoit;
pub mod binhex;
pub mod cabinet;
pub mod cpio;
pub mod cryptff;
pub mod egg;
pub mod hangul;
pub mod hangul3_documents;
pub mod help_file;
pub mod install_shield;
pub mod iso_9660;
pub mod lha;
pub mod nullsoft_installer;
pub mod ole2;
pub mod onenote;
pub mod rar;
pub mod seven_zip;
pub mod symbian;
pub mod szdd;
pub mod tar;
pub mod tnef;
pub mod udf;
pub mod uuencoded_files;
pub mod xar_archive;
pub mod xml_documents;
pub mod zip;

use std::ops::Range;

pub type Marks = [&'static [u8]; 5];

pub const BEHIND_OTHER_BYTES_AFTER_AN_END: &str =
    "docs/not-scanned/not-planned/files-of-most-formats-behind-other-bytes-after-an-end.md";

pub const FORMATS: &[&Format] = &[
    &alz::FORMAT,
    &apple_disk_image::FORMAT,
    &arj::FORMAT,
    &autoit::FORMAT,
    &binhex::FORMAT,
    &cabinet::FORMAT,
    &cpio::FORMAT,
    &cryptff::FORMAT,
    &egg::FORMAT,
    &hangul::FORMAT,
    &hangul3_documents::FORMAT,
    &help_file::FORMAT,
    &install_shield::FORMAT,
    &iso_9660::FORMAT,
    &lha::FORMAT,
    &nullsoft_installer::FORMAT,
    &ole2::FORMAT,
    &onenote::FORMAT,
    &rar::FORMAT,
    &rar::RAR14,
    &seven_zip::FORMAT,
    &symbian::FORMAT,
    &szdd::FORMAT,
    &tar::FORMAT,
    &tnef::FORMAT,
    &udf::FORMAT,
    &uuencoded_files::FORMAT,
    &xar_archive::FORMAT,
    &xml_documents::FORMAT,
    &xml_documents::XDP,
    &zip::FORMAT,
];

pub type Holding = fn(&[u8]) -> Vec<u8>;

pub struct Format {
    pub name: &'static str,
    pub samples: fn(&Marks) -> Vec<Planted>,
    pub holding: Holding,
    pub holds_multiples_of: usize,
    pub names_what_it_holds: bool,
    pub beside_others: BesideOthers,
}

pub struct BesideOthers {
    pub what_follows: WhatFollows,
    pub unread_behind_another: Option<&'static str>,
    pub read_only_at_the_end: Option<&'static str>,
    pub pairs: &'static [Pair],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WhatFollows {
    Unread,
    ReadWhereItStarts,
    ReadOrNamed,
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

pub fn named_in_a_sample_alone(sample: &str) -> &'static [&'static str] {
    match sample {
        ole2::UNDER_THE_DEFAULT_PASSWORD => &["encrypted-document"],
        "cryptff" => &[cryptff::NAMED],
        "uuencoded" => &[uuencoded_files::NAMED],
        _ => &[],
    }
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

pub fn texts_starting_with_each_marker(marks: &Marks) -> Vec<Vec<u8>> {
    marks
        .iter()
        .zip([200, 900, 70, 300, 400])
        .map(|(marker, length)| text_starting_with(marker, length))
        .collect()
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
