#[path = "../builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "../builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "../builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "../builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "../builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "../builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "../builders/rar_of_each_version.rs"]
#[allow(dead_code)]
mod rar_of_each_version;

use std::ops::Range;

use acceptance::seven_zip_archive::crc32;
use rar_archive::Format as RarFormat;
pub use rar_of_each_version::PackedBy;
use rar14_archive::{Archive14, Entry14};

use super::{
    BEHIND_THE_END_OF_ANOTHER, BesideOthers, Format, Marks, Pair, Planted, text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "rar",
    samples: |marks| {
        PackedBy::ALL
            .map(|packed_by| planted_rar_archive(marks, packed_by))
            .into()
    },
    holding: |file| PackedBy::Rar5Stored.archive(&[file]).bytes(),
    holds_multiples_of: 1,
    beside_others: BesideOthers {
        names_what_follows: false,
        unread_behind_another: None,
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "rar",
            second: "rar",
            unread: Some("docs/not-scanned/not-yet/what-follows-a-rar-archives-end-block.md"),
        }],
    },
};

pub const RAR14: Format = Format {
    name: "rar14",
    samples: |marks| vec![planted_rar14_archive(marks)],
    holding: |file| Archive14::new(&[Entry14::stored("held", file)]).bytes(),
    holds_multiples_of: 1,
    beside_others: BesideOthers {
        names_what_follows: true,
        unread_behind_another: Some(BEHIND_THE_END_OF_ANOTHER),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

const RAR4_MARKER_BYTES: usize = 7;
const RAR5_MARKER_BYTES: usize = 8;
const RAR_SIGNATURE_BYTES: usize = 4;

fn texts_starting_with_each_marker(marks: &Marks) -> Vec<Vec<u8>> {
    marks
        .iter()
        .zip([200, 900, 70, 300, 400])
        .map(|(marker, length)| text_starting_with(marker, length))
        .collect()
}

pub fn planted_rar_archive(marks: &Marks, packed_by: PackedBy) -> Planted {
    let texts = texts_starting_with_each_marker(marks);
    let texts: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
    let archive = packed_by.archive(&texts);
    let file = archive.bytes();
    let (first_block, resealed): (usize, fn(&mut [u8])) = match packed_by.format() {
        RarFormat::Rar4 => (RAR4_MARKER_BYTES, rar4_headers_resealed),
        RarFormat::Rar5 => (RAR5_MARKER_BYTES, rar5_headers_resealed),
    };
    let block_of = match packed_by.format() {
        RarFormat::Rar4 => rar4_block,
        RarFormat::Rar5 => rar5_block,
    };
    let mut structure = std::iter::once(RAR_SIGNATURE_BYTES..first_block).collect::<Vec<_>>();
    let mut at = first_block;
    while let Some((header, next)) = block_of(&file, at) {
        structure.push(header);
        at = next;
    }
    assert_eq!(at, file.len());
    Planted {
        name: format!("{packed_by:?}"),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed,
    }
}

pub fn planted_rar14_archive(marks: &Marks) -> Planted {
    const PREFIX: &[u8] = b"Rar!\0\0\0";
    const MAIN_HEADER: usize = 7;
    const FILE_HEADER: usize = 21;
    const NAME: &str = "one";
    let mut structure =
        std::iter::once(PREFIX.len()..PREFIX.len() + MAIN_HEADER).collect::<Vec<_>>();
    let mut at = PREFIX.len() + MAIN_HEADER;
    let mut entries = Vec::new();
    for (number, contents) in texts_starting_with_each_marker(marks).iter().enumerate() {
        let packed = if number % 2 == 0 {
            contents.clone()
        } else {
            rar15_compression::Writer::new().entry(&rar15_compression::literals(contents))
        };
        let header = at..at + FILE_HEADER + NAME.len();
        at = header.end + packed.len();
        structure.push(header);
        let entry = Entry14::stored(NAME, contents);
        entries.push(if number % 2 == 0 {
            entry
        } else {
            entry.packed_as(packed)
        });
    }
    let file = Archive14::new(&entries).behind(PREFIX).bytes();
    assert_eq!(at, file.len());
    Planted {
        name: "rar14".to_owned(),
        markers: marks.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn rar4_block(file: &[u8], at: usize) -> Option<(Range<usize>, usize)> {
    const DATA_FOLLOWS: u16 = 0x8000;
    let base = file.get(at..at + 7)?;
    let size = usize::from(u16::from_le_bytes([base[5], base[6]]));
    if size < base.len() {
        return None;
    }
    let data = if u16::from_le_bytes([base[3], base[4]]) & DATA_FOLLOWS == 0 {
        0
    } else {
        let field = file.get(at + 7..at + 11)?;
        usize::try_from(u32::from_le_bytes(field.try_into().unwrap())).unwrap()
    };
    let header = at..at + size;
    file.get(header.clone())?;
    let next = header.end + data;
    Some((header, next))
}

fn vint(file: &[u8], at: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..56).step_by(7) {
        let byte = *file.get(*at)?;
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn rar5_block(file: &[u8], start: usize) -> Option<(Range<usize>, usize)> {
    const HAS_EXTRA: usize = 1;
    const HAS_DATA: usize = 2;
    let mut at = start + 4;
    let size = vint(file, &mut at)?;
    let end = at + size;
    let _kind = vint(file, &mut at)?;
    let flags = vint(file, &mut at)?;
    if flags & HAS_EXTRA != 0 {
        vint(file, &mut at)?;
    }
    let data = if flags & HAS_DATA == 0 {
        0
    } else {
        vint(file, &mut at)?
    };
    file.get(start..end)?;
    Some((start..end, end + data))
}

fn rar4_headers_resealed(file: &mut [u8]) {
    let mut at = RAR4_MARKER_BYTES;
    while let Some((header, next)) = rar4_block(file, at) {
        let check = crc32(&file[header.start + 2..header.end]).to_le_bytes();
        file[header.start..header.start + 2].copy_from_slice(&check[..2]);
        at = next;
    }
}

fn rar5_headers_resealed(file: &mut [u8]) {
    let mut at = RAR5_MARKER_BYTES;
    while let Some((header, next)) = rar5_block(file, at) {
        let check = crc32(&file[header.start + 4..header.end]).to_le_bytes();
        file[header.start..header.start + 4].copy_from_slice(&check);
        at = next;
    }
}
