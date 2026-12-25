use std::io::Write;

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, TRAILER_BYTES, adc_run, apple_disk_image,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::partition_tables::{AppleRange, apple_disk, write_at};
use acceptance::xz_files::{Check, compressed_xz_file};

use super::{BesideOthers, Format, Marks, Planted, WhatFollows, text_starting_with};

pub const FORMAT: Format = Format {
    name: "apple_disk_image",
    samples: |marks| vec![planted_disk_image(marks)],
    holding: |file| {
        let mut sectors = file.to_vec();
        sectors.resize(file.len().next_multiple_of(SECTOR), 0);
        let count = sectors.len() / SECTOR;
        apple_disk_image(&DiskImage::of(vec![
            Partition::named("held")
                .followed_by(Holding::Stored, count, sectors)
                .terminated(),
        ]))
        .bytes
    },
    holds_multiples_of: SECTOR,
    names_what_it_holds: true,
    beside_others: BesideOthers {
        what_follows: WhatFollows::Unread,
        unread_behind_another: None,
        read_only_at_the_end: Some(
            "docs/not-scanned/not-yet/apple-disk-images-that-are-encrypted-sparse-not-whole-or-not-known-as-one.md",
        ),
        pairs: &[],
    },
};

const DMG_MAGIC_BYTES: usize = 4;

pub fn planted_disk_image(marks: &Marks) -> Planted {
    const SECTORS: usize = 2;
    const SECTORS_OF_A_PARTITION: u32 = 3;
    const SECTORS_OF_THE_MAP: usize = 6;
    const BLOCKS_IN_AN_ENTRY_AT: usize = 12;
    let [first, second, third, fourth, fifth] =
        marks.map(|marker| text_starting_with(marker, SECTORS * SECTOR));
    let holding = |name, holding, packed| {
        Partition::named(name)
            .followed_by(holding, SECTORS, packed)
            .followed_by(Holding::Ignored, 1, Vec::new())
            .terminated()
    };
    let listed = [7, 10, 13, 16, 19].map(|first| AppleRange {
        name: b"held",
        holds: b"Apple_Free",
        first,
        blocks: SECTORS_OF_A_PARTITION,
    });
    let mut start = apple_disk(512, 1 + SECTORS_OF_THE_MAP, &listed, &[]);
    write_at(
        &mut start,
        SECTOR + BLOCKS_IN_AN_ENTRY_AT,
        &1u32.to_be_bytes(),
    );
    let start_in_sectors = start.chunks(SECTOR).map(|sector| {
        Partition::named("map")
            .followed_by(Holding::Zlib, 1, zlib(sector))
            .terminated()
    });
    let held = [
        holding("stored", Holding::Stored, first),
        holding("zlib", Holding::Zlib, zlib(&second)),
        holding("adc", Holding::Adc, adc_run(&third)),
        holding("bzip2", Holding::Bzip2, bzip2_file(&fourth)),
        holding(
            "lzma",
            Holding::Lzma,
            compressed_xz_file(&fifth, Check::Crc32).unwrap(),
        ),
    ];
    let written = apple_disk_image(&DiskImage::of(start_in_sectors.chain(held).collect()));
    let end = written.bytes.len();
    Planted {
        name: "dmg".to_owned(),
        markers: marks.len(),
        structure: vec![
            written.property_list.clone(),
            end - TRAILER_BYTES + DMG_MAGIC_BYTES..end,
        ],
        file: written.bytes,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}
