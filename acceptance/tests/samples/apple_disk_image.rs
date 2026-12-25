use std::io::Write;

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, TRAILER_BYTES, adc_run, apple_disk_image,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::xz_files::{Check, compressed_xz_file};

use super::{BesideOthers, Format, Marks, Planted, text_starting_with};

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
    beside_others: BesideOthers {
        names_what_follows: false,
        unread_behind_another: None,
        read_only_at_the_end: Some(
            "docs/not-scanned/not-yet/apple-disk-images-that-are-encrypted-sparse-not-whole-or-not-known-as-one.md",
        ),
        pairs: &[],
    },
};

const DMG_MAGIC_BYTES: usize = 4;

pub fn planted_disk_image(marks: &Marks) -> Planted {
    const SECTORS: usize = 3;
    let [first, second, third, fourth, fifth] =
        marks.map(|marker| text_starting_with(marker, SECTORS * SECTOR));
    let holding = |name, holding, packed| {
        Partition::named(name)
            .followed_by(holding, SECTORS, packed)
            .followed_by(Holding::Ignored, 1, Vec::new())
            .terminated()
    };
    let written = apple_disk_image(&DiskImage::of(vec![
        holding("stored", Holding::Stored, first),
        holding("zlib", Holding::Zlib, zlib(&second)),
        holding("adc", Holding::Adc, adc_run(&third)),
        holding("bzip2", Holding::Bzip2, bzip2_file(&fourth)),
        holding(
            "lzma",
            Holding::Lzma,
            compressed_xz_file(&fifth, Check::Crc32).unwrap(),
        ),
    ]));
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
