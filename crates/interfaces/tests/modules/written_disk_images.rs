use std::io::Write as _;

use debar_formats::APPLE_DISK_IMAGES;

use crate::apple_disk_image::{DiskImage, Holding, Partition, SECTOR, adc_run, apple_disk_image};
use crate::lzfse_stream::{BlockKind, lzfse_stream};
use crate::one_format_scans::{MARK, OneFormat, Scanned};
use crate::xz_files::{Check, compressed_xz_file};

const START_OF_AN_XFS_VOLUME: &[u8] = b"XFSB\0\0\x10\0";

const DISK_IMAGES: OneFormat = OneFormat {
    modules: &[&APPLE_DISK_IMAGES],
    for_any_kind: &[],
    typed_by: (0, &MARK),
};

pub fn scanned(file: &[u8]) -> Scanned {
    DISK_IMAGES.scanned(file)
}

pub fn scanned_forgetting(file: &[u8], the_part: usize) -> Scanned {
    DISK_IMAGES.scanned_forgetting(file, the_part)
}

pub fn text(name: usize, sectors: usize) -> Vec<u8> {
    let lines = (0u32..).flat_map(|line| format!("line {line} of partition {name}\n").into_bytes());
    START_OF_AN_XFS_VOLUME
        .iter()
        .copied()
        .chain(lines)
        .take(sectors * SECTOR)
        .collect()
}

pub fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

pub fn holding(name: usize, how: Holding, sectors: usize) -> Partition {
    let contents = text(name, sectors);
    let packed = match how {
        Holding::Zlib => zlib(&contents),
        Holding::Adc => adc_run(&contents),
        Holding::Lzfse => lzfse_stream(
            &contents,
            &[
                BlockKind::PackedWeights,
                BlockKind::Lzvn,
                BlockKind::PlainWeights,
                BlockKind::Stored,
            ],
            700,
        ),
        Holding::Lzma => compressed_xz_file(&contents, Check::Crc32).unwrap(),
        _ => contents,
    };
    Partition::named(&format!("partition {name}"))
        .followed_by(how, sectors, packed)
        .terminated()
}

pub fn whole(image: &DiskImage) -> Scanned {
    scanned(&written(image))
}

pub fn written(image: &DiskImage) -> Vec<u8> {
    let mut image = image.clone();
    image.before_the_first_run = MARK.to_vec();
    apple_disk_image(&image).bytes
}

pub fn with_its_list(image: &DiskImage, changed: impl Fn(&str) -> Vec<u8>) -> Vec<u8> {
    let mut image = image.clone();
    image.before_the_first_run = MARK.to_vec();
    let written = apple_disk_image(&image);
    let list = changed(std::str::from_utf8(&written.bytes[written.property_list.clone()]).unwrap());
    let mut trailer = written.bytes[written.property_list.end..].to_vec();
    trailer[224..232].copy_from_slice(&u64::try_from(list.len()).unwrap().to_be_bytes());
    [
        &written.bytes[..written.property_list.start],
        &list,
        &trailer,
    ]
    .concat()
}

pub fn sum_of(contents: &[u8]) -> u32 {
    let mut sum = flate2::Crc::new();
    sum.update(contents);
    sum.sum()
}
