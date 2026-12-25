use std::io::Write as _;

use crate::apple_disk_image::{DiskImage, Holding, Partition, SECTOR, adc_run, apple_disk_image};
use crate::disk_image_scans::{MARK, Scanned, scanned};
use crate::lzfse_stream::{BlockKind, lzfse_stream};
use crate::xz_files::{Check, compressed_xz_file};

const ENTRY_OF_A_GUID_PARTITION_TABLE: usize = 128;
pub const KIND_OF_AN_HFS_PLUS_PARTITION: &[u8; 16] =
    b"\x00SFH\x00\x00\xaa\x11\xaa\x11\x00\x30\x65\x43\xec\xac";
const SECTORS_OF_A_PARTITION: std::ops::Range<usize> = 32..48;

pub fn text(name: usize, sectors: usize) -> Vec<u8> {
    let mut entries = (0u32..)
        .flat_map(|line| format!("line {line} of partition {name}\n").into_bytes())
        .take(sectors * SECTOR)
        .collect::<Vec<u8>>();
    for entry in entries.chunks_mut(ENTRY_OF_A_GUID_PARTITION_TABLE) {
        entry[..KIND_OF_AN_HFS_PLUS_PARTITION.len()].copy_from_slice(KIND_OF_AN_HFS_PLUS_PARTITION);
        entry[SECTORS_OF_A_PARTITION].fill(0);
    }
    entries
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
