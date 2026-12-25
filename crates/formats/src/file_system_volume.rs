use debar_platform::input::{InputError, ObjectBytes};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::hfs_plus::Volume;
use crate::module::ObjectWindow;
use crate::object::Object;

const BOOT_SECTOR_BYTES: usize = 512;
const BOOT_SIGNATURE_AT: usize = 510;
const BOOT_SIGNATURE: &[u8] = &[0x55, 0xaa];
const APFS_MARK_AT: usize = 32;
const APFS_BLOCK_SIZE_AT: usize = 36;
const APFS_BLOCK_SIZES: std::ops::RangeInclusive<u32> = 4096..=65536;
const HFS_PLUS_HEADER_AT: u64 = 1024;
const SMALLEST_HFS_PLUS_BLOCK: u32 = 512;
const HFS_BITMAP_STARTS_AT: usize = 14;
const HFS_BITMAP_START: &[u8] = &[0, 3];
const HFS_NAME_AT: usize = 36;
const LENGTHS_OF_AN_HFS_NAME: std::ops::RangeInclusive<u8> = 1..=27;
const HFS_BLOCK_SIZE_AT: usize = 20;
const HFS_FIRST_BLOCK_AT: usize = 28;
const HFS_SECTOR_BYTES: u64 = 512;
const WRAPPED_MARK_AT: usize = 124;
const WRAPPED_START_AT: usize = 126;
const WRAPPED_BLOCKS_AT: usize = 128;
const WRAPPER_HEADER_BYTES: usize = 130;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSystemVolume {
    HfsPlus,
    Hfs,
    Apfs,
    ExFat,
    Ntfs,
    Fat,
}

const BOOT_SECTOR_MARKS: [(usize, &[u8], FileSystemVolume); 6] = [
    (3, b"EXFAT   ", FileSystemVolume::ExFat),
    (3, b"NTFS    ", FileSystemVolume::Ntfs),
    (54, b"FAT12   ", FileSystemVolume::Fat),
    (54, b"FAT16   ", FileSystemVolume::Fat),
    (54, b"FAT     ", FileSystemVolume::Fat),
    (82, b"FAT32   ", FileSystemVolume::Fat),
];

pub fn file_system_volume(object: &Object<'_>) -> Result<Option<FileSystemVolume>, InputError> {
    let mut start = [0u8; BOOT_SECTOR_BYTES];
    let mut header = [0u8; WRAPPER_HEADER_BYTES];
    let header_end =
        HFS_PLUS_HEADER_AT.saturating_add(u64::try_from(WRAPPER_HEADER_BYTES).unwrap_or(u64::MAX));
    if object.length() < header_end {
        return Ok(None);
    }
    object.read_at(0, &mut start)?;
    let begun = marked_by_its_boot_sector(&start).or_else(|| marked_as_apfs(&start));
    if begun.is_some() {
        return Ok(begun);
    }
    object.read_at(HFS_PLUS_HEADER_AT, &mut header)?;
    let marked = marked_as_hfs_plus(&header).or_else(|| marked_as_hfs(&header));
    if marked.is_some() {
        return Ok(marked);
    }
    let is_told_by_its_spare_header = Volume::of(object)?.is_some();
    Ok(is_told_by_its_spare_header.then_some(FileSystemVolume::HfsPlus))
}

pub fn hfs_plus_volume_within(object: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
    match file_system_volume(object)? {
        Some(FileSystemVolume::HfsPlus) => Ok(Some(ObjectWindow {
            offset: 0,
            length: object.length(),
        })),
        Some(FileSystemVolume::Hfs) => volume_a_wrapper_holds(object),
        _ => Ok(None),
    }
}

fn volume_a_wrapper_holds(wrapper: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
    let mut header = [0u8; WRAPPER_HEADER_BYTES];
    if wrapper.length() < HFS_PLUS_HEADER_AT.saturating_add(header.length()) {
        return Ok(None);
    }
    wrapper.read_at(HFS_PLUS_HEADER_AT, &mut header)?;
    if !wraps_a_volume(&header) {
        return Ok(None);
    }
    let block_size = u64::from(big_endian_u32(&header, HFS_BLOCK_SIZE_AT));
    let in_blocks = |at: usize| u64::from(big_endian_u16(&header, at)).saturating_mul(block_size);
    let held = ObjectWindow {
        offset: u64::from(big_endian_u16(&header, HFS_FIRST_BLOCK_AT))
            .saturating_mul(HFS_SECTOR_BYTES)
            .saturating_add(in_blocks(WRAPPED_START_AT)),
        length: in_blocks(WRAPPED_BLOCKS_AT),
    };
    Ok(Some(ObjectWindow {
        length: held
            .length
            .min(wrapper.length().saturating_sub(held.offset)),
        ..held
    })
    .filter(|held| held.length > 0))
}

fn marked_by_its_boot_sector(start: &[u8]) -> Option<FileSystemVolume> {
    if !holds(start, BOOT_SIGNATURE_AT, BOOT_SIGNATURE) {
        return None;
    }
    BOOT_SECTOR_MARKS
        .iter()
        .find(|(at, mark, _)| holds(start, *at, mark))
        .map(|(_, _, volume)| *volume)
}

fn marked_as_apfs(start: &[u8]) -> Option<FileSystemVolume> {
    let block_size = word_at(start, APFS_BLOCK_SIZE_AT).map(u32::from_le_bytes)?;
    let marked = holds(start, APFS_MARK_AT, b"NXSB")
        && block_size.is_power_of_two()
        && APFS_BLOCK_SIZES.contains(&block_size);
    marked.then_some(FileSystemVolume::Apfs)
}

fn marked_as_hfs_plus(header: &[u8]) -> Option<FileSystemVolume> {
    Volume::described_by(header).map(|_| FileSystemVolume::HfsPlus)
}

fn marked_as_hfs(header: &[u8]) -> Option<FileSystemVolume> {
    let block_size = word_at(header, HFS_BLOCK_SIZE_AT).map(u32::from_be_bytes)?;
    let has_whole_sectors = block_size > 0 && block_size.is_multiple_of(SMALLEST_HFS_PLUS_BLOCK);
    let is_laid_out_as_a_volume = holds(header, HFS_BITMAP_STARTS_AT, HFS_BITMAP_START)
        || LENGTHS_OF_AN_HFS_NAME.contains(header.get(HFS_NAME_AT)?)
            && (1..big_endian_u16(header, HFS_FIRST_BLOCK_AT))
                .contains(&big_endian_u16(header, HFS_BITMAP_STARTS_AT));
    let marked = holds(header, 0, b"BD")
        && (wraps_a_volume(header) || has_whole_sectors && is_laid_out_as_a_volume);
    marked.then_some(FileSystemVolume::Hfs)
}

fn wraps_a_volume(header: &[u8]) -> bool {
    holds(header, WRAPPED_MARK_AT, b"H+") || holds(header, WRAPPED_MARK_AT, b"HX")
}

fn holds(bytes: &[u8], at: usize, mark: &[u8]) -> bool {
    bytes.get(at..).is_some_and(|rest| rest.starts_with(mark))
}

fn word_at(bytes: &[u8], at: usize) -> Option<[u8; 4]> {
    bytes.get(at..)?.first_chunk().copied()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;

    use super::*;

    fn volume_in(bytes: &[u8]) -> Option<FileSystemVolume> {
        file_system_volume(&Object::held(bytes.to_vec(), WorkMeter::unlimited())).unwrap()
    }

    fn volume_marked(parts: &[(usize, &[u8])]) -> Option<FileSystemVolume> {
        let mut bytes = vec![0u8; 4096];
        for (at, part) in parts {
            bytes[*at..*at + part.len()].copy_from_slice(part);
        }
        volume_in(&bytes)
    }

    #[test]
    fn an_apfs_volume_has_a_block_size_that_is_a_power_of_two_from_4096_to_65536() {
        for (block_size, volume) in [
            (4096u32, Some(FileSystemVolume::Apfs)),
            (8192, Some(FileSystemVolume::Apfs)),
            (65536, Some(FileSystemVolume::Apfs)),
            (0, None),
            (2048, None),
            (131_072, None),
            (4097, None),
            (12288, None),
        ] {
            let parts: [(usize, &[u8]); 2] = [(32, b"NXSB"), (36, &block_size.to_le_bytes())];
            assert_eq!(volume_marked(&parts), volume, "{block_size}");
        }
    }

    #[test]
    fn an_hfs_plus_volume_has_a_block_size_that_is_a_power_of_two_from_512() {
        for mark in [b"H+\0\x04", b"HX\0\x05"] {
            for (block_size, volume) in [
                (512u32, Some(FileSystemVolume::HfsPlus)),
                (4096, Some(FileSystemVolume::HfsPlus)),
                (1 << 31, Some(FileSystemVolume::HfsPlus)),
                (0, None),
                (256, None),
                (513, None),
                (6144, None),
            ] {
                let parts: [(usize, &[u8]); 2] = [(1024, mark), (1064, &block_size.to_be_bytes())];
                assert_eq!(volume_marked(&parts), volume, "{block_size}");
            }
        }
        let version_of_the_other: [(usize, &[u8]); 2] =
            [(1024, b"H+\0\x05"), (1064, &4096u32.to_be_bytes())];
        assert_eq!(
            volume_marked(&version_of_the_other),
            Some(FileSystemVolume::HfsPlus)
        );
        let of_no_version: [(usize, &[u8]); 2] =
            [(1024, b"H+\0\x06"), (1064, &4096u32.to_be_bytes())];
        assert_eq!(volume_marked(&of_no_version), None);
    }

    #[test]
    fn an_hfs_volume_has_its_bitmap_at_the_third_sector_and_blocks_of_whole_sectors() {
        for (bitmap, block_size, volume) in [
            ([0, 3], 512u32, Some(FileSystemVolume::Hfs)),
            ([0, 3], 1536, Some(FileSystemVolume::Hfs)),
            ([0, 3], 0, None),
            ([0, 3], 513, None),
            ([0, 4], 512, None),
        ] {
            let parts: [(usize, &[u8]); 3] = [
                (1024, b"BD"),
                (1038, &bitmap),
                (1044, &block_size.to_be_bytes()),
            ];
            assert_eq!(volume_marked(&parts), volume, "{bitmap:?} {block_size}");
        }
    }

    #[test]
    fn an_hfs_volume_with_its_bitmap_elsewhere_has_a_name_and_its_blocks_behind_the_bitmap() {
        for (bitmap, first_block, name, volume) in [
            (4u16, 9u16, 5u8, Some(FileSystemVolume::Hfs)),
            (4, 9, 27, Some(FileSystemVolume::Hfs)),
            (4, 9, 0, None),
            (4, 9, 28, None),
            (9, 9, 5, None),
            (0, 9, 5, None),
        ] {
            let parts: [(usize, &[u8]); 5] = [
                (1024, b"BD"),
                (1038, &bitmap.to_be_bytes()),
                (1044, &512u32.to_be_bytes()),
                (1052, &first_block.to_be_bytes()),
                (1060, &[name]),
            ];
            assert_eq!(
                volume_marked(&parts),
                volume,
                "{bitmap} {first_block} {name}"
            );
        }
    }

    #[test]
    fn a_wrapper_is_one_whatever_size_its_blocks_have() {
        for block_size in [0u32, 513, 512] {
            let parts: [(usize, &[u8]); 3] = [
                (1024, b"BD"),
                (1044, &block_size.to_be_bytes()),
                (1148, b"H+"),
            ];
            assert_eq!(
                volume_marked(&parts),
                Some(FileSystemVolume::Hfs),
                "{block_size}"
            );
        }
    }

    #[test]
    fn each_mark_of_a_boot_sector_names_its_volume_and_needs_the_boot_signature() {
        for (at, mark, volume) in [
            (3, b"EXFAT   ", FileSystemVolume::ExFat),
            (3, b"NTFS    ", FileSystemVolume::Ntfs),
            (54, b"FAT12   ", FileSystemVolume::Fat),
            (54, b"FAT16   ", FileSystemVolume::Fat),
            (54, b"FAT     ", FileSystemVolume::Fat),
            (82, b"FAT32   ", FileSystemVolume::Fat),
        ] {
            let signature: (usize, &[u8]) = (510, &[0x55, 0xaa]);
            assert_eq!(volume_marked(&[(at, mark), signature]), Some(volume));
            assert_eq!(volume_marked(&[(at, mark)]), None);
            assert_eq!(volume_marked(&[(at + 1, mark), signature]), None);
        }
    }

    #[test]
    fn a_file_too_short_for_a_volume_s_header_is_none() {
        let mut bytes = vec![0u8; 1154];
        bytes[1024..1028].copy_from_slice(b"H+\0\x04");
        bytes[1064..1068].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(volume_in(&bytes), Some(FileSystemVolume::HfsPlus));
        assert_eq!(volume_in(&bytes[..1153]), None);
    }
}
