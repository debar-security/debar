use debar_platform::input::{InputError, ObjectBytes};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::hfs_plus::Volume;
use crate::module::ObjectWindow;
use crate::object::Object;

const VOLUME_OF_A_DISC_AT: u64 = 0x8001;
const MARKS_OF_A_DISC: [&[u8]; 2] = [b"CD001", b"BEA01"];
pub const BOOT_SECTOR_BYTES: usize = 512;
const BOOT_SIGNATURE_AT: usize = 510;
const BOOT_SIGNATURE: &[u8] = &[0x55, 0xaa];
const APFS_MARK_AT: usize = 32;
const APFS_BLOCK_SIZE_AT: usize = 36;
const APFS_BLOCK_SIZES: std::ops::RangeInclusive<u32> = 4096..=65536;
const HFS_PLUS_HEADER_AT: u64 = 1024;
const SMALLEST_HFS_PLUS_BLOCK: u32 = 512;
const BTRFS_MARK_AT: u64 = 0x1_0040;
const BTRFS_MARK: &[u8; 8] = b"_BHRfS_M";
const HFS_MARK: &[u8] = b"BD";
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
const HFS_ALLOCATION_BLOCKS_AT: usize = 18;
const EXT_BLOCKS_PER_GROUP_AT: usize = 32;
const EXT_MARK_AT: usize = 56;
const EXT_BLOCK_SIZE_AT: usize = 24;
const LARGEST_EXT_BLOCK_SIZE_EXPONENT: u32 = 6;
const EXT_REVISION_AT: usize = 76;
const XFS_BLOCK_SIZE_AT: usize = 4;
const XFS_BLOCK_SIZES: std::ops::RangeInclusive<u32> = 512..=65536;
type ReadsAVersion = fn([u8; 2]) -> u16;
const SQUASHFS_MARKS: [(&[u8; 4], ReadsAVersion); 7] = [
    (b"hsqs", u16::from_le_bytes),
    (b"shsq", u16::from_le_bytes),
    (b"hsqt", u16::from_le_bytes),
    (b"sqlz", u16::from_le_bytes),
    (b"sqsh", u16::from_be_bytes),
    (b"qshs", u16::from_be_bytes),
    (b"tqsh", u16::from_be_bytes),
];
const SQUASHFS_VERSION_AT: usize = 28;
const SQUASHFS_VERSIONS: std::ops::RangeInclusive<u16> = 1..=4;

debar_image::listed_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileSystemVolume {
        HfsPlus,
        Hfs,
        Apfs,
        ExFat,
        Ntfs,
        Fat,
        Ext,
        Xfs,
        SquashFs,
    }
}

const BOOT_SECTOR_MARKS: [(usize, &[u8], FileSystemVolume); 6] = [
    (3, b"EXFAT   ", FileSystemVolume::ExFat),
    (3, b"NTFS    ", FileSystemVolume::Ntfs),
    (54, b"FAT12   ", FileSystemVolume::Fat),
    (54, b"FAT16   ", FileSystemVolume::Fat),
    (54, b"FAT     ", FileSystemVolume::Fat),
    (82, b"FAT32   ", FileSystemVolume::Fat),
];

pub fn is_a_disc(object: &Object<'_>) -> Result<bool, InputError> {
    let mut mark = [0u8; 5];
    if object.length() < VOLUME_OF_A_DISC_AT.saturating_add(mark.length()) {
        return Ok(false);
    }
    object.read_at(VOLUME_OF_A_DISC_AT, &mut mark)?;
    Ok(MARKS_OF_A_DISC.contains(&mark.as_slice()))
}

pub fn file_system_volume_held_in(
    object: &Object<'_>,
) -> Result<Option<FileSystemVolume>, InputError> {
    let mut first_bytes = [0u8; BOOT_SECTOR_BYTES];
    if object.length() < first_bytes.length() {
        return Ok(None);
    }
    object.read_at(0, &mut first_bytes)?;
    file_system_volume(&first_bytes, object)
}

pub fn file_system_volume(
    first_bytes: &[u8],
    object: &Object<'_>,
) -> Result<Option<FileSystemVolume>, InputError> {
    let mut header = [0u8; WRAPPER_HEADER_BYTES];
    let header_end = HFS_PLUS_HEADER_AT.saturating_add(header.length());
    let Some(start) = first_bytes.get(..BOOT_SECTOR_BYTES) else {
        return Ok(None);
    };
    if object.length() < header_end {
        return Ok(None);
    }
    let begun = marked_by_its_first_sector(start);
    if begun.is_some() {
        return Ok(begun);
    }
    object.read_at(HFS_PLUS_HEADER_AT, &mut header)?;
    if Volume::is_what_a_file_holds(object)? {
        return Ok(Some(FileSystemVolume::HfsPlus));
    }
    Ok(marked_as_hfs(&header).or_else(|| marked_as_ext(&header)))
}

pub fn volume_marked_at_the_start_of(start: &[u8], object_length: u64) -> Option<FileSystemVolume> {
    let header_at = usize::try_from(HFS_PLUS_HEADER_AT).unwrap_or(usize::MAX);
    let header = start.get(header_at..)?;
    if header.len() < WRAPPER_HEADER_BYTES {
        return None;
    }
    marked_by_its_first_sector(start.get(..BOOT_SECTOR_BYTES)?).or_else(|| {
        if Volume::is_what_a_header_describes(header, object_length) {
            return Some(FileSystemVolume::HfsPlus);
        }
        marked_as_hfs(header).or_else(|| marked_as_ext(header))
    })
}

pub fn volume_told_by_its_boot_sector(
    object: &Object<'_>,
) -> Result<Option<FileSystemVolume>, InputError> {
    let mut start = [0u8; BOOT_SECTOR_BYTES];
    if object.length() < start.length() {
        return Ok(None);
    }
    object.read_at(0, &mut start)?;
    Ok(marked_by_its_boot_sector(&start))
}

pub fn hfs_plus_volumes_within(
    object: &Object<'_>,
) -> Result<[Option<ObjectWindow>; 2], InputError> {
    let is_one = Volume::is_marked_in(object)? || Volume::of(object)?.is_some();
    let whole = ObjectWindow {
        offset: 0,
        length: object.length(),
    };
    Ok([is_one.then_some(whole), volume_a_wrapper_holds(object)?])
}

pub fn holds_a_volume_of_another_kind(object: &Object<'_>) -> Result<bool, InputError> {
    let mut start = [0u8; BOOT_SECTOR_BYTES];
    let mut header = [0u8; WRAPPER_HEADER_BYTES];
    if object.length() < HFS_PLUS_HEADER_AT.saturating_add(header.length()) {
        return Ok(false);
    }
    object.read_at(0, &mut start)?;
    object.read_at(HFS_PLUS_HEADER_AT, &mut header)?;
    if marked_by_its_first_sector(&start).is_some() || marked_as_ext(&header).is_some() {
        return Ok(true);
    }
    if is_a_disc(object)? {
        return Ok(true);
    }
    let mut mark = [0u8; BTRFS_MARK.len()];
    if object.length() < BTRFS_MARK_AT.saturating_add(mark.length()) {
        return Ok(false);
    }
    object.read_at(BTRFS_MARK_AT, &mut mark)?;
    Ok(mark == *BTRFS_MARK)
}

fn volume_a_wrapper_holds(wrapper: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
    let mut header = [0u8; WRAPPER_HEADER_BYTES];
    if wrapper.length() < HFS_PLUS_HEADER_AT.saturating_add(header.length()) {
        return Ok(None);
    }
    wrapper.read_at(HFS_PLUS_HEADER_AT, &mut header)?;
    if !holds(&header, 0, HFS_MARK) || !wraps_a_volume(&header) {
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
    let left = wrapper.length().saturating_sub(held.offset);
    Ok(Some(ObjectWindow {
        length: if held.length == 0 {
            left
        } else {
            held.length.min(left)
        },
        ..held
    })
    .filter(|held| held.length > 0))
}

fn marked_by_its_first_sector(start: &[u8]) -> Option<FileSystemVolume> {
    marked_by_its_boot_sector(start)
        .or_else(|| marked_as_apfs(start))
        .or_else(|| marked_as_xfs(start))
        .or_else(|| marked_as_squashfs(start))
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

fn marked_as_xfs(start: &[u8]) -> Option<FileSystemVolume> {
    let block_size = word_at(start, XFS_BLOCK_SIZE_AT).map(u32::from_be_bytes)?;
    let marked = holds(start, 0, b"XFSB")
        && block_size.is_power_of_two()
        && XFS_BLOCK_SIZES.contains(&block_size);
    marked.then_some(FileSystemVolume::Xfs)
}

fn marked_as_squashfs(start: &[u8]) -> Option<FileSystemVolume> {
    let version = *start.get(SQUASHFS_VERSION_AT..)?.first_chunk::<2>()?;
    let marked = SQUASHFS_MARKS.iter().any(|(mark, version_read_by)| {
        start.starts_with(*mark) && SQUASHFS_VERSIONS.contains(&version_read_by(version))
    });
    marked.then_some(FileSystemVolume::SquashFs)
}

fn marked_as_ext(header: &[u8]) -> Option<FileSystemVolume> {
    let word = |at| word_at(header, at).map(u32::from_le_bytes);
    let marked = holds(header, EXT_MARK_AT, b"\x53\xef")
        && word(0)? != 0
        && word(EXT_BLOCKS_PER_GROUP_AT)? != 0
        && word(EXT_BLOCK_SIZE_AT)? <= LARGEST_EXT_BLOCK_SIZE_EXPONENT
        && word(EXT_REVISION_AT)? <= 1;
    marked.then_some(FileSystemVolume::Ext)
}

fn marked_as_hfs(header: &[u8]) -> Option<FileSystemVolume> {
    let block_size = word_at(header, HFS_BLOCK_SIZE_AT).map(u32::from_be_bytes)?;
    let has_whole_sectors = block_size > 0 && block_size.is_multiple_of(SMALLEST_HFS_PLUS_BLOCK);
    let has_blocks = big_endian_u16(header, HFS_ALLOCATION_BLOCKS_AT) > 0;
    let has_its_bitmap_before_them = (1..big_endian_u16(header, HFS_FIRST_BLOCK_AT))
        .contains(&big_endian_u16(header, HFS_BITMAP_STARTS_AT));
    let is_laid_out_as_a_volume = holds(header, HFS_BITMAP_STARTS_AT, HFS_BITMAP_START)
        || LENGTHS_OF_AN_HFS_NAME.contains(header.get(HFS_NAME_AT)?)
            && (has_blocks || has_its_bitmap_before_them);
    let marked = holds(header, 0, HFS_MARK)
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
        file_system_volume(bytes, &Object::held(bytes.to_vec(), WorkMeter::unlimited())).unwrap()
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
        let mut bytes = vec![0u8; 1536];
        bytes[1024..1028].copy_from_slice(b"H+\0\x04");
        bytes[1064..1068].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(volume_in(&bytes), Some(FileSystemVolume::HfsPlus));
        assert_eq!(volume_in(&bytes[..1535]), None);
    }

    #[test]
    fn a_volume_of_another_file_system_needs_the_values_its_header_must_hold() {
        let hfs = |marks: &[(usize, &[u8])]| {
            let mut parts: Vec<(usize, &[u8])> = vec![
                (1024, b"BD"),
                (1042, &[0x1f, 0xf9]),
                (1044, &[0, 0, 2, 0]),
                (1060, &[4]),
            ];
            parts.extend_from_slice(marks);
            volume_marked(&parts)
        };
        assert_eq!(hfs(&[]), Some(FileSystemVolume::Hfs));
        assert_eq!(hfs(&[(1148, b"H+")]), Some(FileSystemVolume::Hfs));
        assert_eq!(hfs(&[(1044, &[0, 0, 2, 1])]), None);
        assert_eq!(hfs(&[(1042, &[0, 0])]), None);
        assert_eq!(hfs(&[(1060, &[28])]), None);

        let ext = |marks: &[(usize, &[u8])]| {
            let mut parts: Vec<(usize, &[u8])> = vec![
                (1024, &[16]),
                (1056, &[0, 32]),
                (1080, b"\x53\xef"),
                (1100, &[1]),
            ];
            parts.extend_from_slice(marks);
            volume_marked(&parts)
        };
        assert_eq!(ext(&[]), Some(FileSystemVolume::Ext));
        assert_eq!(ext(&[(1024, &[0])]), None);
        assert_eq!(ext(&[(1048, &[7])]), None);
        assert_eq!(ext(&[(1056, &[0; 4])]), None);
        assert_eq!(ext(&[(1100, &[2])]), None);

        for (block_size, volume) in [
            (512u32, Some(FileSystemVolume::Xfs)),
            (4096, Some(FileSystemVolume::Xfs)),
            (4097, None),
            (256, None),
            (131_072, None),
        ] {
            let parts: [(usize, &[u8]); 2] = [(0, b"XFSB"), (4, &block_size.to_be_bytes())];
            assert_eq!(volume_marked(&parts), volume);
        }
        for (mark, version, volume) in [
            (b"hsqs", [4, 0], Some(FileSystemVolume::SquashFs)),
            (b"sqsh", [0, 3], Some(FileSystemVolume::SquashFs)),
            (b"shsq", [3, 0], Some(FileSystemVolume::SquashFs)),
            (b"tqsh", [0, 4], Some(FileSystemVolume::SquashFs)),
            (b"hsqs", [0, 4], None),
            (b"sqsh", [0, 0], None),
        ] {
            assert_eq!(volume_marked(&[(0, mark), (28, &version)]), volume);
        }
    }
}
