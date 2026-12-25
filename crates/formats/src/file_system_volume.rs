use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BOOT_SECTOR_BYTES: usize = 512;
const BOOT_SIGNATURE_AT: usize = 510;
const BOOT_SIGNATURE: &[u8] = &[0x55, 0xaa];
const APFS_MARK_AT: usize = 32;
const APFS_BLOCK_SIZE_AT: usize = 36;
const APFS_BLOCK_SIZES: std::ops::RangeInclusive<u32> = 4096..=65536;
const HEADER_AFTER_THE_BOOT_BLOCKS_AT: u64 = 1024;
const HEADER_AFTER_THE_BOOT_BLOCKS_BYTES: usize = 128;
const HFS_PLUS_BLOCK_SIZE_AT: usize = 40;
const SMALLEST_HFS_PLUS_BLOCK: u32 = 512;
const HFS_ALLOCATION_BLOCKS_AT: usize = 18;
const HFS_BLOCK_SIZE_AT: usize = 20;
const HFS_NAME_AT: usize = 36;
const LONGEST_HFS_NAME: u8 = 27;
const HFS_WRAPPED_VOLUME_AT: usize = 124;
const EXT_BLOCKS_PER_GROUP_AT: usize = 32;
const EXT_MARK_AT: usize = 56;
const EXT_BLOCK_SIZE_AT: usize = 24;
const LARGEST_EXT_BLOCK_SIZE_EXPONENT: u32 = 6;
const EXT_REVISION_AT: usize = 76;
const XFS_BLOCK_SIZE_AT: usize = 4;
const XFS_BLOCK_SIZES: std::ops::RangeInclusive<u32> = 512..=65536;
const BTRFS_MARK: &[u8; 8] = b"_BHRfS_M";
const BTRFS_MARK_AT: u64 = 65_600;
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
    Btrfs,
}

const BOOT_SECTOR_MARKS: [(usize, &[u8], FileSystemVolume); 6] = [
    (3, b"EXFAT   ", FileSystemVolume::ExFat),
    (3, b"NTFS    ", FileSystemVolume::Ntfs),
    (54, b"FAT12   ", FileSystemVolume::Fat),
    (54, b"FAT16   ", FileSystemVolume::Fat),
    (54, b"FAT     ", FileSystemVolume::Fat),
    (82, b"FAT32   ", FileSystemVolume::Fat),
];

pub fn file_system_volume(
    first_bytes: &[u8],
    object: &Object<'_>,
) -> Result<Option<FileSystemVolume>, InputError> {
    let mut header = [0u8; HEADER_AFTER_THE_BOOT_BLOCKS_BYTES];
    let header_end = HEADER_AFTER_THE_BOOT_BLOCKS_AT
        .saturating_add(u64::try_from(header.len()).unwrap_or(u64::MAX));
    let Some(start) = first_bytes.get(..BOOT_SECTOR_BYTES) else {
        return Ok(None);
    };
    if object.length() < header_end {
        return Ok(None);
    }
    let begun = marked_by_its_boot_sector(start)
        .or_else(|| marked_as_apfs(start))
        .or_else(|| marked_as_xfs(start))
        .or_else(|| marked_as_squashfs(start));
    if begun.is_some() {
        return Ok(begun);
    }
    object.read_at(HEADER_AFTER_THE_BOOT_BLOCKS_AT, &mut header)?;
    let marked = marked_as_hfs_plus(&header)
        .or_else(|| marked_as_hfs(&header))
        .or_else(|| marked_as_ext(&header));
    if marked.is_some() {
        return Ok(marked);
    }
    marked_as_btrfs(object)
}

fn marked_as_btrfs(object: &Object<'_>) -> Result<Option<FileSystemVolume>, InputError> {
    let mut mark = [0u8; BTRFS_MARK.len()];
    let mark_end = BTRFS_MARK_AT.saturating_add(u64::try_from(mark.len()).unwrap_or(u64::MAX));
    if object.length() < mark_end {
        return Ok(None);
    }
    object.read_at(BTRFS_MARK_AT, &mut mark)?;
    Ok((mark == *BTRFS_MARK).then_some(FileSystemVolume::Btrfs))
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

fn marked_as_hfs(header: &[u8]) -> Option<FileSystemVolume> {
    let block_size = word_at(header, HFS_BLOCK_SIZE_AT).map(u32::from_be_bytes)?;
    let blocks = *header.get(HFS_ALLOCATION_BLOCKS_AT..)?.first_chunk::<2>()?;
    let name_length = *header.get(HFS_NAME_AT)?;
    let marked = holds(header, 0, b"BD")
        && blocks != [0, 0]
        && block_size != 0
        && block_size.is_multiple_of(SMALLEST_HFS_PLUS_BLOCK)
        && (1..=LONGEST_HFS_NAME).contains(&name_length);
    let wraps_hfs_plus = holds(header, HFS_WRAPPED_VOLUME_AT, b"H+");
    marked.then_some(if wraps_hfs_plus {
        FileSystemVolume::HfsPlus
    } else {
        FileSystemVolume::Hfs
    })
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
    let block_size = word_at(header, HFS_PLUS_BLOCK_SIZE_AT).map(u32::from_be_bytes)?;
    let marked = (holds(header, 0, b"H+\0\x04") || holds(header, 0, b"HX\0\x05"))
        && block_size.is_power_of_two()
        && block_size >= SMALLEST_HFS_PLUS_BLOCK;
    marked.then_some(FileSystemVolume::HfsPlus)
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
    fn a_btrfs_volume_has_its_mark_65600_bytes_in() {
        let mut bytes = vec![0u8; 65_608];
        bytes[65_600..].copy_from_slice(b"_BHRfS_M");
        assert_eq!(volume_in(&bytes), Some(FileSystemVolume::Btrfs));
        assert_eq!(volume_in(&bytes[..65_607]), None);
        bytes[65_607] = b'N';
        assert_eq!(volume_in(&bytes), None);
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
        assert_eq!(volume_marked(&version_of_the_other), None);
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
        let mut bytes = vec![0u8; 1152];
        bytes[1024..1028].copy_from_slice(b"H+\0\x04");
        bytes[1064..1068].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(volume_in(&bytes), Some(FileSystemVolume::HfsPlus));
        assert_eq!(volume_in(&bytes[..1151]), None);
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
        assert_eq!(hfs(&[(1148, b"H+")]), Some(FileSystemVolume::HfsPlus));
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
