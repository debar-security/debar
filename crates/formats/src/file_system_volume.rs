use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BOOT_SECTOR_BYTES: usize = 512;
const BOOT_SIGNATURE_AT: usize = 510;
const BOOT_SIGNATURE: &[u8] = &[0x55, 0xaa];
const APFS_MARK_AT: usize = 32;
const APFS_BLOCK_SIZE_AT: usize = 36;
const APFS_BLOCK_SIZES: std::ops::RangeInclusive<u32> = 4096..=65536;
const HFS_PLUS_HEADER_AT: u64 = 1024;
const HFS_PLUS_HEADER_BYTES: usize = 44;
const HFS_PLUS_BLOCK_SIZE_AT: usize = 40;
const SMALLEST_HFS_PLUS_BLOCK: u32 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSystemVolume {
    HfsPlus,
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
    let mut header = [0u8; HFS_PLUS_HEADER_BYTES];
    let header_end =
        HFS_PLUS_HEADER_AT.saturating_add(u64::try_from(HFS_PLUS_HEADER_BYTES).unwrap_or(u64::MAX));
    if object.length() < header_end {
        return Ok(None);
    }
    object.read_at(0, &mut start)?;
    let begun = marked_by_its_boot_sector(&start).or_else(|| marked_as_apfs(&start));
    if begun.is_some() {
        return Ok(begun);
    }
    object.read_at(HFS_PLUS_HEADER_AT, &mut header)?;
    Ok(marked_as_hfs_plus(&header))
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
