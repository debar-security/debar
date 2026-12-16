use crate::packed_executables::fixed_dos_header::{
    FIXED_DOS_HEADER_BYTES, TIME_DATE_STAMP, fixed_dos_header,
};

const SECTION_ALIGNMENT: u32 = 0x1000;
const FILE_ALIGNMENT: u32 = 0x200;
const FIRST_SECTION_ADDRESS: u32 = 0x1000;
const HEADERS_BYTES: u32 = 0x200;
const HEADERS_BYTES_BEHIND_AN_EMPTY_SECTION: u32 = 0x400;
const LARGEST_REBUILT_SECTION: u64 = 1 << 30;
const SECTION_TABLE_AT: usize = 0x1c8;
const SECTION_ENTRY_BYTES: usize = 40;
const SECTION_COUNT_AT: usize = 0xd6;
const ENTRY_POINT_AT: usize = 0xf8;
const IMAGE_BASE_AT: usize = 0x104;
const IMAGE_LENGTH_AT: usize = 0x120;
const HEADERS_LENGTH_AT: usize = 0x124;
const EVERY_SECTION_FLAG: u32 = u32::MAX;
const EMPTY_SECTION_NAME: &[u8] = b"empty";
const REBUILT_SECTION_NAME: &[u8] = b".clam01";

const PROGRAM_HEADER_HALF_WORDS: [(usize, u16); 9] = [
    (0xd4, 0x014c),
    (0xe4, 0xe0),
    (0xe6, 0x8f83),
    (0xe8, 0x010b),
    (0x110, 1),
    (0x118, 3),
    (0x11a, 0x0a),
    (0x12c, 2),
    (0x144, 0x10),
];
const PROGRAM_HEADER_WORDS: [(usize, u32); 12] = [
    (0xd0, u32::from_le_bytes(*b"PE\0\0")),
    (0xd8, TIME_DATE_STAMP),
    (0xec, 0x1000),
    (0xf0, 0x1000),
    (0xfc, 0x1000),
    (0x100, 0x1000),
    (0x108, SECTION_ALIGNMENT),
    (0x10c, FILE_ALIGNMENT),
    (0x130, 0x0010_0000),
    (0x134, 0x1000),
    (0x138, 0x0010_0000),
    (0x13c, 0x1000),
];

pub struct RebuiltSection {
    pub address: u32,
    pub length: u32,
}

pub struct RebuiltHeaders {
    pub headers: Vec<u8>,
    pub padding: usize,
}

pub fn rebuilt_headers(
    image_base: u32,
    entry_point: u32,
    section: &RebuiltSection,
) -> Option<RebuiltHeaders> {
    let length = section.length;
    let behind_an_empty_section = section.address > FIRST_SECTION_ADDRESS;
    let headers_length = if behind_an_empty_section {
        HEADERS_BYTES_BEHIND_AN_EMPTY_SECTION
    } else {
        HEADERS_BYTES
    };
    let section_in_the_file = aligned_up(u64::from(length), FILE_ALIGNMENT);
    let file_length = section_in_the_file.checked_add(u64::from(headers_length))?;
    if section_in_the_file > LARGEST_REBUILT_SECTION || file_length > LARGEST_REBUILT_SECTION {
        return None;
    }
    let mut file = vec![0u8; usize::try_from(headers_length).ok()?];
    file.get_mut(..FIXED_DOS_HEADER_BYTES)?
        .copy_from_slice(&fixed_dos_header()?);
    for (at, value) in PROGRAM_HEADER_HALF_WORDS {
        put(&mut file, at, &value.to_le_bytes())?;
    }
    for (at, value) in PROGRAM_HEADER_WORDS {
        put(&mut file, at, &value.to_le_bytes())?;
    }
    put(
        &mut file,
        SECTION_COUNT_AT,
        &u16::from(behind_an_empty_section)
            .wrapping_add(1)
            .to_le_bytes(),
    )?;
    put(&mut file, ENTRY_POINT_AT, &entry_point.to_le_bytes())?;
    put(&mut file, IMAGE_BASE_AT, &image_base.to_le_bytes())?;
    put(&mut file, HEADERS_LENGTH_AT, &headers_length.to_le_bytes())?;
    let mut image_length = u64::from(SECTION_ALIGNMENT);
    let mut entry_at = SECTION_TABLE_AT;
    if behind_an_empty_section {
        let empty_length = section.address.wrapping_sub(FIRST_SECTION_ADDRESS);
        put(&mut file, entry_at, EMPTY_SECTION_NAME)?;
        section_entry(
            &mut file,
            entry_at,
            [empty_length, FIRST_SECTION_ADDRESS, 0, 0],
        )?;
        image_length =
            image_length.checked_add(aligned_up(u64::from(empty_length), SECTION_ALIGNMENT))?;
        entry_at = entry_at.checked_add(SECTION_ENTRY_BYTES)?;
    }
    put(&mut file, entry_at, REBUILT_SECTION_NAME)?;
    section_entry(
        &mut file,
        entry_at,
        [length, section.address, length, headers_length],
    )?;
    image_length = image_length.checked_add(aligned_up(u64::from(length), SECTION_ALIGNMENT))?;
    let image_length = image_length.to_le_bytes();
    put(&mut file, IMAGE_LENGTH_AT, image_length.get(..4)?)?;
    Some(RebuiltHeaders {
        headers: file,
        padding: usize::try_from(section_in_the_file.checked_sub(u64::from(length))?).ok()?,
    })
}

fn section_entry(file: &mut [u8], at: usize, sizes_and_places: [u32; 4]) -> Option<()> {
    for (index, value) in (0usize..).zip(sizes_and_places) {
        put(
            file,
            at.checked_add(8)?.checked_add(index.checked_mul(4)?)?,
            &value.to_le_bytes(),
        )?;
    }
    put(file, at.checked_add(36)?, &EVERY_SECTION_FLAG.to_le_bytes())
}

fn put(file: &mut [u8], at: usize, bytes: &[u8]) -> Option<()> {
    file.get_mut(at..at.checked_add(bytes.len())?)?
        .copy_from_slice(bytes);
    Some(())
}

fn aligned_up(value: u64, alignment: u32) -> u64 {
    value
        .div_ceil(u64::from(alignment))
        .saturating_mul(u64::from(alignment))
}
