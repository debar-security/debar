use crate::packed_executables::fixed_dos_header::{
    FIXED_DOS_HEADER_BYTES, TIME_DATE_STAMP, fixed_dos_header,
};

const SECTION_ALIGNMENT: u32 = 0x1000;
const FILE_ALIGNMENT: u32 = 0x200;
const LARGEST_REBUILT_SECTIONS: u64 = 1 << 30;
pub const MOST_REBUILT_SECTIONS: usize = 96;
const SECTION_TABLE_AT: usize = 0x1c8;
const SECTION_ENTRY_BYTES: usize = 40;
const SECTION_COUNT_AT: usize = 0xd6;
const ENTRY_POINT_AT: usize = 0xf8;
const IMAGE_BASE_AT: usize = 0x104;
const IMAGE_LENGTH_AT: usize = 0x120;
const HEADERS_LENGTH_AT: usize = 0x124;
const RESOURCES_ENTRY_AT: usize = 0x158;
const EVERY_SECTION_FLAG: u32 = u32::MAX;
const EMPTY_SECTION_NAME: &[u8] = b"empty";
const REBUILT_SECTION_NAME: &str = ".clam";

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

#[derive(Debug, Clone, Copy)]
pub struct RebuiltSection {
    pub address: u32,
    pub virtual_length: u32,
    pub length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionPlacement {
    AsGiven,
    OnPages,
}

impl SectionPlacement {
    const fn placed(self, value: u32) -> u32 {
        match self {
            Self::AsGiven => value,
            Self::OnPages => aligned_up_32(value, SECTION_ALIGNMENT),
        }
    }

    const fn alignment(self) -> u32 {
        match self {
            Self::AsGiven => 1,
            Self::OnPages => SECTION_ALIGNMENT,
        }
    }
}

pub struct RebuiltHeaders {
    pub headers: Vec<u8>,
    pub paddings: Vec<usize>,
}

impl RebuiltHeaders {
    pub fn with_resources_entry(mut self, address: u32, size: u32) -> Option<Self> {
        put(
            &mut self.headers,
            RESOURCES_ENTRY_AT,
            &address.to_le_bytes(),
        )?;
        put(
            &mut self.headers,
            RESOURCES_ENTRY_AT.checked_add(4)?,
            &size.to_le_bytes(),
        )?;
        Some(self)
    }
}

pub fn rebuilt_headers(
    image_base: u32,
    entry_point: u32,
    sections: &[RebuiltSection],
    placement: SectionPlacement,
) -> Option<RebuiltHeaders> {
    let first_address = sections.first()?.address;
    let unaligned_headers = |count: usize| {
        u32::try_from(
            SECTION_ENTRY_BYTES
                .checked_mul(count)?
                .checked_add(SECTION_TABLE_AT)?,
        )
        .ok()
    };
    let mut headers_length = aligned_up_32(unaligned_headers(sections.len())?, FILE_ALIGNMENT);
    let behind_an_empty_section = first_address > aligned_up_32(headers_length, SECTION_ALIGNMENT);
    if behind_an_empty_section {
        headers_length = aligned_up_32(
            unaligned_headers(sections.len().checked_add(1)?)?,
            FILE_ALIGNMENT,
        );
    }
    let section_count = sections
        .len()
        .checked_add(usize::from(behind_an_empty_section))?;
    if section_count > MOST_REBUILT_SECTIONS {
        return None;
    }
    let sections_in_the_file = sections.iter().try_fold(0u64, |total, section| {
        total.checked_add(aligned_up(
            aligned_up(u64::from(section.length), placement.alignment()),
            FILE_ALIGNMENT,
        ))
    })?;
    let file_length = sections_in_the_file.checked_add(u64::from(headers_length))?;
    if sections_in_the_file > LARGEST_REBUILT_SECTIONS || file_length > LARGEST_REBUILT_SECTIONS {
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
        &u16::try_from(section_count).ok()?.to_le_bytes(),
    )?;
    put(&mut file, ENTRY_POINT_AT, &entry_point.to_le_bytes())?;
    put(&mut file, IMAGE_BASE_AT, &image_base.to_le_bytes())?;
    put(&mut file, HEADERS_LENGTH_AT, &headers_length.to_le_bytes())?;
    let mut image_length = aligned_up_32(headers_length, SECTION_ALIGNMENT);
    let mut entry_at = SECTION_TABLE_AT;
    if behind_an_empty_section {
        let empty_address = image_length;
        let empty_length = first_address.wrapping_sub(empty_address);
        put(&mut file, entry_at, EMPTY_SECTION_NAME)?;
        section_entry(&mut file, entry_at, [empty_length, empty_address, 0, 0])?;
        image_length = image_length.wrapping_add(aligned_up_32(empty_length, SECTION_ALIGNMENT));
        entry_at = entry_at.checked_add(SECTION_ENTRY_BYTES)?;
    }
    let mut placed_at = headers_length;
    let mut paddings = Vec::with_capacity(sections.len());
    for (number, section) in (1u32..).zip(sections) {
        put(
            &mut file,
            entry_at,
            format!("{REBUILT_SECTION_NAME}{number:02}").as_bytes(),
        )?;
        section_entry(
            &mut file,
            entry_at,
            [
                placement.placed(section.virtual_length),
                placement.placed(section.address),
                placement.placed(section.length),
                placed_at,
            ],
        )?;
        let in_the_file = aligned_up_32(placement.placed(section.length), FILE_ALIGNMENT);
        paddings.push(usize::try_from(in_the_file.checked_sub(section.length)?).ok()?);
        placed_at = placed_at.wrapping_add(in_the_file);
        image_length = image_length.wrapping_add(aligned_up_32(
            placement.placed(section.virtual_length),
            SECTION_ALIGNMENT,
        ));
        entry_at = entry_at.checked_add(SECTION_ENTRY_BYTES)?;
    }
    put(&mut file, IMAGE_LENGTH_AT, &image_length.to_le_bytes())?;
    Some(RebuiltHeaders {
        headers: file,
        paddings,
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

const fn aligned_up_32(value: u32, alignment: u32) -> u32 {
    value.wrapping_add(alignment.wrapping_sub(1)) & !alignment.wrapping_sub(1)
}

fn aligned_up(value: u64, alignment: u32) -> u64 {
    value
        .div_ceil(u64::from(alignment))
        .saturating_mul(u64::from(alignment))
}
