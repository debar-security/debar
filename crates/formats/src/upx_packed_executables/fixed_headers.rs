use crate::upx_packed_executables::image_fields::put_u32;

pub const FIXED_DOS_HEADER_BYTES: usize = 0xd0;
pub const FIXED_HEADERS_END: usize = 0x200;
pub const TIME_DATE_STAMP: u32 = u32::from_le_bytes(*b"CLAM");

const DOS_HEADER_FIELDS: [(usize, u16); 10] = [
    (0x00, u16::from_le_bytes(*b"MZ")),
    (0x02, 0x90),
    (0x04, 2),
    (0x08, 4),
    (0x0a, 0x0f),
    (0x0c, 0xffff),
    (0x10, 0xb0),
    (0x18, 0x40),
    (0x1a, 0x1a),
    (0x3c, 0xd0),
];
const DOS_STUB_AT: usize = 0x40;
const DOS_STUB_CODE: [u8; 13] = [
    0x0e, 0x1f, 0xb4, 0x09, 0xba, 0x0d, 0x00, 0xcd, 0x21, 0xb4, 0x4c, 0xcd, 0x21,
];
const DOS_STUB_MESSAGE: &[u8; 128] =
    b"This file was created by ClamAV for internal use and should not be run.\r\nClamAV - A GPL virus scanner - http://www.clamav.net\r\n$";

const PROGRAM_HEADER_HALF_WORDS: [(usize, u16); 9] = [
    (0x04, 0x014c),
    (0x06, 1),
    (0x14, 0xe0),
    (0x16, 0x8f83),
    (0x18, 0x010b),
    (0x40, 1),
    (0x48, 3),
    (0x4a, 0x0a),
    (0x5c, 2),
];
const PROGRAM_HEADER_WORDS: [(usize, u32); 22] = [
    (0x00, u32::from_le_bytes(*b"PE\0\0")),
    (0x08, TIME_DATE_STAMP),
    (0x1c, 0x1000),
    (0x20, 0x1000),
    (0x28, 0x1000),
    (0x2c, 0x1000),
    (0x30, 0x1000),
    (0x34, 0x0040_0000),
    (0x38, 0x1000),
    (0x3c, 0x200),
    (IMAGE_LENGTH_AT, u32::MAX),
    (0x54, 0x200),
    (0x60, 0x0010_0000),
    (0x64, 0x1000),
    (0x68, 0x0010_0000),
    (0x6c, 0x1000),
    (0x74, 0x10),
    (SECTION_LENGTH_IN_MEMORY_AT, u32::MAX),
    (0x104, 0x1000),
    (SECTION_LENGTH_IN_THE_FILE_AT, u32::MAX),
    (0x10c, 0x200),
    (0x11c, u32::MAX),
];
const SECTION_NAME_AT: usize = 0xf8;
const SECTION_NAME: &[u8; 8] = b".clam01\0";
const IMAGE_LENGTH_AT: usize = 0x50;
const SECTION_LENGTH_IN_MEMORY_AT: usize = 0x100;
const SECTION_LENGTH_IN_THE_FILE_AT: usize = 0x108;
const IMAGE_LENGTH_BEYOND_THE_SECTION: u32 = 0x1000;

pub fn fixed_dos_header() -> Option<[u8; FIXED_DOS_HEADER_BYTES]> {
    let mut header = [0u8; FIXED_DOS_HEADER_BYTES];
    for (at, value) in DOS_HEADER_FIELDS {
        header
            .get_mut(at..at.checked_add(2)?)?
            .copy_from_slice(&value.to_le_bytes());
    }
    let message_at = DOS_STUB_AT.checked_add(DOS_STUB_CODE.len())?;
    header
        .get_mut(DOS_STUB_AT..message_at)?
        .copy_from_slice(&DOS_STUB_CODE);
    header
        .get_mut(message_at..message_at.checked_add(DOS_STUB_MESSAGE.len())?)?
        .copy_from_slice(DOS_STUB_MESSAGE);
    Some(header)
}

pub fn fixed_headers_over(image: &mut [u8], section_length: u32) -> Option<()> {
    let dos_header = fixed_dos_header()?;
    image
        .get_mut(..FIXED_DOS_HEADER_BYTES)?
        .copy_from_slice(&dos_header);
    let program_header = image.get_mut(FIXED_DOS_HEADER_BYTES..FIXED_HEADERS_END)?;
    program_header.fill(0);
    for (at, value) in PROGRAM_HEADER_HALF_WORDS {
        program_header
            .get_mut(at..at.checked_add(2)?)?
            .copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in PROGRAM_HEADER_WORDS {
        put_u32(program_header, at, value)?;
    }
    program_header
        .get_mut(SECTION_NAME_AT..SECTION_NAME_AT.checked_add(SECTION_NAME.len())?)?
        .copy_from_slice(SECTION_NAME);
    put_u32(
        program_header,
        IMAGE_LENGTH_AT,
        section_length.checked_add(IMAGE_LENGTH_BEYOND_THE_SECTION)?,
    )?;
    put_u32(program_header, SECTION_LENGTH_IN_MEMORY_AT, section_length)?;
    put_u32(
        program_header,
        SECTION_LENGTH_IN_THE_FILE_AT,
        section_length,
    )
}
