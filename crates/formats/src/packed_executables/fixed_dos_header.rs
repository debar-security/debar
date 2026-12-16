pub const FIXED_DOS_HEADER_BYTES: usize = 0xd0;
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
