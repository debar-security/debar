use debar_image::ObjectKind;

use crate::cpio::numbers::{hexadecimal, octal};

pub const LARGEST_HEADER_BYTES: usize = NEWC_HEADER_BYTES;

const OLD_BINARY_HEADER_BYTES: usize = 26;
const ODC_HEADER_BYTES: usize = 76;
const NEWC_HEADER_BYTES: usize = 110;
const LAYOUT_OF_KIND: [(ObjectKind, Layout); 4] = [
    (ObjectKind::CpioOld, Layout::OldBinary),
    (ObjectKind::CpioOdc, Layout::Odc),
    (ObjectKind::CpioNewc, Layout::Newc),
    (ObjectKind::CpioCrc, Layout::Crc),
];
const ODC_MAGIC: &[u8] = b"070707";
const NEWC_MAGIC: &[u8] = b"070701";
const CRC_MAGIC: &[u8] = b"070702";
const OLD_BINARY_MAGIC_LITTLE_ENDIAN: [u8; 2] = [0xc7, 0x71];
const OLD_BINARY_MAGIC_BIG_ENDIAN: [u8; 2] = [0x71, 0xc7];
const OLD_BINARY_MODE_AT: usize = 6;
const OLD_BINARY_NAME_SIZE_AT: usize = 20;
const OLD_BINARY_FILE_SIZE_AT: usize = 22;
const ODC_NAME_SIZE_AT: usize = 59;
const ODC_NAME_SIZE_DIGITS: usize = 6;
const ODC_FILE_SIZE_AT: usize = 65;
const ODC_FILE_SIZE_DIGITS: usize = 11;
const NEWC_FILE_SIZE_AT: usize = 54;
const NEWC_NAME_SIZE_AT: usize = 94;
const NEWC_NUMBER_DIGITS: usize = 8;
const FILE_TYPE_MASK: u16 = 0o170_000;
const REGULAR_FILE_TYPE: u16 = 0o100_000;
const NAME_PADDING_MULTIPLE: usize = 4;
const DATA_PADDING_MULTIPLE: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    OldBinary,
    Odc,
    Newc,
    Crc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder {
    LittleEndian,
    BigEndian,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub name_size: u32,
    pub file_size: u32,
    pub data_is_scanned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

impl Layout {
    pub fn of(kind: ObjectKind) -> Option<Self> {
        LAYOUT_OF_KIND
            .iter()
            .find(|(claimed, _)| *claimed == kind)
            .map(|(_, layout)| *layout)
    }

    pub const fn header_bytes(self) -> usize {
        match self {
            Self::OldBinary => OLD_BINARY_HEADER_BYTES,
            Self::Odc => ODC_HEADER_BYTES,
            Self::Newc | Self::Crc => NEWC_HEADER_BYTES,
        }
    }

    pub fn magic_is_zero(self, header: &[u8]) -> bool {
        let magic_bytes = match self {
            Self::OldBinary => 2,
            Self::Odc | Self::Newc | Self::Crc => ODC_MAGIC.len(),
        };
        header
            .get(..magic_bytes)
            .is_some_and(|magic| magic.iter().all(|byte| *byte == 0))
    }

    pub fn parse(self, header: &[u8]) -> Result<Header, Unreadable> {
        match self {
            Self::OldBinary => old_binary(header),
            Self::Odc => odc(header),
            Self::Newc => newc(header, NEWC_MAGIC),
            Self::Crc => newc(header, CRC_MAGIC),
        }
    }

    pub fn bytes_after_the_name(self, name_size: u32, read: u32) -> u32 {
        let past_the_name = name_size.wrapping_sub(read);
        match self {
            Self::OldBinary => past_the_name.wrapping_add(name_size % 2),
            Self::Odc => past_the_name,
            Self::Newc | Self::Crc => {
                let name_part =
                    usize::try_from(name_size).map_or(0, |size| size % NAME_PADDING_MULTIPLE);
                let residue = NEWC_HEADER_BYTES.wrapping_add(name_part) % NAME_PADDING_MULTIPLE;
                let padding = u32::try_from(
                    NAME_PADDING_MULTIPLE.wrapping_sub(residue) % NAME_PADDING_MULTIPLE,
                )
                .unwrap_or(0);
                if read < name_size {
                    name_size.wrapping_add(padding).wrapping_sub(read)
                } else {
                    padding
                }
            }
        }
    }

    pub fn data_with_padding(self, file_size: u32) -> u32 {
        match self {
            Self::OldBinary => file_size.wrapping_add(file_size % 2),
            Self::Odc => file_size,
            Self::Newc | Self::Crc => {
                file_size.wrapping_add(file_size.wrapping_neg() % DATA_PADDING_MULTIPLE)
            }
        }
    }
}

impl ByteOrder {
    fn of_the_magic(header: &[u8]) -> Option<Self> {
        match header.get(..2)? {
            magic if magic == OLD_BINARY_MAGIC_LITTLE_ENDIAN => Some(Self::LittleEndian),
            magic if magic == OLD_BINARY_MAGIC_BIG_ENDIAN => Some(Self::BigEndian),
            _ => None,
        }
    }

    fn word_at(self, header: &[u8], at: usize) -> Option<u16> {
        let bytes = header.get(at..at.checked_add(2)?)?;
        let pair: [u8; 2] = bytes.try_into().ok()?;
        Some(match self {
            Self::LittleEndian => u16::from_le_bytes(pair),
            Self::BigEndian => u16::from_be_bytes(pair),
        })
    }
}

fn old_binary(header: &[u8]) -> Result<Header, Unreadable> {
    let order = ByteOrder::of_the_magic(header).ok_or(Unreadable)?;
    let word = |at: usize| order.word_at(header, at).ok_or(Unreadable);
    let high = word(OLD_BINARY_FILE_SIZE_AT)?;
    let low = word(OLD_BINARY_FILE_SIZE_AT.wrapping_add(2))?;
    Ok(Header {
        name_size: u32::from(word(OLD_BINARY_NAME_SIZE_AT)?),
        file_size: u32::from(high).wrapping_shl(16) | u32::from(low),
        data_is_scanned: word(OLD_BINARY_MODE_AT)? & FILE_TYPE_MASK == REGULAR_FILE_TYPE,
    })
}

fn odc(header: &[u8]) -> Result<Header, Unreadable> {
    if header.get(..ODC_MAGIC.len()) != Some(ODC_MAGIC) {
        return Err(Unreadable);
    }
    Ok(Header {
        name_size: octal(digits(header, ODC_NAME_SIZE_AT, ODC_NAME_SIZE_DIGITS))
            .ok_or(Unreadable)?,
        file_size: octal(digits(header, ODC_FILE_SIZE_AT, ODC_FILE_SIZE_DIGITS))
            .ok_or(Unreadable)?,
        data_is_scanned: true,
    })
}

fn newc(header: &[u8], magic: &[u8]) -> Result<Header, Unreadable> {
    if header.get(..magic.len()) != Some(magic) {
        return Err(Unreadable);
    }
    Ok(Header {
        name_size: hexadecimal(digits(header, NEWC_NAME_SIZE_AT, NEWC_NUMBER_DIGITS))
            .ok_or(Unreadable)?,
        file_size: hexadecimal(digits(header, NEWC_FILE_SIZE_AT, NEWC_NUMBER_DIGITS))
            .ok_or(Unreadable)?,
        data_is_scanned: true,
    })
}

fn digits(header: &[u8], at: usize, count: usize) -> &[u8] {
    at.checked_add(count)
        .and_then(|end| header.get(at..end))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn a_newc_name_is_padded_so_the_data_starts_on_a_multiple_of_four() {
        assert_eq!(Layout::Newc.bytes_after_the_name(6, 6), 0);
        assert_eq!(Layout::Newc.bytes_after_the_name(5, 5), 1);
        assert_eq!(Layout::Newc.bytes_after_the_name(8, 8), 2);
        assert_eq!(Layout::Odc.bytes_after_the_name(5, 5), 0);
        assert_eq!(Layout::OldBinary.bytes_after_the_name(5, 5), 1);
    }

    #[test]
    fn the_rest_of_a_name_longer_than_what_is_read_is_skipped() {
        assert_eq!(Layout::Odc.bytes_after_the_name(600, 513), 87);
        assert_eq!(Layout::OldBinary.bytes_after_the_name(601, 513), 89);
        assert_eq!(Layout::Newc.bytes_after_the_name(600, 513), 87 + 2);
    }

    #[test]
    fn a_size_near_the_top_of_thirty_two_bits_wraps_the_padding_to_nothing() {
        assert_eq!(Layout::OldBinary.data_with_padding(u32::MAX), 0);
        assert_eq!(Layout::Newc.data_with_padding(u32::MAX), 0);
        assert_eq!(Layout::Newc.data_with_padding(u32::MAX - 2), 0);
        assert_eq!(
            Layout::OldBinary.data_with_padding(u32::MAX - 2),
            u32::MAX - 1
        );
        assert_eq!(Layout::Odc.data_with_padding(u32::MAX), u32::MAX);
    }

    #[test]
    fn data_is_padded_to_the_multiple_each_layout_keeps() {
        assert_eq!(Layout::OldBinary.data_with_padding(7), 8);
        assert_eq!(Layout::Odc.data_with_padding(7), 7);
        assert_eq!(Layout::Crc.data_with_padding(7), 8);
        assert_eq!(Layout::Crc.data_with_padding(8), 8);
    }

    #[test]
    fn an_old_binary_header_is_read_in_the_byte_order_of_its_magic() {
        let mut little = [0u8; 26];
        little[..2].copy_from_slice(&[0xc7, 0x71]);
        little[6..8].copy_from_slice(&0o100_644u16.to_le_bytes());
        little[20..22].copy_from_slice(&6u16.to_le_bytes());
        little[22..24].copy_from_slice(&1u16.to_le_bytes());
        little[24..26].copy_from_slice(&2u16.to_le_bytes());
        let mut big = little;
        big[..2].copy_from_slice(&[0x71, 0xc7]);
        big[6..8].copy_from_slice(&0o100_644u16.to_be_bytes());
        big[20..22].copy_from_slice(&6u16.to_be_bytes());
        big[22..24].copy_from_slice(&1u16.to_be_bytes());
        big[24..26].copy_from_slice(&2u16.to_be_bytes());
        let expected = Header {
            name_size: 6,
            file_size: 65_538,
            data_is_scanned: true,
        };
        assert_eq!(Layout::OldBinary.parse(&little), Ok(expected));
        assert_eq!(Layout::OldBinary.parse(&big), Ok(expected));
    }

    #[test]
    fn an_old_binary_entry_that_is_not_a_regular_file_has_its_data_left_unscanned() {
        let mut header = [0u8; 26];
        header[..2].copy_from_slice(&[0xc7, 0x71]);
        header[6..8].copy_from_slice(&0o120_777u16.to_le_bytes());
        assert_eq!(
            Layout::OldBinary
                .parse(&header)
                .map(|header| header.data_is_scanned),
            Ok(false)
        );
    }

    #[test]
    fn a_header_with_another_layouts_magic_cannot_be_read() {
        let mut header = [b'0'; 110];
        header[..6].copy_from_slice(b"070701");
        assert!(Layout::Newc.parse(&header).is_ok());
        assert_eq!(Layout::Crc.parse(&header), Err(Unreadable));
        assert_eq!(Layout::Odc.parse(&header), Err(Unreadable));
    }

    #[test]
    fn a_zero_magic_is_the_whole_magic_of_the_layout_never_only_its_first_byte() {
        assert!(Layout::Odc.magic_is_zero(&[0; 6]));
        assert!(Layout::Newc.magic_is_zero(&[0, 0, 0, 0, 0, 0, 7]));
        assert!(!Layout::Odc.magic_is_zero(&[0, b'7', 0, 0, 0, 0]));
        assert!(!Layout::Crc.magic_is_zero(&[0, 0, 0, 0, 0, b'1']));
        assert!(Layout::OldBinary.magic_is_zero(&[0, 0, 1]));
        assert!(!Layout::OldBinary.magic_is_zero(&[0, 1, 0]));
        assert!(!Layout::Odc.magic_is_zero(&[0, 0]));
    }
}
