use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const ARCHIVE: u32 = 0x4147_4745;
pub const FILE: u32 = 0x0a85_90e3;
pub const BLOCK: u32 = 0x02b5_0c13;
pub const END: u32 = 0x08e2_8222;
pub const ENCRYPTION: u32 = 0x08d1_470f;
pub const WINDOWS_INFORMATION: u32 = 0x2c86_950b;
pub const UNIX_INFORMATION: u32 = 0x1ee9_22e5;
pub const FILE_NAME: u32 = 0x0a85_91ac;
pub const COMMENT: u32 = 0x04c6_3672;
pub const SPLIT: u32 = 0x24f5_a262;
pub const SOLID: u32 = 0x24e5_a060;
pub const DUMMY: u32 = 0x0746_3307;

pub const MAGIC_BYTES: u64 = 4;
pub const ARCHIVE_HEADER_BYTES: u64 = 14;
pub const FILE_HEADER_BYTES: u64 = 16;
pub const BLOCK_HEADER_BYTES: u64 = 18;
pub const SPLIT_FIELD_BYTES: u64 = 8;
const FIELD_MAGIC_AND_FLAGS: u64 = 5;
const SHORT_SIZE: u64 = 2;
const LONG_SIZE: u64 = 4;
const UNITS_FOR_A_RECORD: u64 = 32;

const SIZE_IN_FOUR_BYTES: u8 = 0x01;
const ENCRYPTED: u8 = 0x04;
const NAMES_A_CODE_PAGE: u8 = 0x08;
const NAMES_A_PARENT: u8 = 0x10;

pub fn bytes_at<const LENGTH: usize>(
    archive: &Object<'_>,
    at: u64,
) -> Result<Option<[u8; LENGTH]>, InputError> {
    let mut bytes = [0u8; LENGTH];
    if at
        .checked_add(bytes.length())
        .is_none_or(|end| end > archive.length())
    {
        return Ok(None);
    }
    archive.read_at(at, &mut bytes)?;
    Ok(Some(bytes))
}

pub fn magic_at(archive: &Object<'_>, at: u64) -> Result<Option<u32>, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
    Ok(bytes_at(archive, at)?.map(u32::from_le_bytes))
}

pub fn holds(archive: &Object<'_>, at: u64, length: u64) -> bool {
    length > 0
        && at
            .checked_add(length)
            .is_some_and(|end| end <= archive.length())
}

pub fn left_from(archive: &Object<'_>, at: u64) -> ObjectWindow {
    ObjectWindow {
        offset: at,
        length: archive.length().saturating_sub(at),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldHead {
    pub magic: u32,
    pub size: u32,
    pub data_at: u64,
    flags: u8,
}

impl FieldHead {
    pub const fn is_encrypted(&self) -> bool {
        self.flags & ENCRYPTED != 0
    }

    pub const fn names_a_code_page(&self) -> bool {
        self.flags & NAMES_A_CODE_PAGE != 0
    }

    pub const fn names_a_parent(&self) -> bool {
        self.flags & NAMES_A_PARENT != 0
    }

    pub fn data(&self) -> ObjectWindow {
        ObjectWindow {
            offset: self.data_at,
            length: u64::from(self.size),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldRead {
    Head(FieldHead),
    CutShort { read_up_to: u64 },
}

pub fn field_head_at(archive: &Object<'_>, at: u64) -> Result<FieldRead, InputError> {
    let Some([a, b, c, d, flags]) = bytes_at(archive, at)? else {
        return Ok(FieldRead::CutShort { read_up_to: at });
    };
    let size_at = at.saturating_add(FIELD_MAGIC_AND_FLAGS);
    let (size, size_bytes) = if flags & SIZE_IN_FOUR_BYTES == 0 {
        let size = bytes_at(archive, size_at)?;
        (size.map(u16::from_le_bytes).map(u32::from), SHORT_SIZE)
    } else {
        (
            bytes_at(archive, size_at)?.map(u32::from_le_bytes),
            LONG_SIZE,
        )
    };
    Ok(size.map_or(
        FieldRead::CutShort {
            read_up_to: size_at,
        },
        |size| {
            FieldRead::Head(FieldHead {
                magic: u32::from_le_bytes([a, b, c, d]),
                size,
                data_at: size_at.saturating_add(size_bytes),
                flags,
            })
        },
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHead {
    pub record_at: u64,
    pub length: u64,
}

pub fn file_head_at(archive: &Object<'_>, at: u64) -> Result<Option<FileHead>, InputError> {
    let length_at = at.saturating_add(FILE_HEADER_BYTES.saturating_sub(8));
    Ok(bytes_at(archive, length_at)?.map(|length| FileHead {
        record_at: at,
        length: u64::from_le_bytes(length),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub method: u8,
    pub unpacked: u64,
    pub crc: u32,
    pub packed: u64,
    pub data_at: u64,
}

impl Block {
    pub fn data_present_in(&self, archive: &Object<'_>) -> ObjectWindow {
        let left = left_from(archive, self.data_at);
        ObjectWindow {
            offset: self.data_at,
            length: left.length.min(self.packed),
        }
    }

    pub fn is_cut_short_in(&self, archive: &Object<'_>) -> bool {
        self.data_present_in(archive).length < self.packed
    }
}

pub fn block_at(archive: &Object<'_>, at: u64) -> Result<Option<Block>, InputError> {
    let Some(header) = bytes_at::<22>(archive, at)? else {
        return Ok(None);
    };
    let fields = Fields::of(&header);
    if fields.u32_at(18) != END {
        return Ok(None);
    }
    let [_, _, _, _, method, ..] = header;
    Ok(Some(Block {
        method,
        unpacked: u64::from(fields.u32_at(6)),
        packed: u64::from(fields.u32_at(10)),
        crc: fields.u32_at(14),
        data_at: at
            .saturating_add(BLOCK_HEADER_BYTES)
            .saturating_add(MAGIC_BYTES),
    }))
}

pub fn bytes_that_must_follow(method: u8) -> Option<u32> {
    match method {
        0 => Some(16),
        1 | 5 | 0x10 => Some(20),
        2 | 6 | 0x20 => Some(28),
        _ => None,
    }
}
