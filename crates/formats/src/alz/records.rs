use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

pub const ARCHIVE: u32 = 0x015a_4c41;
pub const MEMBER: u32 = 0x015a_4c42;
pub const CENTRAL_PART: u32 = 0x015a_4c43;
pub const END: u32 = 0x025a_4c43;
pub const END_OF_A_VOLUME: u32 = 0x035a_4c43;

pub const SIGNATURE_BYTES: u64 = 4;
pub const ARCHIVE_HEADER_BYTES: u64 = 8;
pub const CENTRAL_PART_BYTES: u64 = 8;
const VOLUME_NUMBER_AT: u64 = 6;
const FIRST_VOLUME: [u8; 2] = [0, 0];
const ENCRYPTION_HEADER_BYTES: u64 = 12;
const UNITS_FOR_A_RECORD: u64 = 64;
const UNITS_FOR_A_BYTE_OF_A_NAME: u64 = 2;

const DIRECTORY: u8 = 0x10;
const ENCRYPTED: u8 = 0x01;
const SIZES_FOLLOW_THE_DATA: u8 = 0x08;

pub const STORED: u8 = 0;
pub const BZIP2: u8 = 1;
pub const DEFLATE: u8 = 2;

const LARGEST_WIDTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub name: ObjectWindow,
    pub is_directory: bool,
    pub is_encrypted: bool,
    pub sizes_follow_the_data: bool,
    pub method: u8,
    pub crc: u32,
    pub packed: u64,
    pub unpacked: u64,
    pub data_at: u64,
}

impl Member {
    pub fn data_in(&self, archive: &Object<'_>) -> ObjectWindow {
        ObjectWindow {
            offset: self.data_at,
            length: archive
                .length()
                .saturating_sub(self.data_at)
                .min(self.packed),
        }
    }

    pub fn is_cut_short_in(&self, archive: &Object<'_>) -> bool {
        self.data_at
            .checked_add(self.packed)
            .is_none_or(|end| end > archive.length())
    }

    pub const fn is_extracted_by_the_reference(&self) -> bool {
        !self.is_directory
            && !self.is_encrypted
            && !self.sizes_follow_the_data
            && matches!(self.method, STORED | BZIP2 | DEFLATE)
    }
}

pub fn signature_at(archive: &Object<'_>, at: u64) -> Result<Option<u32>, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
    Ok(bytes_at(archive, at)?.map(u32::from_le_bytes))
}

pub fn member_at(archive: &Object<'_>, at: u64) -> Result<Option<Member>, InputError> {
    let head_at = at.saturating_add(SIGNATURE_BYTES);
    let Some([name_low, name_high, attributes, _, _, _, _, descriptor, _]) =
        bytes_at::<9>(archive, head_at)?
    else {
        return Ok(None);
    };
    let name_length = u64::from(u16::from_le_bytes([name_low, name_high]));
    if name_length == 0 {
        return Ok(None);
    }
    let sizes_at = head_at.saturating_add(9);
    let Some(Sizes {
        method,
        crc,
        packed,
        unpacked,
        ends_at,
    }) = sizes_at_width(archive, sizes_at, descriptor >> 4)?
    else {
        return Ok(None);
    };
    let name = ObjectWindow {
        offset: ends_at,
        length: name_length,
    };
    let is_encrypted = descriptor & ENCRYPTED != 0;
    let data_at = name.end().saturating_add(if is_encrypted {
        ENCRYPTION_HEADER_BYTES
    } else {
        0
    });
    if data_at > archive.length() || data_at.checked_add(packed).is_none() {
        return Ok(None);
    }
    Ok(Some(Member {
        name,
        is_directory: attributes & DIRECTORY != 0,
        is_encrypted,
        sizes_follow_the_data: descriptor & SIZES_FOLLOW_THE_DATA != 0,
        method,
        crc,
        packed,
        unpacked,
        data_at,
    }))
}

pub fn belongs_to_several_volumes(archive: &Object<'_>) -> Result<bool, InputError> {
    let number: Option<[u8; 2]> = bytes_at(archive, VOLUME_NUMBER_AT)?;
    if number.is_some_and(|number| number != FIRST_VOLUME) {
        return Ok(true);
    }
    let last = archive.length().saturating_sub(SIGNATURE_BYTES);
    Ok(signature_at(archive, last)? == Some(END_OF_A_VOLUME))
}

pub fn name_of(archive: &Object<'_>, member: &Member) -> Result<Vec<u8>, InputError> {
    archive.work().charge_within_the_budget(
        member
            .name
            .length
            .saturating_mul(UNITS_FOR_A_BYTE_OF_A_NAME),
    )?;
    let mut bytes = vec![0u8; usize::try_from(member.name.length).unwrap_or(0)];
    archive.read_at(member.name.offset, &mut bytes)?;
    Ok(bytes)
}

struct Sizes {
    method: u8,
    crc: u32,
    packed: u64,
    unpacked: u64,
    ends_at: u64,
}

fn sizes_at_width(archive: &Object<'_>, at: u64, width: u8) -> Result<Option<Sizes>, InputError> {
    if width == 0 {
        return Ok(Some(Sizes {
            method: STORED,
            crc: 0,
            packed: 0,
            unpacked: 0,
            ends_at: at,
        }));
    }
    if !matches!(width, 1 | 2 | 4 | 8) {
        return Ok(None);
    }
    let Some([method, _, crc @ ..]) = bytes_at::<6>(archive, at)? else {
        return Ok(None);
    };
    let packed_at = at.saturating_add(6);
    let unpacked_at = packed_at.saturating_add(u64::from(width));
    let (Some(packed), Some(unpacked)) = (
        number_at(archive, packed_at, width)?,
        number_at(archive, unpacked_at, width)?,
    ) else {
        return Ok(None);
    };
    Ok(Some(Sizes {
        method,
        crc: u32::from_le_bytes(crc),
        packed,
        unpacked,
        ends_at: unpacked_at.saturating_add(u64::from(width)),
    }))
}

fn number_at(archive: &Object<'_>, at: u64, width: u8) -> Result<Option<u64>, InputError> {
    let length = u64::from(width);
    if at
        .checked_add(length)
        .is_none_or(|end| end > archive.length())
    {
        return Ok(None);
    }
    let mut bytes = [0u8; LARGEST_WIDTH];
    let Some(into) = bytes.get_mut(..usize::from(width)) else {
        return Ok(None);
    };
    archive.read_at(at, into)?;
    Ok(Some(u64::from_le_bytes(bytes)))
}

fn bytes_at<const LENGTH: usize>(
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
