use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::PackingLayout;
use crate::little_endian::read_within;
use crate::object::Object;

const STUB: [u8; 13] = [
    0x9c, 0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xb8, 0x07, 0x00, 0x00, 0x00,
];
const JUMP_TO_THE_STUB: u8 = 0xe9;
const JUMP_BYTES: u32 = 5;
const STUB_BYTES_READ: u64 = 24;
const LEAST_ENTRY_BYTES: u64 = 200;
const LOADER_DISTANCE_AT: usize = 17;
const LOADER_DISTANCE_FROM: u32 = 0x54;
const WORD_BYTES: u64 = 4;
const HEADER_BYTES_READ: u64 = 20;
const SKIPPED_ZERO_WORD: u32 = 4;
const PROPERTIES_AT: usize = 0;
const SOURCE_END_AT: usize = 5;
const UNPACKED_LENGTH_AT: usize = 9;
const SOURCE_END_ROUNDING: u32 = 0xff;
const ORIGINAL_ENTRY_JUMP_FROM_THE_STUB: u32 = 0x27a;
pub const STREAM_AT: u32 = 13;

pub struct Stub {
    at: u32,
    address: u32,
    bytes: Vec<u8>,
}

pub struct PackerData {
    pub at: u32,
    pub properties: u8,
    pub source_end: u32,
    pub unpacked_length: u32,
}

impl PackerData {
    pub const fn mapped_source_bytes(&self) -> u32 {
        self.source_end | SOURCE_END_ROUNDING
    }
}

pub fn reaches_the_last_packer(object: &Object<'_>, layout: &PackingLayout) -> bool {
    object
        .length()
        .saturating_sub(u64::from(layout.entry_point))
        >= LEAST_ENTRY_BYTES
}

pub fn recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<Option<Stub>, InputError> {
    let Some(entry) = read_within(object, u64::from(layout.entry_point), STUB_BYTES_READ)? else {
        return Ok(None);
    };
    let (at, address, bytes) = if entry.first() == Some(&JUMP_TO_THE_STUB) {
        let Some(address) = word_at(&entry, 1).map(|jump| {
            jump.wrapping_add(layout.entry_point_address)
                .wrapping_add(JUMP_BYTES)
        }) else {
            return Ok(None);
        };
        let Some(at) = layout.file_offset(address) else {
            return Ok(None);
        };
        let Some(bytes) = read_within(object, u64::from(at), STUB_BYTES_READ)? else {
            return Ok(None);
        };
        (at, address, bytes)
    } else {
        (layout.entry_point, layout.entry_point_address, entry)
    };
    if !bytes.starts_with(&STUB) {
        return Ok(None);
    }
    Ok(Some(Stub { at, address, bytes }))
}

pub fn packer_data(object: &Object<'_>, stub: &Stub) -> Result<Option<PackerData>, InputError> {
    let Some(loader_distance) = word_at(&stub.bytes, LOADER_DISTANCE_AT) else {
        return Ok(None);
    };
    let distance_at = stub
        .at
        .wrapping_sub(LOADER_DISTANCE_FROM.wrapping_sub(loader_distance));
    let Some(distance) = read_within(object, u64::from(distance_at), WORD_BYTES)? else {
        return Ok(None);
    };
    let Some(distance) = word_at(&distance, 0) else {
        return Ok(None);
    };
    let at = stub.at.wrapping_add(distance);
    let Some(header) = read_within(object, u64::from(at), HEADER_BYTES_READ)? else {
        return Ok(None);
    };
    let (at, header) = if word_at(&header, 0) == Some(0) {
        let skipped = usize::try_from(SKIPPED_ZERO_WORD).unwrap_or(usize::MAX);
        (
            at.wrapping_add(SKIPPED_ZERO_WORD),
            header.get(skipped..).unwrap_or_default(),
        )
    } else {
        (at, header.as_slice())
    };
    let (Some(&properties), Some(source_end), Some(unpacked_length)) = (
        header.get(PROPERTIES_AT),
        word_at(header, SOURCE_END_AT),
        word_at(header, UNPACKED_LENGTH_AT),
    ) else {
        return Ok(None);
    };
    Ok(Some(PackerData {
        at,
        properties,
        source_end,
        unpacked_length,
    }))
}

pub fn original_entry_point(
    object: &Object<'_>,
    layout: &PackingLayout,
    stub: &Stub,
) -> Result<Option<u32>, InputError> {
    let jump_address = stub.address.wrapping_add(ORIGINAL_ENTRY_JUMP_FROM_THE_STUB);
    let Some(jump_at) = layout.file_offset(jump_address) else {
        return Ok(None);
    };
    let Some(jump) = read_within(object, u64::from(jump_at), u64::from(JUMP_BYTES))? else {
        return Ok(None);
    };
    Ok(word_at(&jump, 1)
        .map(|relative| jump_address.wrapping_add(JUMP_BYTES).wrapping_add(relative)))
}

fn word_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}
