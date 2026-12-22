use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::zip::catalogue::end_record_at;
use crate::zip::headers::Record;

const END_RECORD_LENGTH: u64 = 22;
const DATA_DESCRIPTOR_MAGIC: [u8; 4] = *b"PK\x07\x08";
const DATA_DESCRIPTOR_LENGTH: u64 = 12;
const SPLIT_ARCHIVE_MARKER: [u8; 4] = *b"PK\x07\x08";
const WAS_TO_BE_SPLIT_MARKER: [u8; 4] = *b"PK00";
const SPLIT_MARKER_LENGTH: u64 = 4;
const ZIP64_END_RECORD_MAGIC: [u8; 4] = *b"PK\x06\x06";
const ZIP64_END_RECORD_FIXED_LENGTH: u64 = 12;
const ZIP64_LOCATOR_MAGIC: [u8; 4] = *b"PK\x06\x07";
const ZIP64_LOCATOR_LENGTH: u64 = 20;
const SIGNING_BLOCK_MAGIC: &[u8] = b"APK Sig Block 42";
const SIGNING_BLOCK_MAGIC_LENGTH: u64 = 16;
const SIGNING_BLOCK_SIZE_LENGTH: u64 = 8;

pub fn split_marker_at_the_start(
    object: &dyn ObjectBytes,
) -> Result<Option<ObjectWindow>, InputError> {
    let marked = starts_with(object, 0, &SPLIT_ARCHIVE_MARKER)?
        || starts_with(object, 0, &WAS_TO_BE_SPLIT_MARKER)?;
    Ok(marked.then_some(ObjectWindow {
        offset: 0,
        length: SPLIT_MARKER_LENGTH,
    }))
}

pub fn data_descriptor_of(
    object: &dyn ObjectBytes,
    record: &Record,
) -> Result<Option<ObjectWindow>, InputError> {
    let Some(at) = record.data_descriptor_at() else {
        return Ok(None);
    };
    let marked = starts_with(object, at, &DATA_DESCRIPTOR_MAGIC)?;
    Ok(Some(ObjectWindow {
        offset: at,
        length: if marked {
            DATA_DESCRIPTOR_LENGTH.saturating_add(4)
        } else {
            DATA_DESCRIPTOR_LENGTH
        },
    }))
}

pub fn archive_end(object: &dyn ObjectBytes) -> Result<Option<u64>, InputError> {
    let Some(end_record) = end_record_at(object)? else {
        return Ok(None);
    };
    Ok(Some(end_record.at.saturating_add(end_record.length)))
}

pub fn signing_block_before(
    object: &dyn ObjectBytes,
    central_directory_at: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    let Some(magic_at) = central_directory_at.checked_sub(SIGNING_BLOCK_MAGIC_LENGTH) else {
        return Ok(None);
    };
    if !starts_with(object, magic_at, SIGNING_BLOCK_MAGIC)? {
        return Ok(None);
    }
    let Some(size_at) = magic_at.checked_sub(SIGNING_BLOCK_SIZE_LENGTH) else {
        return Ok(None);
    };
    let Some(size) = u64_at(object, size_at)? else {
        return Ok(None);
    };
    let Some(start) = central_directory_at
        .checked_sub(size)
        .and_then(|after_the_first_size| {
            after_the_first_size.checked_sub(SIGNING_BLOCK_SIZE_LENGTH)
        })
    else {
        return Ok(None);
    };
    Ok(
        (u64_at(object, start)? == Some(size)).then_some(ObjectWindow {
            offset: start,
            length: central_directory_at.saturating_sub(start),
        }),
    )
}

pub fn zip64_records_from(
    object: &dyn ObjectBytes,
    at: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    let mut end = at;
    if starts_with(object, end, &ZIP64_END_RECORD_MAGIC)?
        && let Some(size) = u64_at(object, end.saturating_add(4))?
    {
        end = end
            .saturating_add(ZIP64_END_RECORD_FIXED_LENGTH)
            .saturating_add(size);
    }
    if starts_with(object, end, &ZIP64_LOCATOR_MAGIC)? {
        end = end.saturating_add(ZIP64_LOCATOR_LENGTH);
    }
    Ok((end > at).then_some(ObjectWindow {
        offset: at,
        length: end.saturating_sub(at),
    }))
}

pub const fn end_record_length(comment_length: u64) -> u64 {
    END_RECORD_LENGTH.saturating_add(comment_length)
}

fn starts_with(object: &dyn ObjectBytes, at: u64, magic: &[u8]) -> Result<bool, InputError> {
    let length = u64::try_from(magic.len()).unwrap_or(u64::MAX);
    Ok(read_within(object, at, length)?.as_deref() == Some(magic))
}

fn u64_at(object: &dyn ObjectBytes, at: u64) -> Result<Option<u64>, InputError> {
    Ok(read_within(object, at, 8)?.map(|bytes| {
        let fields = Fields::of(&bytes);
        u64::from(fields.u32_at(0)) | u64::from(fields.u32_at(4)) << 32
    }))
}
