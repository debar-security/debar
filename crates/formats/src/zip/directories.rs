use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;

pub const END_RECORD_MAGIC: &[u8] = b"PK\x05\x06";
pub const END_RECORD_LENGTH: u64 = 22;
pub const ZIP64_END_RECORD_MAGIC: &[u8] = b"PK\x06\x06";
pub const ZIP64_END_RECORD_LENGTH: u64 = 56;
const LENGTH_A_ZIP64_RECORD_DOES_NOT_COUNT: u64 = 12;
pub const ZIP64_END_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
pub const ZIP64_END_LOCATOR_LENGTH: u64 = 20;
pub const CENTRAL_RECORD_MAGIC: &[u8] = b"PK\x01\x02";
pub const CENTRAL_RECORD_LENGTH: u64 = 46;
pub const LOCAL_HEADER_MAGIC: &[u8] = b"PK\x03\x04";
pub const LOCAL_HEADER_LENGTH: u64 = 30;
pub const SIZE_IN_A_ZIP64_FIELD: u32 = 0xffff_ffff;
pub const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
const UNITS_FOR_A_STRUCTURE_LOOKED_AT: u64 = 40;
const SEARCHED_AT_ONCE: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRecord {
    pub at: u64,
    pub comment_length: u64,
    pub volume: u16,
    pub lists_in_this_volume: u16,
    pub lists: u16,
    pub directory_said_to_start_at: u32,
    pub directory_length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WideEndRecord {
    pub at: u64,
    pub ends_at: u64,
    pub lists: u64,
    pub directory_said_to_start_at: u64,
    pub directory_length: u64,
}

impl EndRecord {
    pub fn at_the_start_of(bytes: &[u8], at: u64) -> Option<Self> {
        let fields = Fields::of(bytes.get(..usize::try_from(END_RECORD_LENGTH).ok()?)?);
        Some(Self {
            at,
            comment_length: u64::from(fields.u16_at(20)),
            volume: fields.u16_at(4),
            lists_in_this_volume: fields.u16_at(8),
            lists: fields.u16_at(10),
            directory_said_to_start_at: fields.u32_at(16),
            directory_length: fields.u32_at(12),
        })
    }

    pub const fn ends_at(&self) -> u64 {
        self.at
            .saturating_add(END_RECORD_LENGTH)
            .saturating_add(self.comment_length)
    }
}

pub fn the_end_record_the_reference_reads(
    object: &dyn ObjectBytes,
) -> Result<Option<EndRecord>, InputError> {
    let length = object.length();
    let Some(last_start) = length.checked_sub(END_RECORD_LENGTH) else {
        return Ok(None);
    };
    let magic_length = END_RECORD_MAGIC.length();
    let mut chunk_end = last_start.saturating_add(magic_length);
    while chunk_end > magic_length {
        let chunk_start = chunk_end.saturating_sub(SEARCHED_AT_ONCE).max(1);
        let Some(chunk) = read_within(object, chunk_start, chunk_end.saturating_sub(chunk_start))?
        else {
            return Ok(None);
        };
        for index in memchr::memmem::rfind_iter(&chunk, END_RECORD_MAGIC) {
            let at = chunk_start.saturating_add(as_offset(index));
            let fixed = read_within(object, at, END_RECORD_LENGTH)?.unwrap_or_default();
            let Some(end_record) = EndRecord::at_the_start_of(&fixed, at) else {
                continue;
            };
            if u64::from(end_record.directory_said_to_start_at)
                .saturating_add(CENTRAL_RECORD_LENGTH)
                <= length
            {
                return Ok(Some(end_record));
            }
        }
        if chunk_start <= 1 {
            break;
        }
        chunk_end = chunk_start.saturating_add(magic_length).saturating_sub(1);
    }
    Ok(None)
}

pub fn last_end_record(archive: &Object<'_>) -> Result<Option<EndRecord>, InputError> {
    let mark_length = END_RECORD_MAGIC.length();
    let mut end = archive.length();
    while end >= END_RECORD_LENGTH {
        let start = end.saturating_sub(SEARCHED_AT_ONCE);
        charge_searched(archive, end.saturating_sub(start))?;
        let Some(chunk) = read_within(archive, start, end.saturating_sub(start))? else {
            return Ok(None);
        };
        for index in memchr::memmem::rfind_iter(&chunk, END_RECORD_MAGIC) {
            let at = start.saturating_add(as_offset(index));
            let fixed = read_within(archive, at, END_RECORD_LENGTH)?.unwrap_or_default();
            if let Some(end_record) = EndRecord::at_the_start_of(&fixed, at) {
                return Ok(Some(end_record));
            }
        }
        if start == 0 {
            break;
        }
        end = start.saturating_add(mark_length).saturating_sub(1);
    }
    Ok(None)
}

pub fn wide_end_records_a_locator_leads_to(
    archive: &Object<'_>,
    end_record_at: u64,
) -> Result<Option<Vec<WideEndRecord>>, InputError> {
    let mut found: Vec<WideEndRecord> = Vec::new();
    let Some(locator_at) = end_record_at.checked_sub(ZIP64_END_LOCATOR_LENGTH) else {
        return Ok(None);
    };
    let locator = read_within(archive, locator_at, ZIP64_END_LOCATOR_LENGTH)?.unwrap_or_default();
    if !locator.starts_with(ZIP64_END_LOCATOR_MAGIC) {
        return Ok(None);
    }
    let said_to_be_at = Fields::of(&locator).u64_at(8);
    let right_before = locator_at.checked_sub(ZIP64_END_RECORD_LENGTH);
    for at in [Some(said_to_be_at), right_before].into_iter().flatten() {
        if found.iter().any(|found| found.at == at) {
            continue;
        }
        let record = read_within(archive, at, ZIP64_END_RECORD_LENGTH)?.unwrap_or_default();
        if record.starts_with(ZIP64_END_RECORD_MAGIC) {
            let fields = Fields::of(&record);
            found.push(WideEndRecord {
                at,
                ends_at: at
                    .saturating_add(LENGTH_A_ZIP64_RECORD_DOES_NOT_COUNT)
                    .saturating_add(fields.u64_at(4)),
                lists: fields.u64_at(32),
                directory_said_to_start_at: fields.u64_at(48),
                directory_length: fields.u64_at(40),
            });
        }
    }
    Ok(Some(found))
}

pub fn holds_the_magic(archive: &Object<'_>, at: u64, magic: &[u8]) -> Result<bool, InputError> {
    Ok(read_within(archive, at, magic.length())?.is_some_and(|found| found == magic))
}

pub fn central_record_length(fields: &Fields<'_>) -> u64 {
    [28, 30, 32]
        .iter()
        .fold(CENTRAL_RECORD_LENGTH, |length, at| {
            length.saturating_add(u64::from(fields.u16_at(*at)))
        })
}

pub fn charge_a_structure(archive: &Object<'_>) -> Result<(), InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_STRUCTURE_LOOKED_AT)
}

pub fn charge_searched(archive: &Object<'_>, bytes: u64) -> Result<(), InputError> {
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Searched, bytes)
}

pub fn as_offset(index: usize) -> u64 {
    u64::try_from(index).unwrap_or(u64::MAX)
}
