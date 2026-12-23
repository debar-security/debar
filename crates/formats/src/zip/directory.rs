use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;

pub const END_RECORD_MAGIC: &[u8] = b"PK\x05\x06";
pub const END_RECORD_LENGTH: u64 = 22;
pub const CENTRAL_RECORD_MAGIC: &[u8] = b"PK\x01\x02";
pub const CENTRAL_RECORD_LENGTH: u64 = 46;
pub const LOCAL_HEADER_MAGIC: &[u8] = b"PK\x03\x04";
pub const MAGIC_LENGTH: u64 = 4;
pub const SIZE_IN_A_ZIP64_FIELD: u32 = 0xffff_ffff;
const LONGEST_COMMENT: u64 = 0xffff;
pub const LOCAL_HEADER_LENGTH: u64 = 30;
pub const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
const START_OF_EVERY_MAGIC: &[u8] = b"PK";
const SEARCHED_WHERE_NO_MEMBER_WAS_FOUND: u64 = 1024;
const UNITS_FOR_A_STRUCTURE_LOOKED_AT: u64 = 40;

pub struct EndRecord {
    pub at: u64,
    volume: u16,
    directory_at: u64,
    directory_length: u64,
}

pub fn may_hold_an_end_record(bytes: &[u8]) -> bool {
    memchr::memmem::find(bytes, END_RECORD_MAGIC).is_some()
}

pub fn last_end_record(archive: &Object<'_>) -> Result<Option<EndRecord>, InputError> {
    end_record_within(archive, END_RECORD_LENGTH.saturating_add(LONGEST_COMMENT))
}

fn end_record_within(archive: &Object<'_>, the_last: u64) -> Result<Option<EndRecord>, InputError> {
    let length = archive.length();
    let start = length.saturating_sub(the_last);
    let Some(tail) = read_within(archive, start, length.saturating_sub(start))? else {
        return Ok(None);
    };
    charge_searched(archive, length.saturating_sub(start))?;
    let records = || {
        memchr::memmem::rfind_iter(&tail, END_RECORD_MAGIC).filter_map(|index| {
            let record = tail.get(index..)?;
            let fixed = usize::try_from(END_RECORD_LENGTH).ok()?;
            let fields = Fields::of(record.get(..fixed)?);
            let comment = usize::from(fields.u16_at(20));
            let end_record = EndRecord {
                at: start.saturating_add(as_offset(index)),
                volume: fields.u16_at(4),
                directory_at: u64::from(fields.u32_at(16)),
                directory_length: u64::from(fields.u32_at(12)),
            };
            Some((end_record, record.len() >= fixed.saturating_add(comment)))
        })
    };
    let found = records()
        .find(|(_, holds_its_comment)| *holds_its_comment)
        .or_else(|| records().next())
        .map(|(end_record, _)| end_record);
    Ok(found)
}

pub struct Directory {
    pub starts_at: u64,
    pub offsets_are_short_by: u64,
}

pub fn directory_of(
    archive: &Object<'_>,
    end_record: &EndRecord,
) -> Result<Option<Directory>, InputError> {
    let before_the_end_record = end_record.at.checked_sub(end_record.directory_length);
    for starts_at in [Some(end_record.directory_at), before_the_end_record]
        .into_iter()
        .flatten()
    {
        if magic_at(archive, starts_at)?.as_deref() == Some(CENTRAL_RECORD_MAGIC) {
            return Ok(Some(Directory {
                starts_at,
                offsets_are_short_by: starts_at.saturating_sub(end_record.directory_at),
            }));
        }
    }
    Ok(None)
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

pub fn magic_at(archive: &Object<'_>, at: u64) -> Result<Option<Vec<u8>>, InputError> {
    read_within(archive, at, MAGIC_LENGTH)
}

pub fn as_offset(index: usize) -> u64 {
    u64::try_from(index).unwrap_or(u64::MAX)
}

pub fn lists_what_is_not_there(
    object: &Object<'_>,
    members_found_at: &[u64],
) -> Result<Option<u64>, InputError> {
    let end_record = if members_found_at.is_empty() {
        end_record_within(object, SEARCHED_WHERE_NO_MEMBER_WAS_FOUND)?
    } else {
        last_end_record(object)?
    };
    let Some(end_record) = end_record else {
        return Ok(None);
    };
    let starts_inside_a_member = end_record.volume > 0
        && read_within(object, 0, 2)?.is_none_or(|start| start != START_OF_EVERY_MAGIC);
    if starts_inside_a_member {
        return Ok(Some(end_record.at));
    }
    let Some(directory) = directory_of(object, &end_record)? else {
        return Ok(None);
    };
    let listed = listed_in(object, &directory, &end_record, members_found_at)?;
    let archive_starts_at = directory
        .starts_at
        .saturating_sub(end_record.directory_at)
        .saturating_sub(room_for_bytes_put_between(end_record.directory_at));
    let found = members_found_at
        .iter()
        .filter(|at| (archive_starts_at..directory.starts_at).contains(at))
        .count();
    let as_many_are_there = u64::try_from(found).unwrap_or(u64::MAX) >= listed.holding_something;
    let one_is_not_where_others_are = listed.there > 0 && listed.one_is_not_there;
    Ok(
        (!as_many_are_there || one_is_not_where_others_are || listed.one_is_not_as_its_header_says)
            .then_some(directory.starts_at),
    )
}

const fn room_for_bytes_put_between(archive_bytes: u64) -> u64 {
    archive_bytes / 1024
}

struct Listed {
    holding_something: u64,
    there: u64,
    one_is_not_there: bool,
    one_is_not_as_its_header_says: bool,
}

fn listed_in(
    object: &Object<'_>,
    directory: &Directory,
    end_record: &EndRecord,
    members_found_at: &[u64],
) -> Result<Listed, InputError> {
    let mut listed = Listed {
        holding_something: 0,
        there: 0,
        one_is_not_there: false,
        one_is_not_as_its_header_says: false,
    };
    let mut at = directory.starts_at;
    while let Some(fixed) = read_within(object, at, CENTRAL_RECORD_LENGTH)?
        && fixed.starts_with(CENTRAL_RECORD_MAGIC)
    {
        charge_a_structure(object)?;
        let central = Fields::of(&fixed);
        let holds_something = central.u32_at(20) > 0 && central.u32_at(24) > 0;
        let in_this_volume = central.u16_at(34) == end_record.volume;
        let local_header_at =
            u64::from(central.u32_at(42)).saturating_add(directory.offsets_are_short_by);
        let found_there = members_found_at.binary_search(&local_header_at).is_ok();
        if found_there {
            listed.there = listed.there.saturating_add(1);
        }
        if holds_something && in_this_volume {
            listed.holding_something = listed.holding_something.saturating_add(1);
            listed.one_is_not_there |= !found_there;
            listed.one_is_not_as_its_header_says |=
                read_within(object, local_header_at, LOCAL_HEADER_LENGTH)?.is_some_and(|local| {
                    local.starts_with(LOCAL_HEADER_MAGIC)
                        && !headers_agree(&Fields::of(&local), &central)
                });
        }
        at = at.saturating_add(central_record_length(&central));
    }
    Ok(listed)
}

fn headers_agree(local: &Fields<'_>, central: &Fields<'_>) -> bool {
    let sizes_come_later = local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0;
    local.u16_at(26) == central.u16_at(28)
        && local.u16_at(8) == central.u16_at(10)
        && (sizes_come_later
            || (local.u32_at(18) == central.u32_at(20) && local.u32_at(22) == central.u32_at(24)))
}
