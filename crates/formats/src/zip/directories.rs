use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::MarksOfMembers;
use crate::object::Object;
use crate::zip::headers::DeclaredSizes;
use crate::zip::listed_sizes::told_by_a_central_record;
use crate::zip::read_in_pieces::ReadInPieces;

pub const END_RECORD_MAGIC: &[u8] = b"PK\x05\x06";
pub const END_RECORD_LENGTH: u64 = 22;
pub const ZIP64_END_RECORD_MAGIC: &[u8] = b"PK\x06\x06";
pub const ZIP64_END_RECORD_LENGTH: u64 = 56;
pub const ZIP64_END_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
pub const ZIP64_END_LOCATOR_LENGTH: u64 = 20;
pub const CENTRAL_RECORD_MAGIC: &[u8] = b"PK\x01\x02";
pub const CENTRAL_RECORD_LENGTH: u64 = 46;
pub const LOCAL_HEADER_MAGIC: &[u8] = b"PK\x03\x04";
pub const LOCAL_HEADER_LENGTH: u64 = 30;
pub const SIZE_IN_A_ZIP64_FIELD: u32 = 0xffff_ffff;
pub const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
const ENCRYPTED: u16 = 0x0001;
const START_OF_EVERY_MAGIC: &[u8] = b"PK";
const LONGEST_COMMENT: u64 = 0xffff;
const LAST_BYTES_SEARCHED_WITHOUT_A_MARK: u64 = 1024;
const UNITS_FOR_A_STRUCTURE_LOOKED_AT: u64 = 40;
const SEARCHED_AT_ONCE: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRecord {
    pub at: u64,
    pub comment_length: u64,
    volume: u16,
    lists: u16,
    claim: Claim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Claim {
    starts_at: u64,
    length: u64,
    ends_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directory {
    pub starts_at: u64,
    said_to_start_at: u64,
}

impl Directory {
    pub fn place_of(&self, listed_at: u64) -> Option<u64> {
        listed_at
            .checked_add(self.starts_at)?
            .checked_sub(self.said_to_start_at)
    }
}

pub struct ToldOf {
    pub end_record: Option<EndRecord>,
    pub directories: Vec<Directory>,
}

impl EndRecord {
    fn at_the_start_of(bytes: &[u8], at: u64) -> Option<(Self, bool)> {
        let fixed = usize::try_from(END_RECORD_LENGTH).ok()?;
        let fields = Fields::of(bytes.get(..fixed)?);
        let comment = fields.u16_at(20);
        let end_record = Self {
            at,
            comment_length: u64::from(comment),
            volume: fields.u16_at(4),
            lists: fields.u16_at(10),
            claim: Claim {
                starts_at: u64::from(fields.u32_at(16)),
                length: u64::from(fields.u32_at(12)),
                ends_at: at,
            },
        };
        let holds_its_comment = bytes.len() >= fixed.saturating_add(usize::from(comment));
        Some((end_record, holds_its_comment))
    }
}

impl ToldOf {
    pub fn lists_members_in_none(&self) -> Option<EndRecord> {
        self.end_record
            .filter(|end_record| end_record.lists > 0 && self.directories.is_empty())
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
            let Some((end_record, _)) = EndRecord::at_the_start_of(&fixed, at) else {
                continue;
            };
            if end_record
                .claim
                .starts_at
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

impl EndRecord {
    pub const fn directory_said_to_start_at(&self) -> u64 {
        self.claim.starts_at
    }

    const fn ends_at(&self) -> u64 {
        self.at
            .saturating_add(END_RECORD_LENGTH)
            .saturating_add(self.comment_length)
    }
}

fn last_end_records(
    archive: &Object<'_>,
    the_last: u64,
) -> Result<[Option<EndRecord>; 2], InputError> {
    let length = archive.length();
    let start = length.saturating_sub(the_last);
    let Some(tail) = read_within(archive, start, length.saturating_sub(start))? else {
        return Ok([None, None]);
    };
    charge_searched(archive, length.saturating_sub(start))?;
    if !may_hold_an_end_record(&tail) {
        return Ok([None, None]);
    }
    let records = || {
        memchr::memmem::rfind_iter(&tail, END_RECORD_MAGIC).filter_map(|index| {
            let at = start.saturating_add(as_offset(index));
            EndRecord::at_the_start_of(tail.get(index..)?, at)
        })
    };
    let last = records().next().map(|(end_record, _)| end_record);
    let last_holding_its_comment = records()
        .find(|(_, holds_its_comment)| *holds_its_comment)
        .map(|(end_record, _)| end_record);
    Ok([last_holding_its_comment, last])
}

pub fn directories_told_of(archive: &Object<'_>) -> Result<ToldOf, InputError> {
    let the_last = END_RECORD_LENGTH.saturating_add(LONGEST_COMMENT);
    directories_told_of_by(archive, last_end_records(archive, the_last)?)
}

fn directories_told_of_by(
    archive: &Object<'_>,
    end_records: [Option<EndRecord>; 2],
) -> Result<ToldOf, InputError> {
    let mut directories: Vec<Directory> = Vec::new();
    for end_record in end_records.into_iter().flatten() {
        let wide = zip64_claim_before(archive, end_record.at)?;
        for claim in [Some(end_record.claim), wide].into_iter().flatten() {
            let ending_where_it_should = claim.ends_at.checked_sub(claim.length);
            for starts_at in [Some(claim.starts_at), ending_where_it_should]
                .into_iter()
                .flatten()
            {
                let told_already = directories.iter().any(|told| told.starts_at == starts_at);
                if !told_already && holds_the_magic(archive, starts_at, CENTRAL_RECORD_MAGIC)? {
                    directories.push(Directory {
                        starts_at,
                        said_to_start_at: claim.starts_at,
                    });
                }
            }
        }
    }
    let [holding_its_comment, last] = end_records;
    Ok(ToldOf {
        end_record: holding_its_comment.or(last),
        directories,
    })
}

fn zip64_claim_before(
    archive: &Object<'_>,
    end_record_at: u64,
) -> Result<Option<Claim>, InputError> {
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
        let record = read_within(archive, at, ZIP64_END_RECORD_LENGTH)?.unwrap_or_default();
        if record.starts_with(ZIP64_END_RECORD_MAGIC) {
            let fields = Fields::of(&record);
            return Ok(Some(Claim {
                starts_at: fields.u64_at(48),
                length: fields.u64_at(40),
                ends_at: at,
            }));
        }
    }
    Ok(None)
}

fn holds_the_magic(archive: &Object<'_>, at: u64, magic: &[u8]) -> Result<bool, InputError> {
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

pub fn may_hold_an_end_record(bytes: &[u8]) -> bool {
    let [before_its_last_byte @ .., its_last_byte] = END_RECORD_MAGIC else {
        return false;
    };
    memchr::memchr_iter(*its_last_byte, bytes).any(|index| {
        bytes
            .get(..index)
            .is_some_and(|before| before.ends_with(before_its_last_byte))
    })
}

pub fn lists_what_is_not_there(
    object: &Object<'_>,
    marks: MarksOfMembers,
    members_accounted_for_at: &[u64],
) -> Result<Option<u64>, InputError> {
    let searched = match marks {
        MarksOfMembers::NoneFound => LAST_BYTES_SEARCHED_WITHOUT_A_MARK,
        MarksOfMembers::Found => END_RECORD_LENGTH.saturating_add(LONGEST_COMMENT),
    };
    let told = directories_told_of_by(object, last_end_records(object, searched)?)?;
    let Some(end_record) = told.end_record else {
        return Ok(None);
    };
    let starts_inside_a_member = end_record.volume > 0
        && !told.directories.is_empty()
        && read_within(object, 0, START_OF_EVERY_MAGIC.length())?
            .is_none_or(|start| start != START_OF_EVERY_MAGIC);
    let ends_the_object = end_record.ends_at() == object.length();
    let lists_members_in_none = ends_the_object && told.lists_members_in_none().is_some();
    if starts_inside_a_member || lists_members_in_none {
        return Ok(Some(end_record.at));
    }
    one_listing_what_was_not_found(object, &told.directories, |from| {
        let next = members_accounted_for_at.partition_point(|found| *found < from);
        members_accounted_for_at.get(next).copied()
    })
}

pub fn one_listing_what_was_not_found(
    archive: &Object<'_>,
    directories: &[Directory],
    next_found_from: impl Fn(u64) -> Option<u64>,
) -> Result<Option<u64>, InputError> {
    for directory in directories {
        if lists_one_not_found(archive, directory, &next_found_from)? {
            return Ok(Some(directory.starts_at));
        }
    }
    Ok(None)
}

struct Placed {
    listed_at: u64,
    found_at: u64,
}

impl Placed {
    const fn as_far_from_it(&self, listed_at: u64) -> u64 {
        listed_at
            .saturating_add(self.found_at)
            .saturating_sub(self.listed_at)
    }
}

fn lists_one_not_found(
    archive: &Object<'_>,
    directory: &Directory,
    next_found_from: &impl Fn(u64) -> Option<u64>,
) -> Result<bool, InputError> {
    let room_for_bytes_put_between = directory.said_to_start_at / 1024;
    let mut last_placed: Option<Placed> = None;
    let mut records = ReadInPieces::of(archive);
    let mut headers = ReadInPieces::of(archive);
    let mut at = directory.starts_at;
    while let Some(record) = records.read::<46>(at)?
        && record.starts_with(CENTRAL_RECORD_MAGIC)
    {
        charge_a_structure(archive)?;
        let central = Fields::of(&record);
        let told = told_by_a_central_record(archive, at, &central)?;
        at = at.saturating_add(central_record_length(&central));
        let Some(listed_at) = told
            .local_header_at
            .and_then(|told_at| directory.place_of(told_at))
        else {
            return Ok(true);
        };
        let (expected_at, looked_for_from) = match &last_placed {
            Some(last) => {
                let expected_at = last.as_far_from_it(listed_at);
                (expected_at, expected_at)
            }
            None => (
                listed_at,
                listed_at.saturating_sub(room_for_bytes_put_between),
            ),
        };
        let mut header_read_at = |at: u64| -> Result<Option<[u8; 30]>, InputError> {
            let header = headers.read::<30>(at)?;
            Ok(header.filter(|header| header.starts_with(LOCAL_HEADER_MAGIC)))
        };
        let (header_at, header) = match (
            header_read_at(expected_at)?,
            next_found_from(looked_for_from),
        ) {
            (None, Some(moved_to))
                if moved_to.abs_diff(listed_at) <= room_for_bytes_put_between =>
            {
                (moved_to, header_read_at(moved_to)?)
            }
            (header, _) => (expected_at, header),
        };
        let holds_something = told
            .sizes
            .is_none_or(|sizes| sizes.compressed > 0 && sizes.real > 0);
        let is_as_listed = match header {
            Some(header) => {
                headers_agree(&Fields::of(&header), &central, told.sizes)
                    && (!holds_something || next_found_from(header_at) == Some(header_at))
            }
            None => !holds_something,
        };
        if !is_as_listed {
            return Ok(true);
        }
        if header.is_some() {
            last_placed = Some(Placed {
                listed_at,
                found_at: header_at,
            });
        }
    }
    Ok(false)
}

fn headers_agree(
    local: &Fields<'_>,
    central: &Fields<'_>,
    told_sizes: Option<DeclaredSizes>,
) -> bool {
    let local_sizes = DeclaredSizes {
        compressed: u64::from(local.u32_at(18)),
        real: u64::from(local.u32_at(22)),
    };
    let sizes_come_elsewhere = local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0
        || [18, 22]
            .map(|size| local.u32_at(size))
            .contains(&SIZE_IN_A_ZIP64_FIELD);
    local.u16_at(26) == central.u16_at(28)
        && local.u16_at(8) == central.u16_at(10)
        && (local.u16_at(6) ^ central.u16_at(8)) & ENCRYPTED == 0
        && (sizes_come_elsewhere || told_sizes == Some(local_sizes))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;

    use super::*;

    fn units_to_check(listed: usize) -> u64 {
        let member = [LOCAL_HEADER_MAGIC, &[0; 26]].concat();
        let directory = [CENTRAL_RECORD_MAGIC, &[0; 42]].concat().repeat(listed);
        let length = u32::try_from(directory.len()).unwrap_or(u32::MAX);
        let file = [
            member.as_slice(),
            &directory,
            END_RECORD_MAGIC,
            &[0; 8],
            &length.to_le_bytes(),
            &30u32.to_le_bytes(),
            &[0; 2],
        ]
        .concat();
        let work = WorkMeter::unlimited();
        let object = Object::held(file, work.clone());
        assert!(matches!(
            lists_what_is_not_there(&object, MarksOfMembers::Found, &[0]),
            Ok(None)
        ));
        work.spent()
    }

    #[test]
    fn each_listed_member_checked_is_charged() {
        let each = (units_to_check(2_000) - units_to_check(1_000)) / 1_000;
        assert!((40..=100).contains(&each), "{each} units");
    }
}
