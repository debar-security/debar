use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::after_an_archives_end::first_byte_not_zero;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, EntryType, checksum_holds, entry_type, holds_a_long_name,
    holds_extended_records, size_the_format_declares,
};
use crate::unix_path::names_a_path;

const UNITS_FOR_A_BLOCK: u64 = 64;
const LONGEST_EXTENDED_RECORD: usize = 96 * 1024;
const LONGEST_RECORD_START: usize = 32;
const RECORDS_READ_AT_ONCE: u64 = 192 * 1024;

pub fn bytes_in_use(
    archive: &Object<'_>,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let mut at = 0u64;
    while at < archive.length() {
        archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let Some(block) = block_at(archive, at)? else {
            each(within(archive, at, BLOCK_LENGTH));
            break;
        };
        if block.iter().all(|byte| *byte == 0) {
            if let Some(found) = first_byte_not_zero(archive, at)? {
                each(within(archive, found, archive.length()));
            }
            break;
        }
        let header_end = at.saturating_add(BLOCK_LENGTH);
        let entry_type = entry_type(&block);
        let (in_use, next) = if !checksum_holds(&block) {
            (Some(within(archive, at, BLOCK_LENGTH)), header_end)
        } else if entry_type == EntryType::NotFollowed {
            (None, header_end)
        } else {
            let size = size_the_format_declares(&block).unwrap_or(0);
            let data = within(archive, header_end, size);
            let of_the_archive_itself =
                entry_type == EntryType::DataSkipped && holds_metadata(archive, &block, data)?;
            let blocks = size.div_ceil(BLOCK_LENGTH).saturating_mul(BLOCK_LENGTH);
            (
                (!of_the_archive_itself).then_some(data),
                header_end.saturating_add(blocks),
            )
        };
        if in_use.is_some_and(|window| each(window) == AfterTheWindow::Stop) {
            break;
        }
        at = next;
    }
    Ok(BytesInUse::Stated)
}

fn block_at(archive: &Object<'_>, at: u64) -> Result<Option<Block>, InputError> {
    if archive.length().saturating_sub(at) < BLOCK_LENGTH {
        return Ok(None);
    }
    let mut block = [0; BLOCK_BYTES];
    archive.read_at(at, &mut block)?;
    Ok(Some(block))
}

fn within(archive: &Object<'_>, offset: u64, length: u64) -> ObjectWindow {
    ObjectWindow {
        offset,
        length: length.min(archive.length().saturating_sub(offset)),
    }
}

fn holds_metadata(
    archive: &Object<'_>,
    header: &Block,
    data: ObjectWindow,
) -> Result<bool, InputError> {
    if holds_a_long_name(header) {
        let mut last = [0];
        if data.length > 0 {
            archive.read_at(data.end().saturating_sub(1), &mut last)?;
        }
        let ended_by_a_zero = data.length > 0 && last == [0];
        return names_a_path(
            archive,
            ObjectWindow {
                offset: data.offset,
                length: data.length.saturating_sub(u64::from(ended_by_a_zero)),
            },
        );
    }
    if holds_extended_records(header) {
        return is_all_records(archive, data);
    }
    Ok(false)
}

fn is_all_records(archive: &Object<'_>, data: ObjectWindow) -> Result<bool, InputError> {
    let mut at = data.offset;
    let mut piece = Vec::new();
    while at < data.end() {
        let left = data.end().saturating_sub(at);
        let read = left.min(RECORDS_READ_AT_ONCE);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, read)?;
        piece.resize(usize::try_from(read).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        let whole = whole_records_at_the_start_of(&piece);
        if whole == 0 {
            return Ok(false);
        }
        at = at.saturating_add(u64::try_from(whole).unwrap_or(u64::MAX));
    }
    Ok(true)
}

fn whole_records_at_the_start_of(bytes: &[u8]) -> usize {
    let mut at = 0usize;
    while let Some(record) = bytes
        .get(at..)
        .and_then(|rest| rest.get(..record_length(rest)?))
        .filter(|record| record.ends_with(b"\n"))
    {
        at = at.saturating_add(record.len());
    }
    at
}

fn record_length(rest: &[u8]) -> Option<usize> {
    let digits = rest
        .iter()
        .take(LONGEST_RECORD_START)
        .position(|byte| *byte == b' ')?;
    let length: usize = std::str::from_utf8(rest.get(..digits)?)
        .ok()?
        .parse()
        .ok()?;
    let shortest = digits.saturating_add(3);
    (shortest..=LONGEST_EXTENDED_RECORD)
        .contains(&length)
        .then_some(length)
}
