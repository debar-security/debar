use std::sync::LazyLock;

use debar_platform::input::InputError;

use crate::alz::records as alz;
use crate::egg::records::{ARCHIVE, BLOCK, COMMENT, FILE, SPLIT, block_at, left_from};
use crate::mark_search::{FoundMark, Marks};
use crate::module::ObjectWindow;
use crate::object::Object;

static RECORDS: LazyLock<Marks> = LazyLock::new(|| Marks::of(&[FILE, BLOCK, ARCHIVE]));
static RECORDS_OF_EITHER_KIND: LazyLock<Marks> =
    LazyLock::new(|| Marks::of(&[FILE, BLOCK, ARCHIVE, alz::ARCHIVE, alz::MEMBER]));
static RECORDS_WITH_BYTES: LazyLock<Marks> = LazyLock::new(|| Marks::of(&[FILE, BLOCK]));
static RECORDS_A_FIELD_MAY_TAKE_IN: LazyLock<Marks> =
    LazyLock::new(|| Marks::of(&[FILE, BLOCK, COMMENT, SPLIT]));

pub const fn is_of_an_alz(found: FoundMark) -> bool {
    matches!(found.mark, alz::ARCHIVE | alz::MEMBER)
}

pub fn next_record_from(archive: &Object<'_>, from: u64) -> Result<Option<FoundMark>, InputError> {
    next_of(&RECORDS, archive, from, archive_end(archive))
}

pub fn next_record_of_either_kind_from(
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<FoundMark>, InputError> {
    next_of(&RECORDS_OF_EITHER_KIND, archive, from, archive_end(archive))
}

pub fn record_with_bytes_in(
    archive: &Object<'_>,
    window: ObjectWindow,
) -> Result<Option<FoundMark>, InputError> {
    next_of(&RECORDS_WITH_BYTES, archive, window.offset, window.end())
}

pub fn record_a_field_takes_in(
    archive: &Object<'_>,
    window: ObjectWindow,
) -> Result<Option<FoundMark>, InputError> {
    next_of(
        &RECORDS_A_FIELD_MAY_TAKE_IN,
        archive,
        window.offset,
        window.end(),
    )
}

fn archive_end(archive: &Object<'_>) -> u64 {
    left_from(archive, 0).end()
}

fn next_of(
    marks: &Marks,
    archive: &Object<'_>,
    from: u64,
    up_to: u64,
) -> Result<Option<FoundMark>, InputError> {
    let mut start = from;
    loop {
        let window = ObjectWindow {
            offset: start,
            length: up_to.saturating_sub(start),
        };
        let Some(found) = marks.next_in(archive, window)? else {
            return Ok(None);
        };
        if found.mark != BLOCK || block_at(archive, found.at)?.is_some() {
            return Ok(Some(found));
        }
        start = found.at.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn the_mark_of_a_block_without_a_blocks_header_is_gone_past() {
        let mut bytes = vec![0u8; 300];
        bytes[290..294].copy_from_slice(&BLOCK.to_le_bytes());
        let archive = Object::held(bytes, WorkMeter::unlimited());
        assert_eq!(next_record_from(&archive, 0).unwrap(), None);
    }
}
