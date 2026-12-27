use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::after_an_archives_end::{EntryTheEndCuts, FirstHeader, HandedOn, what_follows_the_end};
use crate::cpio::header::{LARGEST_HEADER_BYTES, Layout};
use crate::module::ObjectWindow;
use crate::object::Object;

const UNITS_FOR_A_HEADER: u64 = 128;
const SEARCHED_AT_ONCE: u64 = 64 * 1024;

pub fn after_the_end(
    archive: &Object<'_>,
    layout: Layout,
    end: u64,
    accounts: &Accounts,
) -> Result<HandedOn, InputError> {
    let Some(rest) = what_follows_the_end(archive, end, 1, accounts)? else {
        return Ok(HandedOn::default());
    };
    let archive = accounts.read_apart(archive);
    match an_archive_in(&archive, layout, rest) {
        Err(InputError::WorkSpent) => Ok(HandedOn::only(rest)),
        found => found,
    }
}

fn an_archive_in(
    archive: &Object<'_>,
    layout: Layout,
    rest: ObjectWindow,
) -> Result<HandedOn, InputError> {
    let left_from = |offset: u64| ObjectWindow {
        offset,
        length: rest.end().saturating_sub(offset),
    };
    HandedOn::archives_in(
        rest,
        |from| {
            let found = if entry_the_end_cuts(archive, left_from(from))?.is_some() {
                Some(from)
            } else {
                first_header_from(archive, layout, from)?
            };
            Ok(found.map(|at| FirstHeader {
                at,
                opened_as: None,
            }))
        },
        |from| entry_the_end_cuts(archive, left_from(from)),
    )
}

pub fn entry_the_end_cuts(
    archive: &Object<'_>,
    rest: ObjectWindow,
) -> Result<Option<EntryTheEndCuts>, InputError> {
    let Some(layout) = archive
        .window(rest.offset, rest.length)
        .map(|rest| Layout::of_an_archive_that_starts(&rest))
        .transpose()?
        .flatten()
    else {
        return Ok(None);
    };
    let mut buffer = [0u8; LARGEST_HEADER_BYTES];
    let header = buffer.get_mut(..layout.header_bytes()).unwrap_or_default();
    let mut at = rest.offset;
    while at < rest.end() {
        archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
        let header_end = at.saturating_add(header.length());
        if header_end > rest.end() {
            let magic = magic_bytes_at(archive, at)?;
            let past_its_magic = at.saturating_add(magic);
            return Ok(Some(EntryTheEndCuts::with_data_from(
                archive,
                at,
                past_its_magic,
            )));
        }
        archive.read_at(at, header)?;
        let Ok(parsed) = layout.parse(header) else {
            return Ok(None);
        };
        let data_at = header_end.saturating_add(layout.name_with_padding(parsed.name_size));
        let cut_from = if data_at > rest.end() {
            Some(header_end)
        } else if data_at.saturating_add(u64::from(parsed.file_size)) > rest.end() {
            Some(data_at)
        } else {
            None
        };
        if let Some(from) = cut_from {
            return Ok(Some(EntryTheEndCuts::with_data_from(archive, at, from)));
        }
        at = data_at.saturating_add(layout.data_and_padding(parsed.file_size));
    }
    Ok(None)
}

fn magic_bytes_at(archive: &Object<'_>, at: u64) -> Result<u64, InputError> {
    let left = archive.length().saturating_sub(at);
    let layout = archive
        .window(at, left)
        .map(|header| Layout::of_an_archive_that_starts(&header))
        .transpose()?
        .flatten();
    Ok(layout.map_or(0, |layout| u64::try_from(layout.magic_bytes()).unwrap_or(0)))
}

fn first_header_from(
    archive: &Object<'_>,
    layout: Layout,
    from: u64,
) -> Result<Option<u64>, InputError> {
    let mut at = from;
    let mut piece = Vec::new();
    while at < archive.length() {
        let taken = archive.length().saturating_sub(at).min(SEARCHED_AT_ONCE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, taken)?;
        archive.read_at(at, &mut piece)?;
        let left = archive.length().saturating_sub(at);
        if let Some(found) = layout.first_header_in(&piece, left) {
            return Ok(Some(
                at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX)),
            ));
        }
        if taken == left {
            break;
        }
        at = at.saturating_add(taken.saturating_sub(LARGEST_HEADER_BYTES.try_into().unwrap_or(0)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn the_search_for_a_later_header_is_charged_for_the_bytes_it_reads() {
        const BYTES: usize = 512 * 1024;
        let digested = WorkMeter::unlimited();
        digested.charge_bytes(ByteWork::Digested, BYTES.try_into().unwrap());
        let work = WorkMeter::unlimited();
        let archive = Object::held(vec![b'x'; BYTES], work.clone());
        assert_eq!(first_header_from(&archive, Layout::Newc, 0).unwrap(), None);
        assert!(work.spent() >= digested.spent(), "{}", work.spent());
    }
}
