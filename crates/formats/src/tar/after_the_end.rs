use debar_image::ObjectKind;
use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::after_an_archives_end::{
    ArchiveAfterTheEnd, EntryTheEndCuts, HandedOn, what_follows_the_end,
};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, a_reader_finds_its_checksum, blocks_for, checksum_holds,
    recognised_header, size_of_the_data_after,
};
use crate::tar::stated_again::StatedAgain;

const UNITS_FOR_A_BLOCK: u64 = 64;
const BLOCKS_READ_AT_ONCE: u64 = 128 * BLOCK_LENGTH;

#[derive(Debug, Default)]
pub struct AfterTheEnd {
    pub handed_on: HandedOn,
    pub read_in_another_way_from: Option<u64>,
}

pub fn after_the_end(
    archive: &Object<'_>,
    end: u64,
    accounts: &Accounts,
) -> Result<AfterTheEnd, InputError> {
    let Some(rest) = what_follows_the_end(archive, end, BLOCK_LENGTH, accounts)? else {
        return Ok(AfterTheEnd::default());
    };
    let archive = accounts.read_apart(archive);
    match archives_in(&archive, rest) {
        Err(InputError::WorkSpent) => Ok(AfterTheEnd {
            handed_on: HandedOn::only(rest),
            read_in_another_way_from: None,
        }),
        found => found,
    }
}

fn archives_in(archive: &Object<'_>, rest: ObjectWindow) -> Result<AfterTheEnd, InputError> {
    let mut read_in_another_way_from = None;
    let handed_on = HandedOn::archives_in(
        rest,
        |from| first_archive_from(archive, from),
        |from| {
            let mut stated = StatedAgain::default();
            let cut = entry_the_end_cuts(archive, from, |at, block| {
                stated.header(archive, at, block).map(drop)
            })?;
            if cut.is_some() {
                read_in_another_way_from =
                    read_in_another_way_from.or(stated.read_in_another_way_past_the_end_from());
            }
            Ok(cut)
        },
    )?;
    Ok(AfterTheEnd {
        handed_on,
        read_in_another_way_from,
    })
}

pub fn entry_the_end_cuts(
    archive: &Object<'_>,
    from: u64,
    mut each_header: impl FnMut(u64, &Block) -> Result<(), InputError>,
) -> Result<Option<EntryTheEndCuts>, InputError> {
    let mut at = from;
    while at < archive.length() {
        archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let header_end = at.saturating_add(BLOCK_LENGTH);
        if header_end > archive.length() {
            return Ok(Some(EntryTheEndCuts::with_data_from(archive, at, at)));
        }
        let mut block: Block = [0; BLOCK_BYTES];
        archive.read_at(at, &mut block)?;
        if !checksum_holds(&block) {
            if at == from || block.first() == Some(&0) {
                return Ok(None);
            }
            at = header_end;
            continue;
        }
        each_header(at, &block)?;
        let size = size_of_the_data_after(&block);
        if header_end.saturating_add(size) > archive.length() {
            return Ok(Some(EntryTheEndCuts::with_data_from(
                archive, at, header_end,
            )));
        }
        at = header_end.saturating_add(blocks_for(size));
    }
    Ok(None)
}

fn first_archive_from(
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<ArchiveAfterTheEnd>, InputError> {
    let mut at = from;
    let mut blocks = Vec::new();
    while at < archive.length() {
        let taken = archive.length().saturating_sub(at).min(BLOCKS_READ_AT_ONCE);
        blocks.resize(usize::try_from(taken).unwrap_or(0), 0);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, taken)?;
        archive.read_at(at, &mut blocks)?;
        let (whole, _) = blocks.as_chunks::<BLOCK_BYTES>();
        for (block, at) in whole.iter().zip((at..).step_by(BLOCK_BYTES)) {
            if a_reader_finds_its_checksum(block) {
                let kind = recognised_header(block)
                    .is_none()
                    .then_some(ObjectKind::OldTar);
                return Ok(Some(ArchiveAfterTheEnd { at, kind }));
            }
        }
        at = at.saturating_add(taken);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const BLOCKS: usize = 1_000;

    fn units_for(archive: Vec<u8>, read: impl FnOnce(&Object<'_>)) -> u64 {
        let work = WorkMeter::unlimited();
        read(&Object::held(archive, work.clone()));
        work.spent()
    }

    #[test]
    fn the_search_for_a_later_header_is_charged_for_the_bytes_it_reads() {
        let digested = WorkMeter::unlimited();
        let bytes = BLOCKS.saturating_mul(BLOCK_BYTES);
        digested.charge_bytes(ByteWork::Digested, bytes.try_into().unwrap());
        let searched = units_for(vec![b'x'; bytes], |archive| {
            assert_eq!(first_archive_from(archive, 0).unwrap(), None);
        });
        assert!(searched >= digested.spent(), "{searched}");
    }

    #[test]
    fn the_walk_to_the_entry_the_end_cuts_is_charged_for_each_header() {
        let mut header = [b' '; BLOCK_BYTES];
        header.get_mut(..2).unwrap().copy_from_slice(b"a\0");
        header.get_mut(124..136).unwrap().fill(b'0');
        header.get_mut(156).map(|kind| *kind = b'5').unwrap();
        let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        let written = format!("{sum:06o}\0");
        header
            .get_mut(148..155)
            .unwrap()
            .copy_from_slice(written.as_bytes());
        let walked = units_for(header.repeat(BLOCKS), |archive| {
            assert_eq!(entry_the_end_cuts(archive, 0, |_, _| Ok(())).unwrap(), None);
        });
        let headers = u64::try_from(BLOCKS).unwrap();
        assert!(walked >= headers.saturating_mul(32), "{walked}");
    }
}
