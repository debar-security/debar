use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::after_an_archives_end::{EntryTheEndCuts, HandedOn, what_follows_the_end};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, blocks_for, checksum_holds, size_of_the_data_after,
};

const UNITS_FOR_A_BLOCK: u64 = 64;
const BLOCKS_READ_AT_ONCE: u64 = 128 * BLOCK_LENGTH;

pub fn after_the_end(
    archive: &Object<'_>,
    end: u64,
    accounts: &Accounts,
) -> Result<HandedOn, InputError> {
    let Some(rest) = what_follows_the_end(archive, end, BLOCK_LENGTH, accounts)? else {
        return Ok(HandedOn::default());
    };
    let archive = accounts.read_apart(archive);
    match an_archive_in(&archive, rest) {
        Err(InputError::WorkSpent) => Ok(HandedOn::only(rest)),
        found => found,
    }
}

fn an_archive_in(archive: &Object<'_>, rest: ObjectWindow) -> Result<HandedOn, InputError> {
    let Some(first) = first_header_from(archive, rest.offset)? else {
        return Ok(HandedOn::only(rest));
    };
    let cut = entry_the_end_cuts(archive, first)?;
    Ok(HandedOn::of(rest, first, cut))
}

pub fn entry_the_end_cuts(
    archive: &Object<'_>,
    from: u64,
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

fn first_header_from(archive: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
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
        if let Some(found) = whole.iter().position(checksum_holds) {
            let found = u64::try_from(found).unwrap_or(u64::MAX);
            return Ok(Some(at.saturating_add(found.saturating_mul(BLOCK_LENGTH))));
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
            assert_eq!(first_header_from(archive, 0).unwrap(), None);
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
            assert_eq!(entry_the_end_cuts(archive, 0).unwrap(), None);
        });
        let headers = u64::try_from(BLOCKS).unwrap();
        assert!(walked >= headers.saturating_mul(32), "{walked}");
    }
}
