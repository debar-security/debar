use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::alz::records as alz;
use crate::egg::records::{ARCHIVE, BLOCK, FILE, MAGIC_BYTES, block_at};
use crate::object::Object;

const SMALL_PIECE_BYTES: u64 = 256;
const LARGE_PIECE_BYTES: u64 = 64 * 1024;
const UNITS_FOR_A_SEARCH: u64 = 48;
const MAGICS: [u32; 3] = [FILE, BLOCK, ARCHIVE];
const MAGICS_OF_EITHER_KIND: [u32; 5] = [FILE, BLOCK, ARCHIVE, alz::ARCHIVE, alz::MEMBER];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundRecord {
    pub at: u64,
    pub magic: u32,
}

impl FoundRecord {
    pub const fn is_of_an_alz(self) -> bool {
        matches!(self.magic, alz::ARCHIVE | alz::MEMBER)
    }
}

pub fn next_record_from(
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<FoundRecord>, InputError> {
    next_of(&MAGICS, archive, from)
}

pub fn next_record_of_either_kind_from(
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<FoundRecord>, InputError> {
    next_of(&MAGICS_OF_EITHER_KIND, archive, from)
}

fn next_of(
    magics: &[u32],
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<FoundRecord>, InputError> {
    let mut start = from;
    while let Some(found) = next_magic_from(magics, archive, start)? {
        if found.magic != BLOCK || block_at(archive, found.at)?.is_some() {
            return Ok(Some(found));
        }
        start = found.at.saturating_add(1);
    }
    Ok(None)
}

fn next_magic_from(
    magics: &[u32],
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<FoundRecord>, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_SEARCH)?;
    let mut piece = Vec::new();
    let mut at = from;
    let mut searched = SMALL_PIECE_BYTES;
    loop {
        let left = archive.length().saturating_sub(at);
        if left < MAGIC_BYTES {
            return Ok(None);
        }
        let length = left.min(searched);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        for _ in magics {
            archive
                .work()
                .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
        }
        archive.read_at(at, &mut piece)?;
        let first = magics
            .iter()
            .filter_map(|magic| {
                memmem::find(&piece, &magic.to_le_bytes()).map(|found| (found, *magic))
            })
            .min();
        if let Some((found, magic)) = first {
            return Ok(Some(FoundRecord {
                at: at.saturating_add(u64::try_from(found).unwrap_or(0)),
                magic,
            }));
        }
        if length == left {
            return Ok(None);
        }
        searched = searched.saturating_mul(2).min(LARGE_PIECE_BYTES);
        at = at
            .saturating_add(length)
            .saturating_sub(MAGIC_BYTES.saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    fn found_in(bytes: &[u8], from: u64) -> Option<FoundRecord> {
        let archive = Object::held(bytes.to_vec(), WorkMeter::unlimited());
        next_record_from(&archive, from).unwrap()
    }

    #[test]
    fn a_record_is_found_wherever_its_mark_lies() {
        for at in [0usize, 1, 252, 253, 254, 255, 256, 700, 764, 765, 200_001] {
            let mut bytes = vec![0u8; 200_100];
            bytes[at..at + 4].copy_from_slice(&FILE.to_le_bytes());
            let found = found_in(&bytes, 0);
            let expected = FoundRecord {
                at: u64::try_from(at).unwrap(),
                magic: FILE,
            };
            assert_eq!(found, Some(expected));
            assert_eq!(found_in(&bytes, expected.at + 1), None);
        }
    }

    #[test]
    fn the_nearest_of_several_records_is_found() {
        let mut bytes = vec![0u8; 300];
        bytes[90..94].copy_from_slice(&FILE.to_le_bytes());
        bytes[40..44].copy_from_slice(&ARCHIVE.to_le_bytes());
        assert_eq!(found_in(&bytes, 0).unwrap().magic, ARCHIVE);
        assert_eq!(found_in(&bytes, 41).unwrap().magic, FILE);
    }

    #[test]
    fn the_mark_of_a_block_without_a_blocks_header_is_gone_past() {
        let mut bytes = vec![0u8; 300];
        bytes[290..294].copy_from_slice(&BLOCK.to_le_bytes());
        assert_eq!(found_in(&bytes, 0), None);
    }
}
