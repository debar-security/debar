use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::alz::records::{ARCHIVE, MEMBER, SIGNATURE_BYTES, member_at};
use crate::egg::records as egg;
use crate::object::Object;

const UNITS_FOR_A_SEARCH: u64 = 48;
const SMALL_PIECE_BYTES: u64 = 256;
const LARGE_PIECE_BYTES: u64 = 64 * 1024;
const MARKS_OF_EITHER_KIND: [u32; 4] = [MEMBER, ARCHIVE, egg::ARCHIVE, egg::FILE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundMark {
    pub at: u64,
    pub signature: u32,
}

pub fn next_mark_from(archive: &Object<'_>, from: u64) -> Result<Option<FoundMark>, InputError> {
    next_signature_from(&MARKS_OF_EITHER_KIND, archive, from)
}

pub fn next_member_from(archive: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    let mut start = from;
    while let Some(found) = next_signature_from(&[MEMBER], archive, start)? {
        if member_at(archive, found.at)?.is_some() {
            return Ok(Some(found.at));
        }
        start = found.at.saturating_add(1);
    }
    Ok(None)
}

fn next_signature_from(
    signatures: &[u32],
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<FoundMark>, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_SEARCH)?;
    let mut piece = Vec::new();
    let mut at = from;
    let mut searched = SMALL_PIECE_BYTES;
    loop {
        let left = archive.length().saturating_sub(at);
        if left < SIGNATURE_BYTES {
            return Ok(None);
        }
        let length = left.min(searched);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        for _ in signatures {
            archive
                .work()
                .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
        }
        archive.read_at(at, &mut piece)?;
        let first = signatures
            .iter()
            .filter_map(|signature| {
                memmem::find(&piece, &signature.to_le_bytes()).map(|found| (found, *signature))
            })
            .min();
        if let Some((found, signature)) = first {
            return Ok(Some(FoundMark {
                at: at.saturating_add(u64::try_from(found).unwrap_or(0)),
                signature,
            }));
        }
        if length == left {
            return Ok(None);
        }
        searched = searched.saturating_mul(2).min(LARGE_PIECE_BYTES);
        at = at
            .saturating_add(length)
            .saturating_sub(SIGNATURE_BYTES.saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;

    use super::*;

    const EMPTY_MEMBER: [u8; 14] = *b"BLZ\x01\x01\0\0\0\0\0\0\0\0a";

    fn found_in(bytes: &[u8], from: u64) -> Option<u64> {
        let archive = Object::held(bytes.to_vec(), WorkMeter::unlimited());
        next_member_from(&archive, from).unwrap()
    }

    #[test]
    fn a_member_is_found_wherever_it_lies() {
        for at in [0usize, 1, 252, 253, 254, 255, 256, 700, 764, 765, 200_001] {
            let mut bytes = vec![0u8; 200_100];
            bytes[at..at + EMPTY_MEMBER.len()].copy_from_slice(&EMPTY_MEMBER);
            let expected = u64::try_from(at).unwrap();
            assert_eq!(found_in(&bytes, 0), Some(expected));
            assert_eq!(found_in(&bytes, expected + 1), None);
        }
    }

    #[test]
    fn a_signature_without_a_members_header_is_gone_past() {
        let nameless = [b"BLZ\x01".as_slice(), &[0; 9], &EMPTY_MEMBER].concat();
        assert_eq!(found_in(&nameless, 0), Some(13));
    }
}
