use std::sync::LazyLock;

use debar_platform::input::InputError;

use crate::alz::records::{ARCHIVE, MEMBER, Member, member_at};
use crate::egg::records as egg;
use crate::mark_search::{FoundMark, Marks};
use crate::object::Object;

static MEMBERS: LazyLock<Marks> = LazyLock::new(|| Marks::of(&[MEMBER]));
static MARKS_OF_EITHER_KIND: LazyLock<Marks> =
    LazyLock::new(|| Marks::of(&[MEMBER, ARCHIVE, egg::ARCHIVE, egg::FILE]));

pub fn next_mark_from(archive: &Object<'_>, from: u64) -> Result<Option<FoundMark>, InputError> {
    MARKS_OF_EITHER_KIND.next_from(archive, from)
}

pub fn next_member_from(archive: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    let mut start = from;
    while let Some(found) = MEMBERS.next_from(archive, start)? {
        if member_at(archive, found.at)?.is_some() {
            return Ok(Some(found.at));
        }
        start = found.at.saturating_add(1);
    }
    Ok(None)
}

pub fn name_takes_in_a_member(archive: &Object<'_>, member: &Member) -> Result<bool, InputError> {
    Ok(MEMBERS.next_in(archive, member.name)?.is_some())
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
    fn a_signature_without_a_members_header_is_gone_past() {
        let nameless = [b"BLZ\x01".as_slice(), &[0; 9], &EMPTY_MEMBER].concat();
        assert_eq!(found_in(&nameless, 0), Some(13));
    }
}
