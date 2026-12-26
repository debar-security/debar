use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::autoit::members::{MARK, Version};
use crate::charged_instructions::charge_instructions;
use crate::object::Object;

const FIRST_WINDOW_BYTES: u64 = 128;
const WINDOW_BYTES: u64 = 16 * 1024;
const BYTES_OF_A_MARK_AND_ITS_VERSION: u64 = 24;
const BYTES_AFTER_THE_FIRST_OF_AN_OPENING: u64 = 7;
const INSTRUCTIONS_FOR_A_WINDOW: u64 = 600;
const INSTRUCTIONS_FOR_A_BYTE: u64 = 2;
const INSTRUCTIONS_FOR_A_LIKENESS: u64 = 140;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Onward {
    MemberAt(u64),
    MarkAt(u64),
}

pub fn first_from(object: &Object<'_>, from: u64) -> Result<Option<Onward>, InputError> {
    first_seen(object, from, object.length(), |window| {
        let member = first_member_in(window)?;
        let mark = first_mark_in(window)?;
        Ok(match (member, mark) {
            (Some(member), Some(mark)) if member < mark => Some(Onward::MemberAt(member)),
            (_, Some(mark)) => Some(Onward::MarkAt(mark)),
            (Some(member), None) => Some(Onward::MemberAt(member)),
            (None, None) => None,
        })
    })
}

pub fn first_mark_from(object: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    first_seen(object, from, object.length(), first_mark_in)
}

pub fn a_member_starts_between(
    object: &Object<'_>,
    from: u64,
    before: u64,
) -> Result<bool, InputError> {
    let end = before
        .saturating_add(BYTES_AFTER_THE_FIRST_OF_AN_OPENING)
        .min(object.length());
    let first = first_seen(object, from, end, first_member_in)?;
    Ok(first.is_some_and(|at| at < before))
}

struct Window<'w> {
    bytes: &'w [u8],
    starts_at: u64,
    ends_the_object: bool,
    work: &'w WorkMeter,
}

impl Window<'_> {
    fn place_of(&self, at: usize) -> Option<u64> {
        self.starts_at.checked_add(u64::try_from(at).ok()?)
    }
}

fn first_member_in(window: &Window<'_>) -> Result<Option<u64>, InputError> {
    let mut first: Option<usize> = None;
    for version in [Version::Ea05, Version::Ea06] {
        for at in memmem::find_iter(window.bytes, &version.member_magic()) {
            if first.is_some_and(|earlier| earlier < at) {
                break;
            }
            charge_instructions(window.work, INSTRUCTIONS_FOR_A_LIKENESS)?;
            let onward = window.bytes.get(at..).unwrap_or_default();
            if version.a_member_starts_with(onward, window.ends_the_object) {
                first = Some(at);
                break;
            }
        }
    }
    Ok(first.and_then(|at| window.place_of(at)))
}

fn first_mark_in(window: &Window<'_>) -> Result<Option<u64>, InputError> {
    for at in memmem::find_iter(window.bytes, MARK) {
        charge_instructions(window.work, INSTRUCTIONS_FOR_A_LIKENESS)?;
        let version = at
            .checked_add(MARK.len())
            .and_then(|version_at| window.bytes.get(version_at));
        if version.is_some_and(|version| Version::stated_by(*version).is_some()) {
            return Ok(window.place_of(at));
        }
    }
    Ok(None)
}

fn first_seen<T>(
    object: &Object<'_>,
    from: u64,
    end: u64,
    seen_in: impl Fn(&Window<'_>) -> Result<Option<T>, InputError>,
) -> Result<Option<T>, InputError> {
    let work = object.work();
    let mut held = Vec::new();
    let mut at = from;
    let mut most = FIRST_WINDOW_BYTES;
    while at < end {
        let length = end.saturating_sub(at).min(most);
        charge_instructions(
            &work,
            INSTRUCTIONS_FOR_A_WINDOW
                .saturating_add(length.saturating_mul(INSTRUCTIONS_FOR_A_BYTE)),
        )?;
        held.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut held)?;
        let window_ends = at.saturating_add(length);
        let found = seen_in(&Window {
            bytes: &held,
            starts_at: at,
            ends_the_object: window_ends >= object.length(),
            work: &work,
        })?;
        if found.is_some() || window_ends >= end {
            return Ok(found);
        }
        at = window_ends.saturating_sub(BYTES_OF_A_MARK_AND_ITS_VERSION);
        most = most.saturating_mul(2).min(WINDOW_BYTES);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(bytes: Vec<u8>) -> Object<'static> {
        Object::held(bytes, WorkMeter::unlimited())
    }

    fn opening(version: Version) -> Vec<u8> {
        let mut opening = version.member_magic().to_vec();
        opening.extend(match version {
            Version::Ea05 => 0x29bc_u32.to_le_bytes(),
            Version::Ea06 => 0xadbc_u32.to_le_bytes(),
        });
        opening
    }

    #[test]
    fn what_is_searched_is_charged_first() {
        let work = WorkMeter::allowing(1_000);
        let object = Object::held(vec![0; 1 << 20], work.clone());
        assert!(first_from(&object, 0).is_err());
        assert!(work.spent() <= 1_000);
    }

    #[test]
    fn what_only_looks_like_a_member_is_charged() {
        let spent_on = |bytes: Vec<u8>| {
            let object = held(bytes);
            assert_eq!(first_from(&object, 0).unwrap(), None);
            object.work().spent()
        };
        let likenesses = 10_000;
        let like_members = [Version::Ea05.member_magic().repeat(likenesses), vec![0; 40]].concat();
        let zeros = spent_on(vec![0; like_members.len()]);
        assert!(spent_on(like_members) > zeros + 4 * u64::try_from(likenesses).unwrap());
    }

    #[test]
    fn the_earlier_of_two_members_of_either_version_is_seen() {
        for (first, second) in [
            (Version::Ea05, Version::Ea06),
            (Version::Ea06, Version::Ea05),
        ] {
            let object = held([b"z".as_slice(), &opening(first), &opening(second)].concat());
            assert_eq!(first_from(&object, 0).unwrap(), Some(Onward::MemberAt(1)));
        }
    }

    #[test]
    fn a_kind_of_at_most_299_characters_opens_a_member() {
        for (length, seen) in [(299, Some(Onward::MemberAt(0))), (300, None)] {
            let mut opening = Version::Ea05.member_magic().to_vec();
            opening.extend((0x29bc_u32 ^ length).to_le_bytes());
            assert_eq!(first_from(&held(opening), 0).unwrap(), seen);
        }
    }

    #[test]
    fn a_start_across_the_edge_of_two_windows_is_seen() {
        let mark = [MARK, b"6"].concat();
        for start in 90..2_000 {
            let at = u64::try_from(start).unwrap();
            let before = vec![0; start];
            let object = held([before.as_slice(), &opening(Version::Ea06), &[0; 90]].concat());
            assert_eq!(first_from(&object, 0).unwrap(), Some(Onward::MemberAt(at)));
            let object = held([before.as_slice(), &mark, &[0; 90]].concat());
            assert_eq!(first_from(&object, 0).unwrap(), Some(Onward::MarkAt(at)));
        }
    }
}
