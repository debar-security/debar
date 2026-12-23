use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::autoit::charge_instructions;
use crate::autoit::members::{MARK, Version};
use crate::object::Object;

const FIRST_WINDOW_BYTES: u64 = 128;
const LARGEST_WINDOW_BYTES: u64 = 16 * 1024;
const BYTES_OF_A_MARK_AND_ITS_VERSION: u64 = 24;
const BYTES_AFTER_THE_FIRST_OF_AN_OPENING: u64 = 7;
const INSTRUCTIONS_FOR_A_WINDOW: u64 = 600;
const INSTRUCTIONS_FOR_A_BYTE: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Onward {
    MemberAt(u64),
    MarkAt(u64),
}

pub fn first_from(object: &Object<'_>, from: u64) -> Result<Option<Onward>, InputError> {
    first_seen(object, from, object.length(), &first_in)
}

pub fn first_mark_from(object: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    first_seen(object, from, object.length(), &|window, _| {
        first_mark_in(window)
    })
}

pub fn a_member_starts_between(
    object: &Object<'_>,
    from: u64,
    before: u64,
) -> Result<bool, InputError> {
    let end = before
        .saturating_add(BYTES_AFTER_THE_FIRST_OF_AN_OPENING)
        .min(object.length());
    let first = first_seen(object, from, end, &first_member_in)?;
    Ok(first.is_some_and(|at| at < before))
}

trait MovedOn {
    fn moved_on_by(self, bytes: u64) -> Self;
}

impl MovedOn for u64 {
    fn moved_on_by(self, bytes: u64) -> Self {
        self.saturating_add(bytes)
    }
}

impl MovedOn for Onward {
    fn moved_on_by(self, bytes: u64) -> Self {
        match self {
            Self::MemberAt(at) => Self::MemberAt(at.moved_on_by(bytes)),
            Self::MarkAt(at) => Self::MarkAt(at.moved_on_by(bytes)),
        }
    }
}

fn first_seen<T: MovedOn>(
    object: &Object<'_>,
    from: u64,
    end: u64,
    seen_in: &dyn Fn(&[u8], bool) -> Option<T>,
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
        let is_the_last = at.saturating_add(length) >= end;
        if let Some(found) = seen_in(&held, is_the_last && end == object.length()) {
            return Ok(Some(found.moved_on_by(at)));
        }
        if is_the_last {
            break;
        }
        at = at
            .saturating_add(length)
            .saturating_sub(BYTES_OF_A_MARK_AND_ITS_VERSION);
        most = most.saturating_mul(2).min(LARGEST_WINDOW_BYTES);
    }
    Ok(None)
}

fn first_member_in(window: &[u8], nothing_follows: bool) -> Option<u64> {
    [Version::Ea05, Version::Ea06]
        .into_iter()
        .filter_map(|version| {
            memmem::find_iter(window, &version.member_magic()).find(|at| {
                version.a_member_starts_with(window.get(*at..).unwrap_or_default(), nothing_follows)
            })
        })
        .min()
        .and_then(|at| u64::try_from(at).ok())
}

fn first_mark_in(window: &[u8]) -> Option<u64> {
    memmem::find_iter(window, MARK)
        .find(|at| {
            at.checked_add(MARK.len())
                .and_then(|version_at| window.get(version_at))
                .is_some_and(|version| Version::stated_by(*version).is_some())
        })
        .and_then(|at| u64::try_from(at).ok())
}

fn first_in(window: &[u8], nothing_follows: bool) -> Option<Onward> {
    match (
        first_member_in(window, nothing_follows),
        first_mark_in(window),
    ) {
        (Some(member), Some(mark)) if member < mark => Some(Onward::MemberAt(member)),
        (_, Some(mark)) => Some(Onward::MarkAt(mark)),
        (Some(member), None) => Some(Onward::MemberAt(member)),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn what_is_searched_is_charged_first() {
        let work = WorkMeter::allowing(1_000);
        let object = Object::held(vec![0; 1 << 20], work.clone());
        assert!(first_from(&object, 0).is_err());
        assert!(work.spent() <= 1_000);
    }
}
