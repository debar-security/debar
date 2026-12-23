use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::autoit::charge_instructions;
use crate::autoit::members::{MARK, Version};
use crate::module::ObjectWindow;
use crate::object::Object;

const FIRST_WINDOW_BYTES: u64 = 128;
const LARGEST_WINDOW_BYTES: u64 = 16 * 1024;
const BYTES_OF_A_MARK_AND_ITS_VERSION: u64 = 24;
const INSTRUCTIONS_FOR_A_WINDOW: u64 = 600;
const INSTRUCTIONS_FOR_A_BYTE: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Onward {
    MemberAt(u64),
    MarkAt(u64),
}

impl Onward {
    const fn at(self) -> u64 {
        match self {
            Self::MemberAt(at) | Self::MarkAt(at) => at,
        }
    }

    const fn moved_by(self, window_at: u64) -> Self {
        match self {
            Self::MemberAt(at) => Self::MemberAt(window_at.saturating_add(at)),
            Self::MarkAt(at) => Self::MarkAt(window_at.saturating_add(at)),
        }
    }
}

#[derive(Debug)]
pub struct SearchedOnward {
    last: Option<(u64, Option<Onward>)>,
}

impl SearchedOnward {
    pub const fn none_yet() -> Self {
        Self { last: None }
    }

    pub fn first_from(
        &mut self,
        object: &Object<'_>,
        from: u64,
    ) -> Result<Option<Onward>, InputError> {
        let known = self.last.filter(|(searched_from, found)| {
            from < *searched_from || found.is_none_or(|found| from <= found.at())
        });
        let found = match known {
            Some((searched_from, found)) if from >= searched_from => found,
            Some((searched_from, found)) => {
                let up_to = searched_from
                    .saturating_add(BYTES_OF_A_MARK_AND_ITS_VERSION)
                    .min(object.length());
                first_within(object, from, up_to)?.or(found)
            }
            None => first_within(object, from, object.length())?,
        };
        self.last = Some((from, found));
        Ok(found)
    }
}

pub fn a_member_starts_within(
    object: &Object<'_>,
    header: ObjectWindow,
) -> Result<bool, InputError> {
    let end = header.end().min(object.length());
    let found = first_seen(object, header.offset, end, &|window, nothing_follows| {
        first_member_in(window, nothing_follows).map(|_| ())
    })?;
    Ok(found.is_some())
}

fn first_within(object: &Object<'_>, from: u64, end: u64) -> Result<Option<Onward>, InputError> {
    let found = first_seen(object, from, end, &first_in)?;
    Ok(found.map(|(window_at, found)| found.moved_by(window_at)))
}

fn first_seen<T>(
    object: &Object<'_>,
    from: u64,
    end: u64,
    seen_in: &dyn Fn(&[u8], bool) -> Option<T>,
) -> Result<Option<(u64, T)>, InputError> {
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
            return Ok(Some((at, found)));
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

fn first_member_in(window: &[u8], nothing_follows: bool) -> Option<usize> {
    [Version::Ea05, Version::Ea06]
        .into_iter()
        .filter_map(|version| {
            memmem::find_iter(window, &version.member_magic()).find(|at| {
                version.a_member_starts_with(window.get(*at..).unwrap_or_default(), nothing_follows)
            })
        })
        .min()
}

fn first_in(window: &[u8], nothing_follows: bool) -> Option<Onward> {
    let member = first_member_in(window, nothing_follows);
    let mark = memmem::find_iter(window, MARK).find(|at| {
        at.checked_add(MARK.len())
            .and_then(|version_at| window.get(version_at))
            .is_some_and(|version| Version::stated_by(*version).is_some())
    });
    let place = |at: usize| u64::try_from(at).unwrap_or(u64::MAX);
    match (member, mark) {
        (Some(member), Some(mark)) if member < mark => Some(Onward::MemberAt(place(member))),
        (_, Some(mark)) => Some(Onward::MarkAt(place(mark))),
        (Some(member), None) => Some(Onward::MemberAt(place(member))),
        (None, None) => None,
    }
}
