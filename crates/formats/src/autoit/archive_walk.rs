use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AfterTheWindow;
use crate::after_an_archives_end::first_byte_neither_zero_nor_white_space;
use crate::autoit::members::{Archive, DIGEST_AT, Found, Member, MemberKind, Storage, Version};
use crate::autoit::onward::first_mark_from;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;

const LEAST_PACKED_BYTES: u64 = 4;
const MAGIC_BYTES: u64 = 4;

pub struct ArchiveWalk {
    archive: Archive,
    at: u64,
    looked_up_to: u64,
    found_by: FoundBy,
    a_member_was_found: bool,
    a_script_was_found: bool,
    another_member_is_due: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StretchBefore {
    pub from: u64,
    pub up_to: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Member(Member, StretchBefore),
    Damaged,
    Ended,
}

impl ArchiveWalk {
    pub const fn new(archive: Archive, found_by: FoundBy) -> Self {
        Self {
            archive,
            at: archive.first_member_at(),
            looked_up_to: archive.starts_at.saturating_add(DIGEST_AT),
            found_by,
            a_member_was_found: false,
            a_script_was_found: false,
            another_member_is_due: false,
        }
    }

    pub const fn archive(&self) -> &Archive {
        &self.archive
    }

    pub const fn looked_up_to(&self) -> u64 {
        self.looked_up_to
    }

    pub const fn found_no_member(&self) -> bool {
        !self.a_member_was_found
    }

    pub const fn found_by(&self) -> FoundBy {
        self.found_by
    }

    pub fn next(&mut self, object: &Object<'_>) -> Result<Step, InputError> {
        Ok(match self.archive.member_at(object, self.at)? {
            Found::Member(member) => {
                self.a_member_was_found = true;
                self.a_script_was_found |=
                    matches!(member.kind, MemberKind::RenderedScript | MemberKind::Script);
                self.another_member_is_due = member.kind == MemberKind::BeforeAnother;
                let before = StretchBefore {
                    from: self.looked_up_to,
                    up_to: self.at,
                };
                self.looked_up_to = self.at.saturating_add(MAGIC_BYTES);
                self.at = self.after(object, &member)?;
                Step::Member(member, before)
            }
            Found::BrokenMember => Step::Damaged,
            Found::NoMember
                if self.a_member_was_found
                    && (!self.a_script_was_found || self.another_member_is_due) =>
            {
                Step::Damaged
            }
            Found::NoMember if self.a_member_lies_a_byte_away(object)? => Step::Damaged,
            Found::NoMember => Step::Ended,
        })
    }

    fn a_member_lies_a_byte_away(&self, object: &Object<'_>) -> Result<bool, InputError> {
        for at in [self.at.saturating_sub(1), self.at.saturating_add(1)] {
            if self.archive.member_at(object, at)? == Found::BrokenMember {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn after(&mut self, object: &Object<'_>, member: &Member) -> Result<u64, InputError> {
        if self.archive.version == Version::Ea06 && !member.has_a_kind {
            self.found_by = FoundBy::DebarAlone;
        }
        if !passed_over_as_too_small(member) {
            return Ok(member.data.end());
        }
        if self.found_by == FoundBy::TheReference {
            if let Found::Member(_) = self.archive.member_at(object, member.data.offset)? {
                return Ok(member.data.offset);
            }
            self.found_by = FoundBy::DebarAlone;
        }
        Ok(member.data.end())
    }
}

pub fn passed_over_as_too_small(member: &Member) -> bool {
    member.storage == Storage::Packed && (1..LEAST_PACKED_BYTES).contains(&member.data.length)
}

pub fn ends_no_further_archive_follows(
    object: &Object<'_>,
    _: &BoundedMemory,
) -> Result<Vec<u64>, InputError> {
    let mut ends = Vec::new();
    let mut next = archive_from(object, 0)?;
    while let Some(archive) = next {
        let end = end_of_the_members(object, &archive, &mut |_| AfterTheWindow::GoOn)?;
        let Some(end) = end else {
            break;
        };
        if archive.member_at(object, end)? == Found::BrokenMember {
            break;
        }
        next = archive_from(object, end)?;
        let followed_by = first_byte_neither_zero_nor_white_space(object, end)?;
        let an_archive_follows = next
            .as_ref()
            .is_some_and(|next| followed_by == Some(next.starts_at));
        if !an_archive_follows {
            ends.truncate(1);
            ends.push(end);
        }
    }
    Ok(ends)
}

fn archive_from(object: &Object<'_>, from: u64) -> Result<Option<Archive>, InputError> {
    match first_mark_from(object, from)? {
        Some(mark) => Archive::at(object, mark),
        None => Ok(None),
    }
}

pub fn each_window_in_use(
    object: &Object<'_>,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<Option<u64>, InputError> {
    let Some(archive) = archive_from(object, 0)? else {
        return Ok(None);
    };
    if archive.starts_at > 0 && each(between(0, archive.starts_at)) == AfterTheWindow::Stop {
        return Ok(None);
    }
    end_of_the_members(object, &archive, each)
}

fn end_of_the_members(
    object: &Object<'_>,
    archive: &Archive,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<Option<u64>, InputError> {
    let end = object.length();
    let mut at = archive.first_member_at();
    while let Found::Member(member) = archive.member_at(object, at)? {
        let data = between(member.data.offset.min(end), member.data.end().min(end));
        if each(data) == AfterTheWindow::Stop {
            return Ok(None);
        }
        at = member.data.end();
    }
    Ok(Some(at))
}

const fn between(start: u64, end: u64) -> ObjectWindow {
    ObjectWindow {
        offset: start,
        length: end.saturating_sub(start),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::autoit::members::MARK;

    const KIND_KEY: u32 = 0x29BC;
    const NAME_KEY: u32 = 0x29AC;
    const SIZE_KEY: u32 = 0x45AA;

    fn archive_of(sizes: &[u32]) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut bytes = [MARK, b"5", &[0; 16]].concat();
        let mut windows = Vec::new();
        for size in sizes {
            bytes.extend(Version::Ea05.member_magic());
            for text_length in [KIND_KEY, NAME_KEY] {
                bytes.extend(text_length.to_le_bytes());
            }
            bytes.push(0);
            for stated in [*size ^ SIZE_KEY, *size ^ SIZE_KEY, 0] {
                bytes.extend(stated.to_le_bytes());
            }
            bytes.extend([0; 16]);
            windows.push((bytes.as_slice().length(), u64::from(*size)));
            bytes.extend(vec![0; usize::try_from(*size).unwrap()]);
        }
        (bytes, windows)
    }

    #[test]
    fn the_bytes_in_use_are_the_data_of_every_member() {
        let (bytes, windows) = archive_of(&[7, 300, 1]);
        let object = Object::held(bytes, WorkMeter::unlimited());
        let mut stated = Vec::new();
        each_window_in_use(&object, &mut |window| {
            stated.push((window.offset, window.length));
            AfterTheWindow::GoOn
        })
        .unwrap();
        assert_eq!(stated, windows);
    }

    #[test]
    fn only_an_end_no_further_archive_follows_is_told() {
        let (archive, _) = archive_of(&[7, 300]);
        let length = archive.as_slice().length();
        let ends_of = |parts: &[&[u8]]| {
            let object = Object::held(parts.concat(), WorkMeter::unlimited());
            ends_no_further_archive_follows(&object, &BoundedMemory::bounded_by(None)).unwrap()
        };
        assert_eq!(ends_of(&[b"words"]), []);
        assert_eq!(ends_of(&[&archive, b"tail"]), [length]);
        assert_eq!(ends_of(&[&archive, &archive, b"tail"]), [length * 2]);
        assert_eq!(
            ends_of(&[&archive, b" \0\n", &archive, b"tail"]),
            [length * 2 + 3]
        );
        assert_eq!(
            ends_of(&[&archive, b"tail", &archive, b"tail", &archive]),
            [length, length * 3 + 8]
        );
    }

    #[test]
    fn bytes_ahead_of_the_mark_are_in_use() {
        let (archive, windows) = archive_of(&[7]);
        let behind_words = Object::held(
            [b"words ".as_slice(), &archive].concat(),
            WorkMeter::unlimited(),
        );
        let mut stated = Vec::new();
        each_window_in_use(&behind_words, &mut |window| {
            stated.push((window.offset, window.length));
            AfterTheWindow::GoOn
        })
        .unwrap();
        let (data_at, length) = *windows.first().unwrap();
        assert_eq!(stated, [(0, 6), (data_at + 6, length)]);
    }
}
