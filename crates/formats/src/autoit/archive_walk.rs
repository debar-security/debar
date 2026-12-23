use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AfterTheWindow;
use crate::autoit::members::{
    Archive, Found, MARK, Member, MemberKind, Storage, VERSION_AT, Version,
};
use crate::module::ObjectWindow;
use crate::object::Object;

const MARK_SOUGHT_IN: u64 = 1024;
const LEAST_PACKED_BYTES: u64 = 4;
const UNITS_TO_SEEK_THE_MARKS: u64 = 256;

pub fn marks_in(object: &Object<'_>) -> Result<Vec<u64>, InputError> {
    object
        .work()
        .charge_within_the_budget(UNITS_TO_SEEK_THE_MARKS)?;
    let sought_in = MARK_SOUGHT_IN
        .saturating_add(VERSION_AT)
        .min(object.length());
    let mut start = vec![0; usize::try_from(sought_in).unwrap_or(0)];
    object.read_at(0, &mut start)?;
    Ok((0u64..)
        .zip(start.windows(MARK.len()))
        .filter(|(_, bytes)| *bytes == MARK)
        .map(|(at, _)| at)
        .collect())
}

pub struct ArchiveWalk {
    archive: Archive,
    at: u64,
    found_by: FoundBy,
    a_member_was_found: bool,
    a_script_was_found: bool,
    another_member_is_due: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Member(Member),
    Damaged,
    Ended,
}

impl ArchiveWalk {
    pub const fn new(archive: Archive, found_by: FoundBy) -> Self {
        Self {
            archive,
            at: archive.first_member_at(),
            found_by,
            a_member_was_found: false,
            a_script_was_found: false,
            another_member_is_due: false,
        }
    }

    pub const fn archive(&self) -> &Archive {
        &self.archive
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
                self.at = self.after(object, &member)?;
                Step::Member(member)
            }
            Found::BrokenMember => Step::Damaged,
            Found::NoMember
                if self.a_member_was_found
                    && (!self.a_script_was_found || self.another_member_is_due) =>
            {
                Step::Damaged
            }
            Found::NoMember => Step::Ended,
        })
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

pub fn each_member_data(
    object: &Object<'_>,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<(), InputError> {
    for mark in marks_in(object)? {
        let Some(archive) = Archive::at(object, mark)? else {
            continue;
        };
        let mut at = archive.first_member_at();
        while let Found::Member(member) = archive.member_at(object, at)? {
            let present = ObjectWindow {
                offset: member.data.offset.min(object.length()),
                length: member
                    .data
                    .length
                    .min(object.length().saturating_sub(member.data.offset)),
            };
            if each(present) == AfterTheWindow::Stop {
                return Ok(());
            }
            at = member.data.end();
        }
    }
    Ok(())
}
