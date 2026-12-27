use debar_platform::input::{InputError, ObjectBytes};

use crate::alz::records::{
    ARCHIVE, ARCHIVE_HEADER_BYTES, CENTRAL_PART, CENTRAL_PART_BYTES, END, END_OF_A_VOLUME, MEMBER,
    Member, SIGNATURE_BYTES, member_at, signature_at,
};
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::unread_bytes::{Ahead, Position};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    position: Position,
    reference: Reference,
    a_member_was_cut_short: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bytes {
    ReadHere,
    InsideAMemberCutShort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reference {
    StillReads,
    HasStopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stated {
    Member {
        member: Member,
        reference: Reference,
        bytes: Bytes,
    },
    Unreadable(ObjectWindow),
}

pub struct Step {
    pub stated: Stated,
    pub next: Place,
}

impl Place {
    pub const THE_START: Self = Self {
        position: Position::behind_a_record_read_up_to(ARCHIVE_HEADER_BYTES),
        reference: Reference::StillReads,
        a_member_was_cut_short: false,
    };

    const fn to(self, position: Position) -> Self {
        Self { position, ..self }
    }

    const fn past_the_reference_to(self, position: Position) -> Self {
        Self {
            reference: Reference::HasStopped,
            ..self.to(position)
        }
    }
}

pub fn step_at(archive: &Object<'_>, from: Place) -> Result<Option<Step>, InputError> {
    Ok(match walked_from(archive, from)? {
        Walked::AStep(step) => Some(step),
        Walked::ToTheEnd(_) => None,
    })
}

pub fn end_of_an_archive(archive: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut place = Place::THE_START;
    loop {
        match walked_from(archive, place)? {
            Walked::AStep(step) => place = step.next,
            Walked::ToTheEnd(last) => return Ok(vec![last.position.read_up_to()]),
        }
    }
}

enum Walked {
    AStep(Step),
    ToTheEnd(Place),
}

fn walked_from(archive: &Object<'_>, from: Place) -> Result<Walked, InputError> {
    let mut place = from;
    loop {
        let (stated, next) = match place.position.ahead(archive)? {
            Ahead::ARecord(position) => match record(archive, place.to(position))? {
                Read::Member(step) => return Ok(Walked::AStep(step)),
                Read::OnlyStructure(next) => {
                    place = next;
                    continue;
                }
            },
            Ahead::AnUnreadMark { unread, .. }
                if place.position.is_known_by_the_record_before() =>
            {
                let past_it = Position::behind_a_record_read_up_to(place.position.at);
                (Stated::Unreadable(unread), place.to(past_it))
            }
            Ahead::AnUnreadMark {
                found,
                after_the_end: true,
                ..
            } if found.mark == ARCHIVE => {
                let behind_its_head = found.at.saturating_add(ARCHIVE_HEADER_BYTES);
                place = place.to(Position::behind_a_record_read_up_to(behind_its_head));
                continue;
            }
            Ahead::AnUnreadMark { found, unread, .. } => (
                Stated::Unreadable(unread),
                place.to(Position::at_a_mark(found)),
            ),
            Ahead::NoRecord { unread, next } => (Stated::Unreadable(unread), place.to(next)),
            Ahead::Nothing => return Ok(Walked::ToTheEnd(place)),
        };
        return Ok(Walked::AStep(Step { stated, next }));
    }
}

pub fn next_member_of_the_reference(
    archive: &Object<'_>,
    from: Place,
) -> Result<Option<(Member, Place)>, InputError> {
    let mut place = from;
    while place.reference == Reference::StillReads {
        match record(archive, place)? {
            Read::Member(Step {
                stated: Stated::Member { member, .. },
                next,
            }) => return Ok(Some((member, next))),
            Read::Member(_) => break,
            Read::OnlyStructure(next) => place = next,
        }
    }
    Ok(None)
}

enum Read {
    Member(Step),
    OnlyStructure(Place),
}

fn record(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    let position = place.position;
    let behind_its_mark = position.at.saturating_add(SIGNATURE_BYTES);
    let next = match signature_at(archive, position.at)? {
        Some(MEMBER) => {
            if let Some(member) = member_at(archive, position.at)? {
                return Ok(Read::Member(behind_a_member(archive, place, member)));
            }
            place.past_the_reference_to(position.no_record_here(archive))
        }
        Some(CENTRAL_PART) if position.is_known_by_the_record_before() => {
            let ends_at = behind_its_mark
                .saturating_add(CENTRAL_PART_BYTES)
                .min(archive.length());
            place.to(Position::behind_a_record(
                behind_its_mark,
                nothing_handed_on(ends_at),
            ))
        }
        Some(END | END_OF_A_VOLUME) if position.is_known_by_the_record_before() => {
            place.past_the_reference_to(Position::after_the_end(archive, behind_its_mark))
        }
        _ => place.past_the_reference_to(position.no_record_here(archive)),
    };
    Ok(Read::OnlyStructure(next))
}

fn behind_a_member(archive: &Object<'_>, place: Place, member: Member) -> Step {
    let is_cut_short = member.is_cut_short_in(archive);
    let stated = Stated::Member {
        member,
        reference: place.reference,
        bytes: if is_cut_short && place.a_member_was_cut_short {
            Bytes::InsideAMemberCutShort
        } else {
            Bytes::ReadHere
        },
    };
    let next = if is_cut_short {
        let behind_its_mark = place.position.at.saturating_add(SIGNATURE_BYTES);
        Place {
            a_member_was_cut_short: true,
            ..place.past_the_reference_to(Position::no_record_from(archive, behind_its_mark))
        }
    } else {
        place.to(Position::behind_a_record(
            member.name.offset,
            member.data_in(archive),
        ))
    };
    Step { stated, next }
}

const fn nothing_handed_on(at: u64) -> ObjectWindow {
    ObjectWindow {
        offset: at,
        length: 0,
    }
}
