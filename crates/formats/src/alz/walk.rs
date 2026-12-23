use debar_platform::input::{InputError, ObjectBytes};

use crate::alz::member_search::{next_mark_from, next_member_from};
use crate::alz::records::{
    ARCHIVE, ARCHIVE_HEADER_BYTES, CENTRAL_PART, CENTRAL_PART_BYTES, END, END_OF_A_VOLUME, MEMBER,
    Member, SIGNATURE_BYTES, member_at, signature_at,
};
use crate::module::ObjectWindow;
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    at: u64,
    inside: Inside,
    reference: Reference,
    a_member_was_cut_short: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bytes {
    ReadHere,
    InsideAMemberCutShort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inside {
    TheRecords,
    UnreadableBytes { search_from: u64 },
    TheBytesAfterTheEnd,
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
    NoEnd,
    Unreadable(ObjectWindow),
}

pub struct Step {
    pub stated: Stated,
    pub next: Place,
}

impl Place {
    pub const THE_START: Self = Self {
        at: ARCHIVE_HEADER_BYTES,
        inside: Inside::TheRecords,
        reference: Reference::StillReads,
        a_member_was_cut_short: false,
    };

    const fn after_the_end_at(self, at: u64) -> Self {
        Self {
            at,
            inside: Inside::TheBytesAfterTheEnd,
            reference: Reference::HasStopped,
            ..self
        }
    }

    const fn unreadable_searched_from(self, search_from: u64) -> Self {
        Self {
            inside: Inside::UnreadableBytes { search_from },
            reference: Reference::HasStopped,
            ..self
        }
    }
}

pub fn step_at(archive: &Object<'_>, from: Place) -> Result<Option<Step>, InputError> {
    let mut place = from;
    loop {
        let search_from = match place.inside {
            Inside::TheRecords => {
                match record(archive, place)? {
                    Read::Stated(step) => return Ok(Some(step)),
                    Read::OnlyStructure(next) => place = next,
                }
                continue;
            }
            Inside::UnreadableBytes { search_from } => search_from,
            Inside::TheBytesAfterTheEnd => match behind_the_end(archive, place)? {
                Behind::Records(next) => {
                    place = next;
                    continue;
                }
                Behind::AnUnreadableMark(step) => return Ok(Some(step)),
                Behind::Nothing => return Ok(None),
            },
        };
        let found = next_member_from(archive, search_from)?;
        let goes_on_at = found.unwrap_or_else(|| archive.length());
        return Ok(Some(Step {
            stated: Stated::Unreadable(ObjectWindow {
                offset: place.at,
                length: goes_on_at.saturating_sub(place.at),
            }),
            next: Place {
                at: goes_on_at,
                inside: if found.is_some() {
                    Inside::TheRecords
                } else {
                    Inside::TheBytesAfterTheEnd
                },
                ..place
            },
        }));
    }
}

enum Behind {
    Records(Place),
    AnUnreadableMark(Step),
    Nothing,
}

fn behind_the_end(archive: &Object<'_>, place: Place) -> Result<Behind, InputError> {
    let Some(mark) = next_mark_from(archive, place.at)? else {
        return Ok(Behind::Nothing);
    };
    let records_at = match mark.signature {
        MEMBER => Some(mark.at),
        ARCHIVE => Some(mark.at.saturating_add(ARCHIVE_HEADER_BYTES)),
        _ => None,
    };
    if let Some(at) = records_at
        && a_record_is_readable_at(archive, at)?
    {
        return Ok(Behind::Records(Place {
            at,
            inside: Inside::TheRecords,
            ..place
        }));
    }
    Ok(Behind::AnUnreadableMark(Step {
        stated: Stated::Unreadable(ObjectWindow {
            offset: mark.at,
            length: SIGNATURE_BYTES,
        }),
        next: place.after_the_end_at(mark.at.saturating_add(SIGNATURE_BYTES)),
    }))
}

fn a_record_is_readable_at(archive: &Object<'_>, at: u64) -> Result<bool, InputError> {
    Ok(match signature_at(archive, at)? {
        Some(MEMBER) => member_at(archive, at)?.is_some(),
        Some(CENTRAL_PART | END | END_OF_A_VOLUME) => true,
        Some(_) | None => false,
    })
}

enum Read {
    Stated(Step),
    OnlyStructure(Place),
}

fn record(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    let at = place.at;
    let after = at.saturating_add(SIGNATURE_BYTES);
    let Some(signature) = signature_at(archive, at)? else {
        return Ok(Read::Stated(Step {
            stated: Stated::NoEnd,
            next: place.after_the_end_at(at),
        }));
    };
    Ok(match signature {
        MEMBER => match member_at(archive, at)? {
            Some(member) => Read::Stated(after_a_member(archive, place, member)),
            None => Read::OnlyStructure(place.unreadable_searched_from(after)),
        },
        CENTRAL_PART => Read::OnlyStructure(Place {
            at: after
                .saturating_add(CENTRAL_PART_BYTES)
                .min(archive.length()),
            ..place
        }),
        END | END_OF_A_VOLUME => Read::OnlyStructure(place.after_the_end_at(after)),
        _ => Read::OnlyStructure(place.unreadable_searched_from(after)),
    })
}

fn after_a_member(archive: &Object<'_>, place: Place, member: Member) -> Step {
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
        Place {
            at: member.data_at,
            a_member_was_cut_short: true,
            ..place
        }
        .unreadable_searched_from(place.at.saturating_add(SIGNATURE_BYTES))
    } else {
        Place {
            at: member.data_in(archive).end(),
            ..place
        }
    };
    Step { stated, next }
}
