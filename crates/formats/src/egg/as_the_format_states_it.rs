use debar_platform::input::{InputError, ObjectBytes};

use crate::egg::record_search::next_record_from;
use crate::egg::records::{
    ARCHIVE, ARCHIVE_HEADER_BYTES, BLOCK, Block, COMMENT, DUMMY, ENCRYPTION, END, FILE,
    FILE_HEADER_BYTES, FILE_NAME, FieldHead, FieldRead, FileHead, MAGIC_BYTES, SOLID, SPLIT,
    UNIX_INFORMATION, WINDOWS_INFORMATION, block_at, bytes_at, bytes_that_must_follow,
    field_head_at, file_head_at, holds, left_from, magic_at,
};
use crate::module::ObjectWindow;
use crate::object::Object;

const VERSION_AT: u64 = 4;
const VERSION: u16 = 0x0100;
const CODE_PAGE_BYTES: u64 = 2;
const PARENT_BYTES: u64 = 4;
const FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE: u64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub at: u64,
    pub solid: bool,
    last_head_ended_at: u64,
    inside: Inside,
    beyond_the_end: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inside {
    AnArchive,
    TheArchivesFields,
    AFilesFields,
    TheRecords,
    UnreadableBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    TheArchive,
    AFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stated {
    File(FileHead),
    TheFileIsEncrypted,
    SeveralVolumes,
    Comment {
        stored: ObjectWindow,
        encrypted: bool,
        of: Holder,
    },
    Block(Block),
    TheEnd,
    Unreadable(ObjectWindow),
}

pub struct Step {
    pub stated: Stated,
    pub next: Place,
}

impl Place {
    pub const THE_START: Self = Self {
        at: 0,
        solid: false,
        last_head_ended_at: 0,
        inside: Inside::AnArchive,
        beyond_the_end: false,
    };

    pub const fn at_the_file_of_a_solid_archive(record_at: u64) -> Self {
        Self {
            at: record_at,
            solid: true,
            last_head_ended_at: record_at,
            inside: Inside::TheRecords,
            beyond_the_end: false,
        }
    }

    fn after_a_head(self, at: u64, inside: Inside) -> Self {
        Self {
            at,
            last_head_ended_at: at,
            inside,
            ..self
        }
    }

    const fn past_every_record(self) -> Self {
        Self {
            last_head_ended_at: u64::MAX,
            inside: Inside::UnreadableBytes,
            ..self
        }
    }

    fn unreadable(self) -> Self {
        Self {
            inside: Inside::UnreadableBytes,
            ..self
        }
    }

    fn unreadable_past_its_magic(self) -> Self {
        Self {
            last_head_ended_at: self.at.saturating_add(MAGIC_BYTES),
            ..self.unreadable()
        }
    }
}

pub fn step_at(archive: &Object<'_>, from: Place) -> Result<Option<Step>, InputError> {
    let mut place = from;
    loop {
        let read = match place.inside {
            Inside::AnArchive => archive_head(archive, place)?,
            Inside::TheArchivesFields => field(archive, place, Holder::TheArchive)?,
            Inside::AFilesFields => field(archive, place, Holder::AFile)?,
            Inside::TheRecords => record(archive, place)?,
            Inside::UnreadableBytes => return found_behind_unreadable_bytes(archive, place),
        };
        match read {
            Read::Stated(step) => return Ok(Some(step)),
            Read::OnlyStructure(next) => place = next,
        }
    }
}

enum Read {
    Stated(Step),
    OnlyStructure(Place),
}

const fn stated(stated: Stated, next: Place) -> Read {
    Read::Stated(Step { stated, next })
}

fn only_starts_as_an_archive_does(archive: &Object<'_>) -> Result<bool, InputError> {
    let version = bytes_at(archive, VERSION_AT)?.map(u16::from_le_bytes);
    Ok(version != Some(VERSION)
        && !goes_on_at(archive, ARCHIVE_HEADER_BYTES)?
        && next_record_from(archive, MAGIC_BYTES)?.is_none())
}

fn archive_head(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    if place == Place::THE_START && only_starts_as_an_archive_does(archive)? {
        return Ok(Read::OnlyStructure(place.past_every_record()));
    }
    if magic_at(archive, place.at)? != Some(ARCHIVE)
        || !holds(archive, place.at, ARCHIVE_HEADER_BYTES)
    {
        return Ok(Read::OnlyStructure(place.unreadable_past_its_magic()));
    }
    let fields_at = place.at.saturating_add(ARCHIVE_HEADER_BYTES);
    Ok(Read::OnlyStructure(Place {
        solid: false,
        beyond_the_end: false,
        ..place.after_a_head(fields_at, Inside::TheArchivesFields)
    }))
}

fn record(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    let at = place.at;
    let unreadable = Ok(Read::OnlyStructure(place.unreadable()));
    let Some(magic) = magic_at(archive, at)? else {
        return unreadable;
    };
    match magic {
        END => {
            let next = Place {
                beyond_the_end: true,
                ..place.after_a_head(at.saturating_add(MAGIC_BYTES), Inside::UnreadableBytes)
            };
            Ok(stated(Stated::TheEnd, next))
        }
        FILE => {
            let fields_at = at.saturating_add(FILE_HEADER_BYTES);
            Ok(match file_head_at(archive, at)? {
                Some(head) => stated(
                    Stated::File(head),
                    place.after_a_head(fields_at, Inside::AFilesFields),
                ),
                None => Read::OnlyStructure(place.unreadable_past_its_magic()),
            })
        }
        BLOCK => {
            let Some(block) = block_at(archive, at)? else {
                return Ok(Read::OnlyStructure(place.unreadable_past_its_magic()));
            };
            let after = place.after_a_head(block.data_at, Inside::TheRecords);
            let next = Place {
                at: block.data_present_in(archive).end(),
                ..after
            };
            Ok(stated(
                Stated::Block(block),
                if block.is_cut_short_in(archive) {
                    next.unreadable()
                } else {
                    next
                },
            ))
        }
        COMMENT => comment(archive, place, Holder::TheArchive),
        _ => unreadable,
    }
}

fn comment(archive: &Object<'_>, place: Place, of: Holder) -> Result<Read, InputError> {
    let FieldRead::Head(head) = field_head_at(archive, place.at)? else {
        return Ok(Read::OnlyStructure(place.unreadable_past_its_magic()));
    };
    let stored = head.data();
    let after = place.after_a_head(stored.offset, place.inside);
    if stored.end() > archive.length() {
        return Ok(Read::OnlyStructure(after.unreadable()));
    }
    let next = Place {
        at: stored.end(),
        ..after
    };
    Ok(stated(
        Stated::Comment {
            stored,
            encrypted: head.is_encrypted(),
            of,
        },
        next,
    ))
}

fn field(archive: &Object<'_>, place: Place, of: Holder) -> Result<Read, InputError> {
    let at = place.at;
    let Some(magic) = magic_at(archive, at)? else {
        return Ok(Read::OnlyStructure(place.unreadable()));
    };
    match magic {
        END => {
            let behind = place.after_a_head(at.saturating_add(MAGIC_BYTES), Inside::TheRecords);
            return Ok(Read::OnlyStructure(behind));
        }
        COMMENT => return comment(archive, place, of),
        FILE | BLOCK => {
            return Ok(Read::OnlyStructure(Place {
                inside: Inside::TheRecords,
                ..place
            }));
        }
        _ => {}
    }
    let FieldRead::Head(head) = field_head_at(archive, at)? else {
        return Ok(Read::OnlyStructure(place.unreadable_past_its_magic()));
    };
    let after = place.after_a_head(head.data_at, place.inside);
    let ends_at = end_of_the_field(archive, head)?;
    if ends_at > archive.length() {
        return Ok(Read::OnlyStructure(after.unreadable()));
    }
    let next = Place {
        at: ends_at,
        ..after
    };
    Ok(match (magic, of) {
        (SOLID, Holder::TheArchive) => Read::OnlyStructure(Place {
            solid: true,
            ..next
        }),
        (SPLIT, Holder::TheArchive) if joins_another_volume(archive, head)? => {
            stated(Stated::SeveralVolumes, next)
        }
        (ENCRYPTION, Holder::AFile) => stated(Stated::TheFileIsEncrypted, next),
        (
            SOLID | SPLIT | ENCRYPTION | FILE_NAME | WINDOWS_INFORMATION | UNIX_INFORMATION | DUMMY,
            Holder::TheArchive | Holder::AFile,
        ) => Read::OnlyStructure(next),
        (_, Holder::TheArchive | Holder::AFile) => stated(
            Stated::Unreadable(ObjectWindow {
                offset: at,
                length: ends_at.saturating_sub(at),
            }),
            next,
        ),
    })
}

fn joins_another_volume(archive: &Object<'_>, head: FieldHead) -> Result<bool, InputError> {
    let volumes: Option<[u8; 8]> = bytes_at(archive, head.data_at)?;
    Ok(volumes.is_none_or(|volumes| volumes != [0; 8]))
}

fn end_of_the_field(archive: &Object<'_>, head: FieldHead) -> Result<u64, InputError> {
    let data = head.data();
    let beside_its_size = match head.magic {
        FILE_NAME => {
            let code_page = if head.names_a_code_page() {
                CODE_PAGE_BYTES
            } else {
                0
            };
            let parent = if head.names_a_parent() {
                PARENT_BYTES
            } else {
                0
            };
            data.end().saturating_add(code_page).saturating_add(parent)
        }
        ENCRYPTION if counts_its_own_head(archive, head)? => data
            .end()
            .saturating_sub(FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE),
        _ => return Ok(data.end()),
    };
    if beside_its_size != data.end()
        && !goes_on_at(archive, beside_its_size)?
        && goes_on_at(archive, data.end())?
    {
        return Ok(data.end());
    }
    Ok(beside_its_size)
}

fn counts_its_own_head(archive: &Object<'_>, head: FieldHead) -> Result<bool, InputError> {
    let method: Option<[u8; 1]> = bytes_at(archive, head.data_at)?;
    Ok(method
        .and_then(|[method]| bytes_that_must_follow(method))
        .is_some_and(|following| {
            u64::from(head.size)
                >= u64::from(following)
                    .saturating_add(1)
                    .saturating_add(FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE)
        }))
}

fn goes_on_at(archive: &Object<'_>, at: u64) -> Result<bool, InputError> {
    Ok(magic_at(archive, at)?.is_some_and(|magic| {
        matches!(
            magic,
            END | FILE
                | BLOCK
                | COMMENT
                | FILE_NAME
                | ENCRYPTION
                | WINDOWS_INFORMATION
                | UNIX_INFORMATION
                | SPLIT
                | SOLID
                | DUMMY
        )
    }))
}

fn found_behind_unreadable_bytes(
    archive: &Object<'_>,
    place: Place,
) -> Result<Option<Step>, InputError> {
    if place.last_head_ended_at > archive.length() {
        return Ok(None);
    }
    let found = next_record_from(archive, place.last_head_ended_at)?;
    let next = match found {
        Some(record) => Place {
            at: record.at,
            inside: if record.magic == ARCHIVE {
                Inside::AnArchive
            } else {
                Inside::TheRecords
            },
            ..place
        },
        None => Place {
            at: archive.length(),
            last_head_ended_at: u64::MAX,
            ..place
        },
    };
    if place.beyond_the_end {
        return match found {
            Some(_) => step_at_a_found_record(archive, next),
            None => Ok(None),
        };
    }
    let unreadable = left_from(archive, place.at);
    let to = next.at.max(place.at);
    Ok(Some(Step {
        stated: Stated::Unreadable(ObjectWindow {
            offset: place.at,
            length: unreadable.length.min(to.saturating_sub(place.at)),
        }),
        next,
    }))
}

fn step_at_a_found_record(archive: &Object<'_>, place: Place) -> Result<Option<Step>, InputError> {
    let place = Place {
        beyond_the_end: false,
        ..place
    };
    let read = match place.inside {
        Inside::AnArchive => archive_head(archive, place)?,
        Inside::TheRecords
        | Inside::TheArchivesFields
        | Inside::AFilesFields
        | Inside::UnreadableBytes => record(archive, place)?,
    };
    match read {
        Read::Stated(step) => Ok(Some(step)),
        Read::OnlyStructure(next) if next.inside == Inside::UnreadableBytes => Ok(None),
        Read::OnlyStructure(next) => step_at(archive, next),
    }
}
