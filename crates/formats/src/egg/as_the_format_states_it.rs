use debar_platform::input::{InputError, ObjectBytes};

use crate::egg::record_search::{
    is_of_an_alz, next_record_from, next_record_of_either_kind_from, record_a_field_takes_in,
    record_with_bytes_in,
};
use crate::egg::records::{
    ARCHIVE, ARCHIVE_HEADER_BYTES, BLOCK, Block, COMMENT, DUMMY, ENCRYPTION, END, FILE,
    FILE_HEADER_BYTES, FILE_NAME, FieldHead, FieldRead, FileHead, MAGIC_BYTES, SOLID, SPLIT,
    UNIX_INFORMATION, WINDOWS_INFORMATION, block_at, bytes_at, bytes_that_must_follow,
    field_head_at, file_head_at, holds, left_from, magic_at,
};
use crate::mark_search::FoundMark;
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
    unproved_up_to: u64,
    fields_searched_up_to: u64,
    comments_searched_up_to: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bytes {
    ReadHere,
    InsideAnUnreadableRecord,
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
        bytes: Bytes,
    },
    Block {
        block: Block,
        bytes: Bytes,
    },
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
        unproved_up_to: 0,
        fields_searched_up_to: 0,
        comments_searched_up_to: 0,
    };

    pub const fn at_the_file_of_a_solid_archive(record_at: u64) -> Self {
        Self {
            at: record_at,
            solid: true,
            last_head_ended_at: record_at,
            inside: Inside::TheRecords,
            beyond_the_end: false,
            unproved_up_to: 0,
            fields_searched_up_to: 0,
            comments_searched_up_to: 0,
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

    fn beyond_the_end_from(self, at: u64) -> Self {
        Self {
            beyond_the_end: true,
            ..self.after_a_head(at, Inside::UnreadableBytes)
        }
    }

    fn behind_bytes_of_its_own(
        self,
        stored: ObjectWindow,
        archive: &Object<'_>,
    ) -> Result<(Bytes, Self), InputError> {
        if self.goes_on(archive)? {
            return Ok((Bytes::ReadHere, self));
        }
        if stored.offset < self.unproved_up_to {
            return Ok((Bytes::InsideAnUnreadableRecord, self));
        }
        let next = Self {
            unproved_up_to: stored.end(),
            ..self
        };
        Ok((Bytes::ReadHere, next))
    }

    fn taken_in_by_a_field(
        self,
        data: ObjectWindow,
        archive: &Object<'_>,
    ) -> Result<(Option<FoundMark>, Self), InputError> {
        let left = left_to_search(data, self.fields_searched_up_to);
        let taken_in = record_a_field_takes_in(archive, left)?;
        let searched = Self {
            fields_searched_up_to: searched_up_to(left, taken_in),
            ..self
        };
        Ok((taken_in, searched))
    }

    fn taken_in_by_a_comment(
        self,
        text: ObjectWindow,
        archive: &Object<'_>,
    ) -> Result<(Option<FoundMark>, Self), InputError> {
        let left = left_to_search(text, self.comments_searched_up_to);
        let taken_in = record_with_bytes_in(archive, left)?;
        let searched = Self {
            comments_searched_up_to: searched_up_to(left, taken_in),
            ..self
        };
        Ok((taken_in, searched))
    }

    fn goes_on(self, archive: &Object<'_>) -> Result<bool, InputError> {
        let magic = magic_at(archive, self.at)?;
        Ok(match self.inside {
            Inside::TheRecords => matches!(magic, Some(END | FILE | BLOCK | COMMENT)),
            Inside::AnArchive | Inside::TheArchivesFields | Inside::AFilesFields => magic.is_some(),
            Inside::UnreadableBytes => false,
        })
    }

    const fn at_a_found(self, record: FoundMark) -> Self {
        Self {
            at: record.at,
            inside: if record.mark == ARCHIVE {
                Inside::AnArchive
            } else {
                Inside::TheRecords
            },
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

fn left_to_search(data: ObjectWindow, searched_up_to: u64) -> ObjectWindow {
    let offset = data.offset.max(searched_up_to);
    ObjectWindow {
        offset,
        length: data.end().saturating_sub(offset),
    }
}

fn searched_up_to(searched: ObjectWindow, taken_in: Option<FoundMark>) -> u64 {
    let could_go_on_past_the_end = MAGIC_BYTES.saturating_sub(1);
    taken_in.map_or_else(
        || {
            let whole_up_to = searched.end().saturating_sub(could_go_on_past_the_end);
            searched.offset.max(whole_up_to)
        },
        |record| record.at,
    )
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
        return Ok(Read::OnlyStructure(place.beyond_the_end_from(MAGIC_BYTES)));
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
            let next = place.beyond_the_end_from(at.saturating_add(MAGIC_BYTES));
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
            let present = block.data_present_in(archive);
            let after = place.after_a_head(block.data_at, Inside::TheRecords);
            let next = Place {
                at: present.end(),
                inside: if block.is_cut_short_in(archive) {
                    Inside::UnreadableBytes
                } else {
                    after.inside
                },
                ..after
            };
            let (bytes, next) = next.behind_bytes_of_its_own(present, archive)?;
            Ok(stated(Stated::Block { block, bytes }, next))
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
    let (taken_in, after) = after.taken_in_by_a_comment(stored, archive)?;
    let next = if taken_in.is_some() {
        after.unreadable()
    } else {
        Place {
            at: stored.end(),
            ..after
        }
    };
    let (bytes, next) = next.behind_bytes_of_its_own(stored, archive)?;
    Ok(stated(
        Stated::Comment {
            stored,
            encrypted: head.is_encrypted(),
            of,
            bytes,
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
    let after = Place {
        solid: place.solid || (magic == SOLID && of == Holder::TheArchive),
        ..place.after_a_head(head.data_at, place.inside)
    };
    let ends_at = end_of_the_field(archive, head)?;
    if ends_at > archive.length() {
        return Ok(Read::OnlyStructure(after.unreadable()));
    }
    let data = ObjectWindow {
        offset: head.data_at,
        length: ends_at.saturating_sub(head.data_at),
    };
    let (taken_in, after) = after.taken_in_by_a_field(data, archive)?;
    if let Some(taken_in) = taken_in {
        return Ok(stated(
            unreadable_from(at, taken_in.at),
            Place {
                at: taken_in.at,
                ..after
            },
        ));
    }
    let next = Place {
        at: ends_at,
        ..after
    };
    Ok(match (magic, of) {
        (SOLID, Holder::TheArchive) if data.length > 0 => {
            stated(unreadable_from(at, ends_at), next)
        }
        (SPLIT, Holder::TheArchive) if joins_another_volume(archive, head)? => {
            stated(Stated::SeveralVolumes, next)
        }
        (ENCRYPTION, Holder::AFile) => stated(Stated::TheFileIsEncrypted, next),
        (
            SOLID | SPLIT | ENCRYPTION | FILE_NAME | WINDOWS_INFORMATION | UNIX_INFORMATION | DUMMY,
            Holder::TheArchive | Holder::AFile,
        ) => Read::OnlyStructure(next),
        (_, Holder::TheArchive | Holder::AFile) => stated(unreadable_from(at, ends_at), next),
    })
}

fn unreadable_from(at: u64, up_to: u64) -> Stated {
    Stated::Unreadable(ObjectWindow {
        offset: at,
        length: up_to.saturating_sub(at),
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
    if place.beyond_the_end {
        return found_beyond_the_end(archive, place);
    }
    let next = match next_record_from(archive, place.last_head_ended_at)? {
        Some(record) => place.at_a_found(record),
        None => Place {
            at: archive.length(),
            last_head_ended_at: u64::MAX,
            ..place
        },
    };
    let unreadable = left_from(archive, place.at);
    Ok(Some(Step {
        stated: unreadable_from(place.at, next.at.min(unreadable.end())),
        next,
    }))
}

fn found_beyond_the_end(archive: &Object<'_>, place: Place) -> Result<Option<Step>, InputError> {
    let Some(found) = next_record_of_either_kind_from(archive, place.last_head_ended_at)? else {
        return Ok(None);
    };
    let past_the_mark = found.at.saturating_add(MAGIC_BYTES);
    if is_of_an_alz(found) {
        return Ok(Some(unreadable_mark(
            found,
            place.beyond_the_end_from(past_the_mark),
        )));
    }
    let at_the_mark = Place {
        beyond_the_end: false,
        ..place.at_a_found(found)
    };
    let read = match at_the_mark.inside {
        Inside::AnArchive => archive_head(archive, at_the_mark)?,
        Inside::TheRecords
        | Inside::TheArchivesFields
        | Inside::AFilesFields
        | Inside::UnreadableBytes => record(archive, at_the_mark)?,
    };
    match read {
        Read::Stated(step) => Ok(Some(step)),
        Read::OnlyStructure(next) if next.inside == Inside::UnreadableBytes => Ok(Some(
            unreadable_mark(found, place.beyond_the_end_from(past_the_mark)),
        )),
        Read::OnlyStructure(next) => step_at(archive, next),
    }
}

fn unreadable_mark(found: FoundMark, next: Place) -> Step {
    Step {
        stated: unreadable_from(found.at, found.at.saturating_add(MAGIC_BYTES)),
        next,
    }
}
