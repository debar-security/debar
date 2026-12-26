use debar_platform::input::{InputError, ObjectBytes};

use crate::alz::records as alz;
use crate::egg::records::{
    ARCHIVE, ARCHIVE_HEADER_BYTES, BLOCK, Block, COMMENT, DUMMY, ENCRYPTION, END, FILE,
    FILE_HEADER_BYTES, FILE_NAME, FieldHead, FieldRead, FileHead, MAGIC_BYTES, SOLID, SPLIT,
    UNIX_INFORMATION, WINDOWS_INFORMATION, block_at, bytes_at, bytes_that_must_follow,
    field_head_at, file_head_at, holds, magic_at,
};
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::unread_bytes::{Ahead, FoundMark, Position};

const VERSION_AT: u64 = 4;
const VERSION: u16 = 0x0100;
const CODE_PAGE_BYTES: u64 = 2;
const PARENT_BYTES: u64 = 4;
const FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE: u64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub solid: bool,
    position: Position,
    inside: Inside,
    blocks_unproved_up_to: u64,
    comments_handed_on_up_to: u64,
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
        solid: false,
        position: Position::behind_a_record_read_up_to(0),
        inside: Inside::AnArchive,
        blocks_unproved_up_to: 0,
        comments_handed_on_up_to: 0,
    };

    const fn to(self, position: Position) -> Self {
        Self { position, ..self }
    }

    const fn inside(self, inside: Inside) -> Self {
        Self { inside, ..self }
    }

    fn behind_a_head(self, read_up_to: u64, inside: Inside) -> Self {
        self.inside(inside)
            .to(Position::behind_a_record_read_up_to(read_up_to))
    }

    fn no_record_here(self, archive: &Object<'_>) -> Read {
        Read::OnlyStructure(self.to(self.position.no_record_here(archive)))
    }

    fn after_the_end(self, archive: &Object<'_>, from: u64) -> Self {
        self.inside(Inside::TheRecords)
            .to(Position::after_the_end(archive, from))
    }

    fn at_a_mark(self, found: FoundMark) -> Self {
        let inside = if found.mark == ARCHIVE {
            Inside::AnArchive
        } else {
            self.inside
        };
        self.inside(inside).to(Position::at_a_mark(found))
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
                Read::Stated(step) => return Ok(Walked::AStep(step)),
                Read::OnlyStructure(next) => {
                    place = next;
                    continue;
                }
            },
            Ahead::AnUnreadMark {
                found,
                after_the_end: true,
                ..
            } if found.mark == ARCHIVE => {
                place = place.at_a_mark(found);
                continue;
            }
            Ahead::AnUnreadMark { found, unread, .. } => {
                (Stated::Unreadable(unread), place.at_a_mark(found))
            }
            Ahead::NoRecord { unread, next } => (Stated::Unreadable(unread), place.to(next)),
            Ahead::Nothing => return Ok(Walked::ToTheEnd(place)),
        };
        return Ok(Walked::AStep(Step { stated, next }));
    }
}

enum Read {
    Stated(Step),
    OnlyStructure(Place),
}

const fn stated(stated: Stated, next: Place) -> Read {
    Read::Stated(Step { stated, next })
}

fn record(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    match place.inside {
        Inside::AnArchive => archive_head(archive, place),
        Inside::TheArchivesFields => field(archive, place, Holder::TheArchive),
        Inside::AFilesFields => field(archive, place, Holder::AFile),
        Inside::TheRecords => record_of_an_archive(archive, place),
    }
}

fn archive_head(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    let at = place.position.at;
    if at == 0 && only_starts_as_an_archive_does(archive)? {
        return Ok(Read::OnlyStructure(
            place
                .inside(Inside::TheArchivesFields)
                .to(Position::after_the_end(archive, MAGIC_BYTES)),
        ));
    }
    if magic_at(archive, at)? != Some(ARCHIVE) || !holds(archive, at, ARCHIVE_HEADER_BYTES) {
        return Ok(place.inside(Inside::TheRecords).no_record_here(archive));
    }
    let fields_at = at.saturating_add(ARCHIVE_HEADER_BYTES);
    Ok(Read::OnlyStructure(Place {
        solid: false,
        ..place.behind_a_head(fields_at, Inside::TheArchivesFields)
    }))
}

fn only_starts_as_an_archive_does(archive: &Object<'_>) -> Result<bool, InputError> {
    let version = bytes_at(archive, VERSION_AT)?.map(u16::from_le_bytes);
    Ok(version != Some(VERSION) && !goes_on_at(archive, ARCHIVE_HEADER_BYTES)?)
}

fn record_of_an_archive(archive: &Object<'_>, place: Place) -> Result<Read, InputError> {
    let at = place.position.at;
    match magic_at(archive, at)? {
        Some(END) if place.position.is_known_by_the_record_before() => {
            let next = place.after_the_end(archive, at.saturating_add(MAGIC_BYTES));
            Ok(stated(Stated::TheEnd, next))
        }
        Some(FILE) => {
            let fields_at = at.saturating_add(FILE_HEADER_BYTES);
            Ok(match file_head_at(archive, at)? {
                Some(head) => stated(
                    Stated::File(head),
                    place.behind_a_head(fields_at, Inside::AFilesFields),
                ),
                None => place.no_record_here(archive),
            })
        }
        Some(BLOCK) => match block_at(archive, at)? {
            Some(block) => behind_a_block(archive, place, block),
            None => Ok(place.no_record_here(archive)),
        },
        Some(COMMENT) => comment(archive, place, Holder::TheArchive),
        _ => Ok(place.no_record_here(archive)),
    }
}

fn behind_a_block(archive: &Object<'_>, place: Place, block: Block) -> Result<Read, InputError> {
    let present = block.data_present_in(archive);
    let its_size_holds = !block.is_cut_short_in(archive)
        && matches!(
            magic_at(archive, present.end())?,
            Some(END | FILE | BLOCK | COMMENT)
        );
    if its_size_holds {
        let next = place.to(Position::behind_a_record(block.data_at, present));
        let bytes = Bytes::ReadHere;
        return Ok(stated(Stated::Block { block, bytes }, next));
    }
    let bytes = Bytes::beginning_at(block.data_at, place.blocks_unproved_up_to);
    let next = Place {
        blocks_unproved_up_to: place.blocks_unproved_up_to.max(present.end()),
        ..place.to(Position::no_record_from(archive, block.data_at))
    };
    Ok(stated(Stated::Block { block, bytes }, next))
}

impl Bytes {
    const fn beginning_at(at: u64, handed_on_up_to: u64) -> Self {
        if at < handed_on_up_to {
            Self::InsideAnUnreadableRecord
        } else {
            Self::ReadHere
        }
    }
}

fn comment(archive: &Object<'_>, place: Place, of: Holder) -> Result<Read, InputError> {
    let FieldRead::Head(head) = field_head_at(archive, place.position.at)? else {
        return Ok(place.no_record_here(archive));
    };
    let stored = head.data();
    if stored.end() > archive.length() {
        return Ok(behind_a_field_cut_short(archive, place));
    }
    let encrypted = head.is_encrypted();
    let bytes = Bytes::beginning_at(stored.offset, place.comments_handed_on_up_to);
    let is_opened_as_an_archive = !encrypted
        && bytes == Bytes::ReadHere
        && stored.length >= MAGIC_BYTES
        && matches!(
            magic_at(archive, stored.offset)?,
            Some(ARCHIVE | alz::ARCHIVE)
        );
    let next = Place {
        comments_handed_on_up_to: place.comments_handed_on_up_to.max(stored.end()),
        ..if is_opened_as_an_archive {
            place.to(Position::behind_a_record(stored.offset, stored))
        } else {
            behind_a_field(place, stored.offset, stored.end())
        }
    };
    Ok(stated(
        Stated::Comment {
            stored,
            encrypted,
            of,
            bytes,
        },
        next,
    ))
}

fn behind_a_field(place: Place, read_up_to: u64, ends_at: u64) -> Place {
    let nothing_handed_on = ObjectWindow {
        offset: ends_at,
        length: 0,
    };
    place.to(Position::behind_a_record(read_up_to, nothing_handed_on))
}

fn behind_a_field_cut_short(archive: &Object<'_>, place: Place) -> Read {
    let behind_its_mark = place.position.at.saturating_add(MAGIC_BYTES);
    Read::OnlyStructure(place.to(Position::no_record_from(archive, behind_its_mark)))
}

fn field(archive: &Object<'_>, place: Place, of: Holder) -> Result<Read, InputError> {
    let at = place.position.at;
    match magic_at(archive, at)? {
        Some(END) => {
            let fields_end = at.saturating_add(MAGIC_BYTES);
            return Ok(Read::OnlyStructure(
                place.behind_a_head(fields_end, Inside::TheRecords),
            ));
        }
        Some(COMMENT) => return comment(archive, place, of),
        Some(FILE | BLOCK) => {
            return record_of_an_archive(archive, place.inside(Inside::TheRecords));
        }
        None
        | Some(
            ARCHIVE
            | alz::ARCHIVE
            | alz::MEMBER
            | alz::CENTRAL_PART
            | alz::END
            | alz::END_OF_A_VOLUME,
        ) => return Ok(place.no_record_here(archive)),
        Some(_) => {}
    }
    let FieldRead::Head(head) = field_head_at(archive, at)? else {
        return Ok(place.no_record_here(archive));
    };
    let place = Place {
        solid: place.solid || (head.magic == SOLID && of == Holder::TheArchive),
        ..place
    };
    let ends_at = end_of_the_field(archive, head)?;
    if ends_at > archive.length() {
        return Ok(behind_a_field_cut_short(archive, place));
    }
    let next = behind_a_field(place, head.data_at, ends_at);
    Ok(match (head.magic, of) {
        (SPLIT, Holder::TheArchive) if joins_another_volume(archive, head)? => {
            stated(Stated::SeveralVolumes, next)
        }
        (ENCRYPTION, Holder::AFile) => stated(Stated::TheFileIsEncrypted, next),
        (
            SOLID | SPLIT | ENCRYPTION | FILE_NAME | WINDOWS_INFORMATION | UNIX_INFORMATION | DUMMY,
            Holder::TheArchive | Holder::AFile,
        ) => Read::OnlyStructure(next),
        (_, Holder::TheArchive | Holder::AFile) => {
            let unknown = ObjectWindow {
                offset: at,
                length: ends_at.saturating_sub(at),
            };
            let next = behind_a_field(place, at, ends_at);
            stated(Stated::Unreadable(unknown), next)
        }
    })
}

fn joins_another_volume(archive: &Object<'_>, head: FieldHead) -> Result<bool, InputError> {
    let volumes: Option<[u8; 8]> = bytes_at(archive, head.data_at)?;
    Ok(volumes.is_none_or(|volumes| volumes != [0; 8]))
}

fn end_of_the_field(archive: &Object<'_>, head: FieldHead) -> Result<u64, InputError> {
    let as_its_size_says = head.data().end();
    match head.magic {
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
            let behind_the_whole_name = as_its_size_says
                .saturating_add(code_page)
                .saturating_add(parent);
            let its_size_counts_all =
                behind_the_whole_name == as_its_size_says || goes_on_at(archive, as_its_size_says)?;
            Ok(if its_size_counts_all {
                as_its_size_says
            } else {
                behind_the_whole_name
            })
        }
        ENCRYPTION if counts_its_own_head(archive, head)? => {
            let without_its_own_head =
                as_its_size_says.saturating_sub(FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE);
            let its_size_is_right = !goes_on_at(archive, without_its_own_head)?
                && goes_on_at(archive, as_its_size_says)?;
            Ok(if its_size_is_right {
                as_its_size_says
            } else {
                without_its_own_head
            })
        }
        _ => Ok(as_its_size_says),
    }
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
