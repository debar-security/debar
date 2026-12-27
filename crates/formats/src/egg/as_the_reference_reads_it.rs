use debar_platform::input::{InputError, ObjectBytes};

use crate::egg::records::{
    ARCHIVE, ARCHIVE_HEADER_BYTES, BLOCK, Block, COMMENT, ENCRYPTION, END, FILE, FILE_HEADER_BYTES,
    FILE_NAME, FieldHead, FieldRead, FileHead, MAGIC_BYTES, SOLID, SPLIT, SPLIT_FIELD_BYTES,
    UNIX_INFORMATION, WINDOWS_INFORMATION, block_at, bytes_at, bytes_that_must_follow,
    field_head_at, file_head_at, holds, magic_at,
};
use crate::module::ObjectWindow;
use crate::object::Object;

const CODE_PAGE_BYTES: u64 = 2;
const PARENT_BYTES: u64 = 4;
const WINDOWS_INFORMATION_BYTES: u64 = 9;
const ATTRIBUTES_AT: u64 = 8;
const UNIX_INFORMATION_BYTES: u64 = 20;
const FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE: u32 = 7;
const METHOD_LEFT_UNKNOWN: [u8; 2] = [5, 6];
const DIRECTORY_ATTRIBUTE: u8 = 0x40;
const DIRECTORY_MODE: u32 = 0x4_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub at: u64,
    pub solid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    pub stored: ObjectWindow,
    pub code_page: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedFile {
    pub head: FileHead,
    pub name: Option<Name>,
    pub encrypted: bool,
    attributes: Option<u8>,
    mode: Option<u32>,
}

impl ListedFile {
    pub fn is_a_directory(&self) -> bool {
        self.attributes
            .is_some_and(|attributes| attributes & DIRECTORY_ATTRIBUTE != 0)
            || self.mode.is_some_and(|mode| mode & DIRECTORY_MODE != 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Comment {
    pub stored: ObjectWindow,
    pub in_whole_characters: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    File(ListedFile),
    Block(Block),
    Comment(Comment),
    TheEnd,
    GivenUp,
}

enum Field {
    Read { next: u64 },
    Unreadable { at: u64 },
}

pub fn first_place(archive: &Object<'_>) -> Result<Option<Place>, InputError> {
    if magic_at(archive, 0)? != Some(ARCHIVE) || !holds(archive, 0, ARCHIVE_HEADER_BYTES) {
        return Ok(None);
    }
    let mut fields = ArchiveFields::default();
    let read = each_field(archive, ARCHIVE_HEADER_BYTES, &mut |head| {
        fields.take(archive, head)
    })?;
    Ok(read.map(|at| Place {
        at,
        solid: fields.solid,
    }))
}

pub fn step_at(archive: &Object<'_>, place: Place) -> Result<(Step, Place), InputError> {
    let to = |at: u64| Place { at, ..place };
    let Some(magic) = magic_at(archive, place.at)? else {
        return Ok((Step::TheEnd, place));
    };
    let given_up = Ok((Step::GivenUp, place));
    match magic {
        END => Ok((Step::TheEnd, to(place.at.saturating_add(MAGIC_BYTES)))),
        FILE => {
            let Some(head) = file_head_at(archive, place.at)? else {
                return given_up;
            };
            let mut file = ListedFile {
                head,
                name: None,
                encrypted: false,
                attributes: None,
                mode: None,
            };
            let fields_at = place.at.saturating_add(FILE_HEADER_BYTES);
            let read = each_field(archive, fields_at, &mut |head| file.take(archive, head))?;
            Ok(match read {
                Some(at) => (Step::File(file), to(at)),
                None => (Step::GivenUp, place),
            })
        }
        BLOCK => {
            let Some(block) = block_at(archive, place.at)? else {
                return given_up;
            };
            if !holds(archive, block.data_at, block.packed) {
                return given_up;
            }
            let next = to(block.data_at.saturating_add(block.packed));
            Ok((Step::Block(block), next))
        }
        COMMENT => {
            let FieldRead::Head(head) = field_head_at(archive, place.at)? else {
                return given_up;
            };
            let stored = head.data();
            if !holds(archive, stored.offset, stored.length) {
                return given_up;
            }
            let next = to(stored.end());
            if head.is_encrypted() {
                return Ok((Step::TheEnd, next));
            }
            let comment = Comment {
                stored,
                in_whole_characters: head.names_a_code_page(),
            };
            Ok((Step::Comment(comment), next))
        }
        _ => given_up,
    }
}

fn each_field(
    archive: &Object<'_>,
    fields_at: u64,
    take: &mut dyn FnMut(FieldHead) -> Result<Field, InputError>,
) -> Result<Option<u64>, InputError> {
    let mut at = fields_at;
    while at < archive.length() {
        let Some(magic) = magic_at(archive, at)? else {
            return Ok(None);
        };
        if magic == END {
            return Ok(Some(at.saturating_add(MAGIC_BYTES)));
        }
        let head = match field_head_at(archive, at)? {
            FieldRead::Head(head) => head,
            FieldRead::CutShort { read_up_to } => return Ok(Some(read_up_to)),
        };
        match take(head)? {
            Field::Read { next } => at = next,
            Field::Unreadable { at } => return Ok(Some(at)),
        }
    }
    Ok(Some(at))
}

fn encryption_field(
    archive: &Object<'_>,
    head: FieldHead,
    already_encrypted: &mut bool,
) -> Result<Field, InputError> {
    let unreadable = Ok(Field::Unreadable { at: head.data_at });
    let size = head
        .size
        .wrapping_sub(FIELD_HEAD_COUNTED_IN_AN_ENCRYPTION_SIZE);
    if *already_encrypted || !holds(archive, head.data_at, u64::from(size)) {
        return unreadable;
    }
    let Some([method]) = bytes_at(archive, head.data_at)? else {
        return unreadable;
    };
    let following = size.saturating_sub(1);
    let known = !METHOD_LEFT_UNKNOWN.contains(&method)
        && bytes_that_must_follow(method).is_some_and(|wanted| {
            if method == 0 {
                following == wanted
            } else {
                following >= wanted
            }
        });
    if !known {
        return unreadable;
    }
    *already_encrypted = true;
    Ok(Field::Read {
        next: head.data_at.saturating_add(u64::from(size)),
    })
}

#[derive(Default)]
struct ArchiveFields {
    solid: bool,
    split: bool,
    encrypted: bool,
}

impl ArchiveFields {
    fn take(&mut self, archive: &Object<'_>, head: FieldHead) -> Result<Field, InputError> {
        let twice = match head.magic {
            ENCRYPTION => return encryption_field(archive, head, &mut self.encrypted),
            SOLID => std::mem::replace(&mut self.solid, true),
            SPLIT => {
                std::mem::replace(&mut self.split, true)
                    || (u64::from(head.size) == SPLIT_FIELD_BYTES
                        && !holds(archive, head.data_at, SPLIT_FIELD_BYTES))
            }
            _ => false,
        };
        Ok(if twice {
            Field::Unreadable { at: head.data_at }
        } else {
            Field::Read {
                next: head.data().end(),
            }
        })
    }
}

impl ListedFile {
    fn take(&mut self, archive: &Object<'_>, head: FieldHead) -> Result<Field, InputError> {
        let data = head.data();
        let unreadable = Ok(Field::Unreadable { at: data.offset });
        match head.magic {
            FILE_NAME => return self.take_a_name(archive, head),
            ENCRYPTION => return encryption_field(archive, head, &mut self.encrypted),
            COMMENT => {
                if !holds(archive, data.offset, data.length) {
                    return unreadable;
                }
            }
            WINDOWS_INFORMATION => {
                if self.attributes.is_some()
                    || !holds(archive, data.offset, WINDOWS_INFORMATION_BYTES)
                {
                    return unreadable;
                }
                let attributes = bytes_at(archive, data.offset.saturating_add(ATTRIBUTES_AT))?;
                self.attributes = attributes.map(|[attributes]| attributes);
            }
            UNIX_INFORMATION => {
                if self.mode.is_some() || !holds(archive, data.offset, UNIX_INFORMATION_BYTES) {
                    return unreadable;
                }
                self.mode = bytes_at(archive, data.offset)?.map(u32::from_le_bytes);
            }
            _ => {}
        }
        Ok(Field::Read { next: data.end() })
    }

    fn take_a_name(&mut self, archive: &Object<'_>, head: FieldHead) -> Result<Field, InputError> {
        let data = head.data();
        let mut at = data.offset;
        if self.name.is_some() || !holds(archive, at, data.length) {
            return Ok(Field::Unreadable { at });
        }
        let mut code_page = None;
        if head.names_a_code_page() {
            if data.end().saturating_sub(at) < CODE_PAGE_BYTES {
                return Ok(Field::Unreadable { at });
            }
            code_page = bytes_at(archive, at)?.map(u16::from_le_bytes);
            at = at.saturating_add(CODE_PAGE_BYTES);
        }
        if head.names_a_parent() {
            if data.end().saturating_sub(at) < PARENT_BYTES {
                return Ok(Field::Unreadable { at });
            }
            at = at.saturating_add(PARENT_BYTES);
        }
        let stored = ObjectWindow {
            offset: at,
            length: data.end().saturating_sub(at),
        };
        if stored.length == 0 {
            return Ok(Field::Unreadable { at });
        }
        self.name = Some(Name { stored, code_page });
        Ok(Field::Read {
            next: at.saturating_add(data.length),
        })
    }
}
