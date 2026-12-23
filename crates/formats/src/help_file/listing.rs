use debar_platform::input::{InputError, ObjectBytes};

use crate::help_file::header::Header;
use crate::help_file::numbers::{Cursor, low_half};
use crate::little_endian::Fields;
use crate::object::Object;

pub const LISTING_CHUNK: &[u8] = b"PMGL";
pub const LISTING_ENTRIES_AT: usize = 20;
pub const ENTRY_COUNT_BYTES: usize = 2;
const FREE_SPACE_AT: usize = 4;
const INDEX_CHUNK: &[u8] = b"PMGI";
const SYSTEM_NAME: &[u8] = b"::";
const UNITS_FOR_AN_ENTRY: u64 = 4;
const UNITS_FOR_A_CHUNK: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub section: u32,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedAs {
    Member,
    SystemFile,
    PassedOver,
}

pub enum Listed<'l> {
    Entry {
        name: &'l [u8],
        place: Place,
        listed_as: ListedAs,
    },
    RestOfTheChunkUnreadable,
    ChunkNotAsItSays,
    ChunkCutShort,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chunks {
    TheReferenceReads,
    BesideThem,
}

pub struct Listing {
    chunks: Chunks,
    next_chunk: Option<u32>,
    bytes: Vec<u8>,
    at: usize,
    entries_left: u16,
    a_number_was_unreadable: bool,
    last_entry_read: bool,
    read_before: bool,
}

impl Listing {
    pub const fn starting(chunks: Chunks, header: &Header) -> Self {
        Self {
            chunks,
            next_chunk: Some(match chunks {
                Chunks::TheReferenceReads => header.first_listing_chunk,
                Chunks::BesideThem => 0,
            }),
            bytes: Vec::new(),
            at: 0,
            entries_left: 0,
            a_number_was_unreadable: false,
            last_entry_read: false,
            read_before: false,
        }
    }

    pub const fn read_again(mut self) -> Self {
        self.read_before = true;
        self
    }

    pub fn next(&mut self, file: &Object<'_>, header: &Header) -> Result<Listed<'_>, InputError> {
        while self.entries_left == 0 {
            if std::mem::take(&mut self.last_entry_read) && !self.ends_where_the_free_space_starts()
            {
                return Ok(Listed::ChunkNotAsItSays);
            }
            let Some(chunk) = self.chunk_after(header) else {
                return Ok(Listed::Ended);
            };
            let at = header.chunk_at(chunk);
            let length = u64::from(header.chunk_bytes);
            if at.saturating_add(length) > file.length() {
                self.next_chunk = None;
                return Ok(Listed::ChunkCutShort);
            }
            file.work().charge_within_the_budget(UNITS_FOR_A_CHUNK)?;
            self.bytes
                .resize(usize::try_from(length).unwrap_or(usize::MAX), 0);
            if self.read_before {
                file.read_again_at(at, &mut self.bytes)?;
            } else {
                file.read_at(at, &mut self.bytes)?;
            }
            if self.bytes.starts_with(LISTING_CHUNK) {
                self.at = LISTING_ENTRIES_AT;
                self.entries_left = Fields::of(&self.bytes).u16_at(self.entries_end());
                self.last_entry_read = self.entries_left == 0;
            } else if !self.bytes.starts_with(INDEX_CHUNK) {
                return Ok(Listed::ChunkNotAsItSays);
            }
        }
        file.work().charge_within_the_budget(UNITS_FOR_AN_ENTRY)?;
        self.entries_left = self.entries_left.saturating_sub(1);
        let by_the_reference =
            self.chunks == Chunks::TheReferenceReads && !self.a_number_was_unreadable;
        let end = self.entries_end();
        let mut cursor = Cursor::starting(self.bytes.get(..end).unwrap_or_default(), self.at);
        let Some((name, place)) = entry(&mut cursor, &mut self.a_number_was_unreadable) else {
            self.entries_left = 0;
            return Ok(Listed::RestOfTheChunkUnreadable);
        };
        self.at = cursor.at();
        self.last_entry_read = self.entries_left == 0;
        Ok(Listed::Entry {
            name,
            place,
            listed_as: listed_as(name, place, by_the_reference),
        })
    }

    fn ends_where_the_free_space_starts(&self) -> bool {
        usize::try_from(Fields::of(&self.bytes).u32_at(FREE_SPACE_AT))
            .ok()
            .and_then(|free| self.bytes.len().checked_sub(free))
            == Some(self.at)
    }

    fn entries_end(&self) -> usize {
        self.bytes.len().saturating_sub(ENTRY_COUNT_BYTES)
    }

    fn chunk_after(&mut self, header: &Header) -> Option<u32> {
        let mut chunk = self.next_chunk?;
        match self.chunks {
            Chunks::TheReferenceReads => {
                self.next_chunk =
                    (chunk < header.last_listing_chunk).then(|| chunk.saturating_add(1));
                Some(chunk)
            }
            Chunks::BesideThem => {
                if (header.first_listing_chunk..=header.last_listing_chunk).contains(&chunk) {
                    chunk = header.last_listing_chunk.checked_add(1)?;
                }
                self.next_chunk = chunk.checked_add(1);
                (chunk < header.chunks).then_some(chunk)
            }
        }
    }
}

fn entry<'l>(cursor: &mut Cursor<'l>, unreadable: &mut bool) -> Option<(&'l [u8], Place)> {
    let before_the_name = cursor.at();
    let Some(name) = cursor.name() else {
        *unreadable |= Cursor::starting(cursor.bytes(), before_the_name)
            .number()
            .is_none();
        return None;
    };
    let mut number = || {
        let number = cursor.number();
        *unreadable |= number.is_none();
        number
    };
    let section = low_half(number()?);
    let offset = number()?;
    let length = number()?;
    Some((
        name,
        Place {
            section,
            offset,
            length,
        },
    ))
}

fn listed_as(name: &[u8], place: Place, by_the_reference: bool) -> ListedAs {
    let named = name.len() >= 2 && !name.iter().take(2).any(|byte| *byte == 0);
    let folder = place.offset == 0 && place.length == 0 && name.ends_with(b"/");
    if !by_the_reference || !named || folder || place.section > 1 {
        ListedAs::PassedOver
    } else if name.starts_with(SYSTEM_NAME) {
        ListedAs::SystemFile
    } else {
        ListedAs::Member
    }
}
