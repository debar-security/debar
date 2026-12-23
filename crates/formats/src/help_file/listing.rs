use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::help_file::header::Header;
use crate::help_file::numbers::{Cursor, low_half};
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const LISTING_CHUNK: &[u8] = b"PMGL";
pub const LISTING_ENTRIES_AT: usize = 20;
pub const ENTRY_COUNT_BYTES: usize = 2;
const FREE_SPACE_AT: usize = 4;
const INDEX_CHUNK: &[u8] = b"PMGI";
const INDEX_ENTRIES_AT: usize = 8;
const SYSTEM_NAME: &[u8] = b"::";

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
    UnusedSpace(ObjectWindow),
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
    chunk_at: u64,
    unused_space: UnusedSpace,
    chunks_read: Vec<ObjectWindow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnusedSpace {
    NotAskedFor,
    ToldUpTo,
    Lies { from: usize, to: usize },
}

impl UnusedSpace {
    const fn lies(self, from: usize, to: usize) -> Self {
        match self {
            Self::NotAskedFor => Self::NotAskedFor,
            Self::ToldUpTo | Self::Lies { .. } => Self::Lies { from, to },
        }
    }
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
            chunk_at: 0,
            unused_space: UnusedSpace::NotAskedFor,
            chunks_read: Vec::new(),
        }
    }

    pub const fn telling_the_unused_space(mut self) -> Self {
        self.unused_space = UnusedSpace::ToldUpTo;
        self
    }

    pub const fn read_again(mut self) -> Self {
        self.read_before = true;
        self
    }

    pub fn next(&mut self, file: &Object<'_>, header: &Header) -> Result<Listed<'_>, InputError> {
        while self.entries_left == 0 {
            if std::mem::take(&mut self.last_entry_read) {
                self.unused_space = self.unused_space.lies(self.at, self.entries_end());
                if !self.ends_where_the_free_space_starts() {
                    return Ok(Listed::ChunkNotAsItSays);
                }
            }
            if let Some(unused) = self.unused_space_to_tell() {
                return Ok(Listed::UnusedSpace(unused));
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
            file.charge_decoding(DecodingWork::HelpFileChunk)?;
            self.bytes
                .resize(usize::try_from(length).unwrap_or(usize::MAX), 0);
            if self.read_before {
                file.read_again_at(at, &mut self.bytes)?;
            } else {
                file.read_at(at, &mut self.bytes)?;
            }
            self.chunk_at = at;
            self.note_a_chunk_read(ObjectWindow { offset: at, length });
            if self.bytes.starts_with(LISTING_CHUNK) {
                self.at = LISTING_ENTRIES_AT;
                self.entries_left = Fields::of(&self.bytes).u16_at(self.entries_end());
                self.last_entry_read = self.entries_left == 0;
            } else if !self.bytes.starts_with(INDEX_CHUNK) {
                self.unused_space = self.unused_space.lies(0, self.bytes.len());
                return Ok(Listed::ChunkNotAsItSays);
            } else if self.unused_space != UnusedSpace::NotAskedFor
                && !self.passed_over_an_index_as_it_says(file)?
            {
                return Ok(Listed::ChunkNotAsItSays);
            }
        }
        self.entries_left = self.entries_left.saturating_sub(1);
        let by_the_reference =
            self.chunks == Chunks::TheReferenceReads && !self.a_number_was_unreadable;
        let end = self.entries_end();
        let mut cursor = Cursor::starting(self.bytes.get(..end).unwrap_or_default(), self.at);
        let entry = entry(&mut cursor, &mut self.a_number_was_unreadable);
        file.charge_decoding(cursor.work_done())?;
        let Some((name, place)) = entry else {
            self.entries_left = 0;
            self.unused_space = self.unused_space.lies(self.at, self.entries_end());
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

    pub fn chunks_read(&self) -> &[ObjectWindow] {
        &self.chunks_read
    }

    fn note_a_chunk_read(&mut self, chunk: ObjectWindow) {
        match self.chunks_read.last_mut() {
            Some(before) if before.end() == chunk.offset => {
                before.length = before.length.saturating_add(chunk.length);
            }
            _ => self.chunks_read.push(chunk),
        }
    }

    fn passed_over_an_index_as_it_says(&mut self, file: &Object<'_>) -> Result<bool, InputError> {
        let end = self.entries_end();
        let entries = Fields::of(&self.bytes).u16_at(end);
        let within = self.bytes.get(..end).unwrap_or_default();
        let mut read_up_to = INDEX_ENTRIES_AT;
        for _ in 0..entries {
            let mut cursor = Cursor::starting(within, read_up_to);
            let leads_on = cursor.name().and_then(|_| cursor.number());
            file.charge_decoding(cursor.work_done())?;
            if leads_on.is_none() {
                break;
            }
            read_up_to = cursor.at();
        }
        self.at = read_up_to;
        let as_it_says = self.ends_where_the_free_space_starts();
        let unused_from = if as_it_says {
            read_up_to
        } else {
            INDEX_ENTRIES_AT
        };
        self.unused_space = self.unused_space.lies(unused_from, end);
        Ok(as_it_says)
    }

    fn unused_space_to_tell(&mut self) -> Option<ObjectWindow> {
        let UnusedSpace::Lies { from, to } = self.unused_space else {
            return None;
        };
        self.unused_space = UnusedSpace::ToldUpTo;
        let length = to.checked_sub(from).filter(|length| *length > 0)?;
        Some(ObjectWindow {
            offset: self.chunk_at.saturating_add(u64::try_from(from).ok()?),
            length: u64::try_from(length).ok()?,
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
