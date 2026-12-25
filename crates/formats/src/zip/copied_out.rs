use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::zip::decoded::{Method, Stream};
use crate::zip::directories::{
    END_RECORD_LENGTH, END_RECORD_MAGIC, as_offset, charge_a_structure, charge_searched,
};
use crate::zip::headers::{
    DEFLATED, DEFLATED_64, LOCAL_HEADER_LENGTH, LOCAL_HEADER_MAGIC, LONGEST_NAME_TESTED,
};

const LONGEST_STORED_BLOCK: usize = 65_535;
const DECODED_AT_ONCE: usize = 32 * 1024;
const COMPARED_AT_ONCE: u64 = 1024;
const LONGEST_HEADER_COMPARED: usize = 30 + 255;
const STORED_BLOCK_HEADER_LENGTH: u64 = 5;
const LAST_BLOCK: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataOfAMember {
    pub starts_at: u64,
    pub ends_at: u64,
    pub method: u16,
}

impl DataOfAMember {
    pub const fn holds(&self, at: u64) -> bool {
        self.starts_at <= at && at < self.ends_at
    }
}

pub struct CopiedOut<'a, 'o> {
    archive: &'a Object<'o>,
    mark: &'static [u8],
    of: Option<DecodedAgain<'o>>,
}

impl<'a, 'o> CopiedOut<'a, 'o> {
    pub const fn end_records(archive: &'a Object<'o>) -> Self {
        Self {
            archive,
            mark: END_RECORD_MAGIC,
            of: None,
        }
    }

    pub const fn local_headers(archive: &'a Object<'o>) -> Self {
        Self {
            archive,
            mark: &LOCAL_HEADER_MAGIC,
            of: None,
        }
    }

    pub fn next_copy_around_an_end_record(
        &mut self,
        data: DataOfAMember,
        at: u64,
    ) -> Result<Option<Range<u64>>, InputError> {
        let archive = self.archive;
        let record = read_within(archive, at, END_RECORD_LENGTH)?.unwrap_or_default();
        while let Some(copy) = self.next_mark_decoded_from(data)? {
            if !copy.from_the_mark.starts_with(&record) || record.is_empty() {
                continue;
            }
            let copied_before =
                bytes_ending_alike(archive, data.starts_at..at, copy.before_the_mark)?;
            return Ok(Some(
                at.saturating_sub(copied_before)..at.saturating_add(record.as_slice().length()),
            ));
        }
        Ok(None)
    }

    pub fn hold_the_header_at(&mut self, data: DataOfAMember, at: u64) -> Result<bool, InputError> {
        let archive = self.archive;
        let left = data.ends_at.saturating_sub(at);
        let fixed = read_within(archive, at, LOCAL_HEADER_LENGTH.min(left))?.unwrap_or_default();
        let name_length = u64::from(Fields::of(&fixed).u16_at(26)).min(LONGEST_NAME_TESTED);
        let length = LOCAL_HEADER_LENGTH.saturating_add(name_length).min(left);
        let header = read_within(archive, at, length)?.unwrap_or_default();
        while let Some(copy) = self.next_mark_decoded_from(data)? {
            let alike = header
                .iter()
                .zip(copy.from_the_mark)
                .take_while(|(one, other)| one == other)
                .count();
            charge_searched(archive, as_offset(alike))?;
            if alike == header.len()
                || starts_a_stored_block(archive, at.saturating_add(as_offset(alike)))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn next_mark_decoded_from(
        &mut self,
        data: DataOfAMember,
    ) -> Result<Option<AroundAMark<'_>>, InputError> {
        if self.of.as_ref().is_none_or(|decoded| decoded.data != data) {
            self.of = DecodedAgain::of(self.archive, data);
        }
        match self.of.as_mut() {
            Some(decoded) => decoded.next_mark(self.archive, self.mark),
            None => Ok(None),
        }
    }
}

struct AroundAMark<'d> {
    before_the_mark: &'d [u8],
    from_the_mark: &'d [u8],
}

struct DecodedAgain<'o> {
    data: DataOfAMember,
    stream: Stream<'o>,
    held: Vec<u8>,
    searched: usize,
    is_whole: bool,
}

impl<'o> DecodedAgain<'o> {
    fn of(archive: &Object<'o>, data: DataOfAMember) -> Option<Self> {
        let method = match data.method {
            DEFLATED => Method::Deflate,
            DEFLATED_64 => Method::Deflate64,
            _ => return None,
        };
        let length = data
            .ends_at
            .min(archive.length())
            .checked_sub(data.starts_at)?;
        let compressed = archive.window(data.starts_at, length)?;
        Some(Self {
            data,
            stream: Stream::new(method, compressed, u64::MAX),
            held: Vec::new(),
            searched: 0,
            is_whole: false,
        })
    }

    fn next_mark(
        &mut self,
        archive: &Object<'_>,
        mark: &[u8],
    ) -> Result<Option<AroundAMark<'_>>, InputError> {
        let at = loop {
            let unsearched = self.held.get(self.searched..).unwrap_or_default();
            let found = memchr::memmem::find(unsearched, mark)
                .map(|index| self.searched.saturating_add(index));
            match found {
                Some(at)
                    if self.is_whole
                        || self.held.len().saturating_sub(at) >= LONGEST_HEADER_COMPARED =>
                {
                    break at;
                }
                Some(at) => self.searched = at,
                None if self.is_whole => return Ok(None),
                None => {
                    let may_begin_a_mark = mark.len().saturating_sub(1);
                    self.searched = self
                        .searched
                        .max(self.held.len().saturating_sub(may_begin_a_mark));
                }
            }
            self.decode_on(archive)?;
        };
        self.searched = at.saturating_add(1);
        charge_a_structure(archive)?;
        let (before_the_mark, from_the_mark) = self.held.split_at_checked(at).unwrap_or_default();
        Ok(Some(AroundAMark {
            before_the_mark,
            from_the_mark,
        }))
    }

    fn decode_on(&mut self, archive: &Object<'_>) -> Result<(), InputError> {
        let forgotten = self.searched.saturating_sub(LONGEST_STORED_BLOCK);
        self.held.drain(..forgotten.min(self.held.len()));
        self.searched = self.searched.saturating_sub(forgotten);
        let before = self.held.len();
        self.held.resize(before.saturating_add(DECODED_AT_ONCE), 0);
        let made = self
            .stream
            .next_bytes(self.held.get_mut(before..).unwrap_or_default())?;
        self.held.truncate(before.saturating_add(made));
        self.is_whole = made < DECODED_AT_ONCE;
        charge_searched(archive, as_offset(self.held.len()))
    }
}

fn bytes_ending_alike(
    archive: &Object<'_>,
    raw: Range<u64>,
    decoded: &[u8],
) -> Result<u64, InputError> {
    let mut alike = 0u64;
    let mut decoded = decoded;
    loop {
        let end = raw.end.saturating_sub(alike);
        let length = COMPARED_AT_ONCE
            .min(end.saturating_sub(raw.start))
            .min(decoded.length());
        if length == 0 {
            return Ok(alike);
        }
        charge_searched(archive, length)?;
        let raw_piece =
            read_within(archive, end.saturating_sub(length), length)?.unwrap_or_default();
        let count = raw_piece
            .iter()
            .rev()
            .zip(decoded.iter().rev())
            .take_while(|(one, other)| one == other)
            .count();
        alike = alike.saturating_add(as_offset(count));
        if as_offset(count) < length {
            return Ok(alike);
        }
        decoded = decoded
            .get(..decoded.len().saturating_sub(count))
            .unwrap_or_default();
    }
}

fn starts_a_stored_block(archive: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let header = read_within(archive, at, STORED_BLOCK_HEADER_LENGTH)?.unwrap_or_default();
    let Some((kind, lengths)) = header.split_first() else {
        return Ok(false);
    };
    let lengths = Fields::of(lengths);
    Ok(*kind <= LAST_BLOCK && lengths.u16_at(0) == !lengths.u16_at(2))
}
