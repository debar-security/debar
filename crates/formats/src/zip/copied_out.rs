use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::read_within;
use crate::object::Object;
use crate::zip::decoded::{Method, Stream};
use crate::zip::directories::{
    END_RECORD_LENGTH, END_RECORD_MAGIC, as_offset, charge_a_structure, charge_searched,
};
use crate::zip::headers::{DEFLATED, DEFLATED_64};

const LONGEST_STORED_BLOCK: usize = 65_535;
const DECODED_AT_ONCE: usize = 32 * 1024;
const TOLD_BY_AN_END_RECORD: u64 = END_RECORD_LENGTH - 2;
const COMPARED_AT_ONCE: u64 = 1024;
const COMPARED_FOR_EACH_BYTE: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataOfAMember {
    pub starts_at: u64,
    pub ends_at: u64,
    pub method: u16,
}

impl DataOfAMember {
    const fn most_compared(&self) -> u64 {
        self.ends_at
            .saturating_sub(self.starts_at)
            .saturating_mul(COMPARED_FOR_EACH_BYTE)
    }

    pub const fn holds(&self, at: u64) -> bool {
        self.starts_at <= at && at < self.ends_at
    }
}

pub struct CopiedOut<'a, 'o> {
    archive: &'a Object<'o>,
    of: Option<DecodedAgain<'o>>,
    compared: u64,
    last_copy: Option<FoundCopied>,
}

#[derive(Debug, Clone, Copy)]
struct FoundCopied {
    data: DataOfAMember,
    starts_at: u64,
    mark_at: u64,
    mark_decoded_at: u64,
}

impl FoundCopied {
    fn goes_on_at(&self, data: DataOfAMember, at: u64, decoded_at: u64) -> bool {
        self.data == data
            && at.checked_sub(self.mark_at).is_some_and(|onwards| {
                self.mark_decoded_at.checked_add(onwards) == Some(decoded_at)
            })
    }
}

impl<'a, 'o> CopiedOut<'a, 'o> {
    pub const fn of(archive: &'a Object<'o>) -> Self {
        Self {
            archive,
            of: None,
            compared: 0,
            last_copy: None,
        }
    }

    pub fn next_copy_around_an_end_record(
        &mut self,
        data: DataOfAMember,
        at: u64,
    ) -> Result<Option<Range<u64>>, InputError> {
        let archive = self.archive;
        let last_copy = self.last_copy;
        let record = read_within(archive, at, TOLD_BY_AN_END_RECORD)?.unwrap_or_default();
        while let Some(copy) = self.next_mark_decoded_from(data)? {
            if !copy.from_the_mark.starts_with(&record) || record.is_empty() {
                continue;
            }
            let mark_decoded_at = copy.decoded_at;
            let known = last_copy.filter(|last| last.goes_on_at(data, at, mark_decoded_at));
            let not_compared = known.map_or(data.starts_at, |last| last.mark_at)..at;
            let alike_from = bytes_alike_from(archive, not_compared.clone(), copy.before_the_mark)?;
            self.compared = self.compared.saturating_add(at.saturating_sub(alike_from));
            let starts_at = known
                .filter(|_| alike_from == not_compared.start)
                .map_or(alike_from, |last| last.starts_at);
            self.last_copy = Some(FoundCopied {
                data,
                starts_at,
                mark_at: at,
                mark_decoded_at,
            });
            return Ok(Some(
                starts_at..at.saturating_add(record.as_slice().length()),
            ));
        }
        Ok(None)
    }

    fn next_mark_decoded_from(
        &mut self,
        data: DataOfAMember,
    ) -> Result<Option<AroundAMark<'_>>, InputError> {
        if self.of.as_ref().is_none_or(|decoded| decoded.data != data) {
            self.of = DecodedAgain::of(self.archive, data);
            self.compared = 0;
        }
        match self.of.as_mut() {
            Some(_) if self.compared > data.most_compared() => Ok(None),
            Some(decoded) => decoded.next_mark(self.archive),
            None => Ok(None),
        }
    }
}

struct AroundAMark<'d> {
    before_the_mark: &'d [u8],
    from_the_mark: &'d [u8],
    decoded_at: u64,
}

struct DecodedAgain<'o> {
    data: DataOfAMember,
    stream: Stream<'o>,
    held: Vec<u8>,
    forgotten: u64,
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
            forgotten: 0,
            searched: 0,
            is_whole: false,
        })
    }

    fn next_mark(&mut self, archive: &Object<'_>) -> Result<Option<AroundAMark<'_>>, InputError> {
        let at = loop {
            let unsearched = self.held.get(self.searched..).unwrap_or_default();
            let found = memchr::memmem::find(unsearched, END_RECORD_MAGIC)
                .map(|index| self.searched.saturating_add(index));
            match found {
                Some(at)
                    if self.is_whole
                        || as_offset(self.held.len().saturating_sub(at)) >= END_RECORD_LENGTH =>
                {
                    break at;
                }
                Some(at) => self.searched = at,
                None if self.is_whole => return Ok(None),
                None => {
                    let may_begin_a_mark = END_RECORD_MAGIC.len().saturating_sub(1);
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
            decoded_at: self.forgotten.saturating_add(as_offset(at)),
        }))
    }

    fn decode_on(&mut self, archive: &Object<'_>) -> Result<(), InputError> {
        let forgotten = self
            .searched
            .saturating_sub(LONGEST_STORED_BLOCK)
            .min(self.held.len());
        self.held.drain(..forgotten);
        self.forgotten = self.forgotten.saturating_add(as_offset(forgotten));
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

fn bytes_alike_from(
    archive: &Object<'_>,
    raw: Range<u64>,
    decoded: &[u8],
) -> Result<u64, InputError> {
    let mut alike_from = raw.end;
    let mut decoded = decoded;
    loop {
        let length = COMPARED_AT_ONCE
            .min(alike_from.saturating_sub(raw.start))
            .min(decoded.length());
        if length == 0 {
            return Ok(alike_from);
        }
        charge_searched(archive, length)?;
        let raw_piece =
            read_within(archive, alike_from.saturating_sub(length), length)?.unwrap_or_default();
        let count = if decoded.ends_with(&raw_piece) {
            raw_piece.len()
        } else {
            raw_piece
                .iter()
                .rev()
                .zip(decoded.iter().rev())
                .take_while(|(one, other)| one == other)
                .count()
        };
        alike_from = alike_from.saturating_sub(as_offset(count));
        if as_offset(count) < length {
            return Ok(alike_from);
        }
        decoded = decoded
            .get(..decoded.len().saturating_sub(count))
            .unwrap_or_default();
    }
}
