use std::cell::{Cell, RefCell};

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::decoder_history::DecoderMemory;
use crate::decoding::{Decoding, Filled};
use crate::hfs_plus::compression_header::CompressionHeader;
use crate::hfs_plus::tree::WasRead;
use crate::limits::Limit;
use crate::little_endian::Fields;
use crate::lzfse::Lzfse;
use crate::module::ObjectWindow;
use crate::object::{Object, Regenerable};
use crate::repeated_byte::holds_more_than_one_byte_value;
use crate::resource_fork::{NextResource, Resource, ResourceFork};
use crate::zlib_stream::{HELD_BY_A_ZLIB_STREAM_BYTES, ZlibStream};

const CHUNK_BYTES: u64 = 65536;
const CHUNK_OF_NOTHING: u64 = 1;
const MARK_OF_A_STORED_CHUNK_BYTES: u64 = 1;
const PIECE_BYTES: usize = 16 * 1024;
const TABLE_OF_THE_ZLIB_BLOCKS: [u8; 4] = *b"cmpf";
const LZFSE_STATE_BYTES: u64 = 1024 * 1024;
const LZVN_STATE_BYTES: u64 = 128 * 1024;
const STORED_BEHIND_A_MARK_IN_ZLIB: u8 = 0x0f;
const STORED_BEHIND_A_MARK_IN_LZVN: u8 = 0x06;
const FIRST_OF_AN_LZFSE_BLOCK: u8 = b'b';
const UNITS_FOR_A_CHUNK: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Stored,
    Zlib,
    Lzvn,
    Lzfse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldIn {
    TheAttribute,
    TheResourceFork,
}

const METHODS: [(u32, Method, HeldIn); 9] = [
    (1, Method::Stored, HeldIn::TheAttribute),
    (3, Method::Zlib, HeldIn::TheAttribute),
    (4, Method::Zlib, HeldIn::TheResourceFork),
    (7, Method::Lzvn, HeldIn::TheAttribute),
    (8, Method::Lzvn, HeldIn::TheResourceFork),
    (9, Method::Stored, HeldIn::TheAttribute),
    (10, Method::Stored, HeldIn::TheResourceFork),
    (11, Method::Lzfse, HeldIn::TheAttribute),
    (12, Method::Lzfse, HeldIn::TheResourceFork),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkOfAStoredChunk {
    IsAMark,
    IsContent,
}

pub struct CompressedContent<'o> {
    a_mark_of_a_stored_chunk: MarkOfAStoredChunk,
    held: Object<'o>,
    method: Method,
    chunks: ChargedList<ObjectWindow>,
    chunk_bytes: u64,
    declared: u64,
    length: u64,
    reading: RefCell<Option<Reading<'o>>>,
    lies: Cell<Option<Box<WhereItLies>>>,
}

enum ChunkDecoder<'o> {
    Stored { stored: Object<'o>, at: u64 },
    Zlib(Object<'o>, Box<ZlibStream<'o>>),
    Lz(Box<Lzfse<'o>>),
}

struct Reading<'o> {
    chunk: usize,
    at: u64,
    decoder: ChunkDecoder<'o>,
}

pub enum ContentRead<'o> {
    Content {
        content: Box<CompressedContent<'o>>,
        read: WasRead,
    },
    Empty,
    Damaged(WasRead),
    UnknownMethod,
    LeftOut(Limit),
}

pub fn is_unpacked_from_the_attribute(header: &CompressionHeader) -> bool {
    header.size > 0
        && METHODS.iter().any(|(number, _, held_in)| {
            *number == header.method && *held_in == HeldIn::TheAttribute
        })
}

pub fn compressed_content<'o>(
    header: &CompressionHeader,
    attribute: Option<Object<'o>>,
    fork: Object<'o>,
    a_mark_of_a_stored_chunk: MarkOfAStoredChunk,
    accounts: Option<&Accounts>,
    beyond: &mut ModuleContext,
) -> Result<ContentRead<'o>, InputError> {
    let Some((_, method, held_in)) = METHODS
        .iter()
        .find(|(number, _, _)| *number == header.method)
        .copied()
    else {
        return Ok(ContentRead::UnknownMethod);
    };
    if let Err(limit) = beyond.admit_a_declared_size(Some(header.size)) {
        return Ok(ContentRead::LeftOut(limit));
    }
    let mut chunks = ChargedList::within(beyond.regenerated_reading());
    let packed_bytes = match held_in {
        HeldIn::TheAttribute => attribute.as_ref().map_or(0, Object::length),
        HeldIn::TheResourceFork => fork.length(),
    };
    if header.size == 0 && packed_bytes <= MARK_OF_A_STORED_CHUNK_BYTES {
        return Ok(ContentRead::Empty);
    }
    let (held, chunk_bytes, listed) = match held_in {
        HeldIn::TheAttribute => {
            let Some(attribute) = attribute else {
                return Ok(ContentRead::Damaged(WasRead::Damaged));
            };
            let lies = ObjectWindow {
                offset: 0,
                length: attribute.length(),
            };
            let listed = room_for(chunks.pushed(lies));
            (attribute, header.size, listed)
        }
        HeldIn::TheResourceFork => {
            let wanted = header.size.div_ceil(CHUNK_BYTES);
            let mut listed = listed_chunks(&fork, method, wanted, &mut chunks)?;
            if header.size == 0 && listed == WasRead::Damaged {
                chunks.clear();
                listed = listed_chunks(&fork, method, CHUNK_OF_NOTHING, &mut chunks)?;
            }
            (fork, CHUNK_BYTES, listed)
        }
    };
    let mut content = CompressedContent {
        a_mark_of_a_stored_chunk,
        held,
        method,
        chunks,
        chunk_bytes,
        declared: header.size,
        length: 0,
        reading: RefCell::new(None),
        lies: Cell::new(Some(Box::new(WhereItLies::noted_in(accounts)))),
    };
    let read = listed.or(all_or_damaged(content.measured()?));
    Ok(if header.size == 0 && read == WasRead::ToTheEnd {
        ContentRead::Empty
    } else if content.length == 0 {
        ContentRead::Damaged(read)
    } else {
        ContentRead::Content {
            content: Box::new(content),
            read,
        }
    })
}

pub fn chunks_listed_as_unpacked(
    header: Option<CompressionHeader>,
    fork: &Object<'_>,
    beyond: &ModuleContext,
) -> Result<WasRead, InputError> {
    let listed_in_the_fork = header.and_then(|header| {
        METHODS.iter().find_map(|(number, method, held_in)| {
            (*number == header.method && *held_in == HeldIn::TheResourceFork)
                .then_some((header.size, *method))
        })
    });
    let Some((size, method)) = listed_in_the_fork else {
        return Ok(WasRead::ToTheEnd);
    };
    let mut chunks = ChargedList::within(beyond.regenerated_reading());
    listed_chunks(fork, method, size.div_ceil(CHUNK_BYTES), &mut chunks)
}

const fn room_for(is_held: bool) -> WasRead {
    if is_held {
        WasRead::ToTheEnd
    } else {
        WasRead::NoRoom
    }
}

const fn all_or_damaged(is_whole: bool) -> WasRead {
    if is_whole {
        WasRead::ToTheEnd
    } else {
        WasRead::Damaged
    }
}

fn listed_chunks(
    fork: &Object<'_>,
    method: Method,
    wanted: u64,
    chunks: &mut ChargedList<ObjectWindow>,
) -> Result<WasRead, InputError> {
    if method == Method::Zlib {
        chunks_in_the_resource(fork, wanted, chunks)
    } else {
        chunks_between_offsets(fork, wanted, chunks)
    }
}

fn chunks_in_the_resource(
    fork: &Object<'_>,
    wanted: u64,
    chunks: &mut ChargedList<ObjectWindow>,
) -> Result<WasRead, InputError> {
    let mut resources = ResourceFork::of(fork.clone())?;
    let NextResource::Found(Resource { data: table, .. }) = next_table_of_blocks(&mut resources)?
    else {
        return Ok(WasRead::Damaged);
    };
    let is_the_only_one = table.offset == resources.first_in_its_data_at()
        && next_table_of_blocks(&mut resources)? == NextResource::NoMore;
    let Some([count]) = words_at::<1>(fork, table.offset)? else {
        return Ok(WasRead::Damaged);
    };
    let mut every_one_lies_within = u64::from(count) == wanted && is_the_only_one;
    let mut listed_up_to = table
        .offset
        .saturating_add(4)
        .saturating_add(u64::from(count).saturating_mul(8));
    for index in 0..u64::from(count).min(wanted) {
        fork.work().charge_within_the_budget(UNITS_FOR_A_CHUNK)?;
        let entry_at = table
            .offset
            .saturating_add(4)
            .saturating_add(index.saturating_mul(8));
        let Some([offset, length]) = words_at::<2>(fork, entry_at)? else {
            return Ok(WasRead::Damaged);
        };
        let lies = ObjectWindow {
            offset: table.offset.saturating_add(u64::from(offset)),
            length: u64::from(length),
        };
        every_one_lies_within &= lies.end() <= fork.length();
        listed_up_to = listed_up_to.max(lies.end());
        if !chunks.pushed(lies) {
            return Ok(WasRead::NoRoom);
        }
    }
    let lists_every_byte = !holds_more_than_one_byte_value(
        fork,
        ObjectWindow {
            offset: listed_up_to,
            length: table.end().min(fork.length()).saturating_sub(listed_up_to),
        },
    )?;
    Ok(all_or_damaged(every_one_lies_within && lists_every_byte))
}

fn next_table_of_blocks(resources: &mut ResourceFork<'_>) -> Result<NextResource, InputError> {
    loop {
        match resources.next()? {
            NextResource::Found(resource) if resource.kind != TABLE_OF_THE_ZLIB_BLOCKS => {}
            next => return Ok(next),
        }
    }
}

fn chunks_between_offsets(
    fork: &Object<'_>,
    wanted: u64,
    chunks: &mut ChargedList<ObjectWindow>,
) -> Result<WasRead, InputError> {
    let Some([mut starts_at]) = words_at::<1>(fork, 0)? else {
        return Ok(WasRead::Damaged);
    };
    let offsets = u64::from(starts_at / 4);
    let mut every_one_lies_within = offsets == wanted.saturating_add(1);
    for index in 1..offsets.min(wanted.saturating_add(1)) {
        fork.work().charge_within_the_budget(UNITS_FOR_A_CHUNK)?;
        let Some([ends_at]) = words_at::<1>(fork, index.saturating_mul(4))? else {
            return Ok(WasRead::Damaged);
        };
        let lies = ObjectWindow {
            offset: u64::from(starts_at),
            length: u64::from(ends_at.saturating_sub(starts_at)),
        };
        every_one_lies_within &= starts_at <= ends_at && lies.end() <= fork.length();
        if !chunks.pushed(lies) {
            return Ok(WasRead::NoRoom);
        }
        starts_at = ends_at;
    }
    Ok(all_or_damaged(every_one_lies_within))
}

fn words_at<const WORDS: usize>(
    object: &Object<'_>,
    at: u64,
) -> Result<Option<[u32; WORDS]>, InputError> {
    let mut words = [0u32; WORDS];
    for (index, word) in words.iter_mut().enumerate() {
        let mut bytes = [0u8; 4];
        let at = at.saturating_add(u64::try_from(index).unwrap_or(u64::MAX).saturating_mul(4));
        if at.saturating_add(4) > object.length() {
            return Ok(None);
        }
        object.read_at(at, &mut bytes)?;
        *word = Fields::of(&bytes).u32_at(0);
    }
    Ok(Some(words))
}

impl<'o> CompressedContent<'o> {
    pub fn is_stored_behind_marks(&self) -> bool {
        self.method == Method::Stored
            && (0..self.chunks.len()).any(|chunk| self.has_one_byte_more_than_declared(chunk))
    }

    fn has_one_byte_more_than_declared(&self, chunk: usize) -> bool {
        self.chunks
            .as_slice()
            .get(chunk)
            .is_some_and(|lies| lies.length == self.declared_of(chunk).saturating_add(1))
    }

    fn starts_at(&self, chunk: usize) -> u64 {
        u64::try_from(chunk)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.chunk_bytes)
    }

    fn declared_of(&self, chunk: usize) -> u64 {
        self.declared
            .saturating_sub(self.starts_at(chunk))
            .min(self.chunk_bytes)
    }

    fn decoder_of(&self, chunk: usize) -> Result<Option<ChunkDecoder<'o>>, InputError> {
        let Some(packed) = self
            .chunks
            .as_slice()
            .get(chunk)
            .and_then(|lies| self.held.window(lies.offset, lies.length))
            .filter(|packed| packed.length() > 0)
        else {
            return Ok(None);
        };
        let mut first = [0u8; 1];
        packed.read_at(0, &mut first)?;
        let [first] = first;
        let is_stored_behind_a_mark = match self.method {
            Method::Stored => {
                self.a_mark_of_a_stored_chunk == MarkOfAStoredChunk::IsAMark
                    && self.has_one_byte_more_than_declared(chunk)
            }
            Method::Zlib => first & STORED_BEHIND_A_MARK_IN_ZLIB == STORED_BEHIND_A_MARK_IN_ZLIB,
            Method::Lzvn => first == STORED_BEHIND_A_MARK_IN_LZVN,
            Method::Lzfse => first != FIRST_OF_AN_LZFSE_BLOCK,
        };
        if is_stored_behind_a_mark {
            return Ok(packed
                .onward_from(1)
                .map(|stored| ChunkDecoder::Stored { stored, at: 0 }));
        }
        let memory = DecoderMemory::of_its_own(self.most_reading_state_bytes());
        Ok(match self.method {
            Method::Stored => Some(ChunkDecoder::Stored {
                stored: packed,
                at: 0,
            }),
            Method::Zlib => {
                let stream = Box::new(ZlibStream::new(packed.clone()));
                Some(ChunkDecoder::Zlib(packed, stream))
            }
            Method::Lzvn => Lzfse::bare_lzvn(packed, &memory).ok().map(ChunkDecoder::lz),
            Method::Lzfse => Lzfse::new(packed, &memory).ok().map(ChunkDecoder::lz),
        })
    }

    fn goes_on_behind(&self, chunk: usize, decoder: &ChunkDecoder<'_>) -> Result<bool, InputError> {
        let taken = match decoder {
            ChunkDecoder::Stored { .. } => return Ok(false),
            ChunkDecoder::Zlib(_, stream) => stream.bytes_taken(),
            ChunkDecoder::Lz(decoder) => decoder.bytes_taken(),
        };
        let Some(packed) = self.chunks.as_slice().get(chunk) else {
            return Ok(false);
        };
        holds_more_than_one_byte_value(
            &self.held,
            ObjectWindow {
                offset: packed.offset.saturating_add(taken),
                length: packed.length.saturating_sub(taken),
            },
        )
    }

    fn measured(&mut self) -> Result<bool, InputError> {
        let mut every_chunk_is_whole = true;
        let mut piece = vec![0u8; PIECE_BYTES];
        for chunk in 0..self.chunks.len() {
            let declared = self.declared_of(chunk);
            let Some(mut decoder) = self.decoder_of(chunk)? else {
                every_chunk_is_whole = false;
                continue;
            };
            let mut measured = 0u64;
            let beyond_it = loop {
                let left = usize::try_from(declared.saturating_sub(measured))
                    .unwrap_or(usize::MAX)
                    .min(PIECE_BYTES);
                if left == 0 {
                    break decoder.fill(&mut [0u8; 1])?;
                }
                let filled = decoder.fill(piece.get_mut(..left).unwrap_or_default())?;
                measured = measured.saturating_add(u64::try_from(filled.written).unwrap_or(0));
                if filled.decoding != Decoding::Going {
                    break Filled {
                        written: 0,
                        ..filled
                    };
                }
            };
            every_chunk_is_whole &= measured == declared
                && !self.goes_on_behind(chunk, &decoder)?
                && beyond_it.written == 0
                && beyond_it.decoding != Decoding::Failed;
            if measured > 0 {
                self.length = self.starts_at(chunk).saturating_add(measured);
            }
        }
        Ok(every_chunk_is_whole)
    }

    fn read_from_a_chunk(
        &self,
        chunk: usize,
        within: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        let mut reading = self.reading.borrow_mut();
        let goes_on = reading
            .as_ref()
            .is_some_and(|reading| reading.chunk == chunk && reading.at <= within);
        if !goes_on {
            *reading = None;
            *reading = self.decoder_of(chunk)?.map(|decoder| Reading {
                chunk,
                at: 0,
                decoder,
            });
        }
        let Some(reading) = reading.as_mut() else {
            into.fill(0);
            return Ok(());
        };
        let mut passed_over = Vec::new();
        while reading.at < within {
            let left = usize::try_from(within.saturating_sub(reading.at))
                .unwrap_or(usize::MAX)
                .min(PIECE_BYTES);
            passed_over.resize(left, 0);
            if !reading.goes_on_into(&mut passed_over)? {
                break;
            }
        }
        reading.goes_on_into(into)?;
        Ok(())
    }
}

impl<'o> ChunkDecoder<'o> {
    fn lz(decoder: Lzfse<'o>) -> Self {
        Self::Lz(Box::new(decoder))
    }

    fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        match self {
            Self::Stored { stored, at } => {
                let left = stored.length().saturating_sub(*at);
                let taken = usize::try_from(left).unwrap_or(usize::MAX).min(into.len());
                stored.read_at(*at, into.get_mut(..taken).unwrap_or_default())?;
                *at = at.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
                Ok(Filled {
                    written: taken,
                    decoding: if *at == stored.length() {
                        Decoding::Ended
                    } else {
                        Decoding::Going
                    },
                })
            }
            Self::Zlib(packed, stream) => {
                let filled = stream.fill(into)?;
                packed.charge_decoded(filled.written)?;
                Ok(filled)
            }
            Self::Lz(decoder) => decoder.fill(into),
        }
    }
}

impl Reading<'_> {
    fn goes_on_into(&mut self, into: &mut [u8]) -> Result<bool, InputError> {
        let mut written = 0usize;
        while written < into.len() {
            let filled = self
                .decoder
                .fill(into.get_mut(written..).unwrap_or_default())?;
            written = written.saturating_add(filled.written);
            self.at = self
                .at
                .saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
            if filled.decoding != Decoding::Going || filled.written == 0 {
                break;
            }
        }
        let is_full = written == into.len();
        into.get_mut(written..).unwrap_or_default().fill(0);
        Ok(is_full)
    }
}

impl ObjectBytes for CompressedContent<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        let mut at = offset;
        let mut rest = into;
        while !rest.is_empty() {
            self.held
                .work()
                .charge_within_the_budget(UNITS_FOR_A_CHUNK)?;
            let chunk = usize::try_from(at.checked_div(self.chunk_bytes).unwrap_or(0))
                .unwrap_or(usize::MAX);
            let within = at.saturating_sub(self.starts_at(chunk));
            let taken = usize::try_from(self.chunk_bytes.saturating_sub(within))
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (part, following) = rest.split_at_mut(taken);
            self.read_from_a_chunk(chunk, within, part)?;
            at = at.saturating_add(part.length());
            rest = following;
        }
        Ok(())
    }
}

impl Regenerable for CompressedContent<'_> {
    fn release_reading_state(&self) {
        *self.reading.borrow_mut() = None;
    }

    fn most_reading_state_bytes(&self) -> u64 {
        match self.method {
            Method::Stored => 0,
            Method::Zlib => HELD_BY_A_ZLIB_STREAM_BYTES,
            Method::Lzvn => LZVN_STATE_BYTES,
            Method::Lzfse => LZFSE_STATE_BYTES,
        }
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.take()
    }
}
