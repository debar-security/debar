use debar_platform::input::InputError;
use flate2::Crc;
use sha2::{Digest as _, Sha256};

use crate::compressed_bits::CompressedBytes;
use crate::xz::block_check::CheckKind;

pub const STREAM_MAGIC: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0x00];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";
const STREAM_FLAGS_BYTES: usize = 2;
const CRC_BYTES: usize = 4;
const RESERVED_STREAM_FLAGS: u8 = 0xf0;
const LARGEST_VARIABLE_LENGTH_BYTES: u32 = 9;
const INDEX_INDICATOR: u8 = 0x00;
const FILTER_COUNT_BITS: u8 = 0x03;
const COMPRESSED_SIZE_PRESENT: u8 = 0x40;
const UNCOMPRESSED_SIZE_PRESENT: u8 = 0x80;
const LARGEST_FILTER_PROPERTIES: u64 = 20;

pub enum Read<T> {
    Found(T),
    Damaged(FoundAt),
    InputEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundAt {
    TheLastByteRead,
    TheNextByte,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFlags {
    pub check: CheckKind,
    raw: [u8; STREAM_FLAGS_BYTES],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub filters: Vec<FilterFlags>,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterFlags {
    pub id: u64,
    pub properties: Vec<u8>,
}

pub enum NextInStream {
    Block(BlockHeader),
    Index,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexRecord {
    pub unpadded_size: u64,
    pub uncompressed_size: u64,
}

pub struct BlocksSummary {
    count: u64,
    records: Sha256,
}

impl Default for BlocksSummary {
    fn default() -> Self {
        Self {
            count: 0,
            records: Sha256::new(),
        }
    }
}

impl BlocksSummary {
    pub fn add(&mut self, record: IndexRecord) {
        self.count = self.count.saturating_add(1);
        self.records.update(record.unpadded_size.to_le_bytes());
        self.records.update(record.uncompressed_size.to_le_bytes());
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.count == other.count
            && self.records.clone().finalize() == other.records.clone().finalize()
    }
}

pub struct IndexSummary {
    pub blocks: BlocksSummary,
    pub records_end: u64,
    pub length: u64,
}

pub fn read_stream_header(
    input: &mut CompressedBytes<'_>,
) -> Result<Read<StreamFlags>, InputError> {
    for wanted in STREAM_MAGIC {
        match input.next_byte()? {
            Some(byte) if byte == wanted => {}
            Some(_) => return Ok(Read::Damaged(FoundAt::TheLastByteRead)),
            None => return Ok(Read::InputEnded),
        }
    }
    let mut flags_and_crc = [0u8; STREAM_FLAGS_BYTES + CRC_BYTES];
    if !fill(input, &mut flags_and_crc)? {
        return Ok(Read::InputEnded);
    }
    let [f0, f1, c0, c1, c2, c3] = flags_and_crc;
    let holds = crc32(&[f0, f1]) == u32::from_le_bytes([c0, c1, c2, c3])
        && f0 == 0
        && f1 & RESERVED_STREAM_FLAGS == 0;
    Ok(if holds {
        Read::Found(StreamFlags {
            check: CheckKind::from_id(f1),
            raw: [f0, f1],
        })
    } else {
        Read::Damaged(FoundAt::TheNextByte)
    })
}

pub fn read_stream_footer(
    input: &mut CompressedBytes<'_>,
    header_flags: StreamFlags,
    index_length: u64,
) -> Result<Read<()>, InputError> {
    let mut footer = [0u8; CRC_BYTES + 4 + STREAM_FLAGS_BYTES + FOOTER_MAGIC.len()];
    if !fill(input, &mut footer)? {
        return Ok(Read::InputEnded);
    }
    let [c0, c1, c2, c3, b0, b1, b2, b3, f0, f1, m0, m1] = footer;
    let backward_size = u64::from(u32::from_le_bytes([b0, b1, b2, b3]))
        .saturating_add(1)
        .saturating_mul(4);
    let holds = crc32(&[b0, b1, b2, b3, f0, f1]) == u32::from_le_bytes([c0, c1, c2, c3])
        && [m0, m1] == FOOTER_MAGIC
        && [f0, f1] == header_flags.raw
        && backward_size == index_length;
    Ok(if holds {
        Read::Found(())
    } else {
        Read::Damaged(FoundAt::TheLastByteRead)
    })
}

pub fn read_block_header_or_index(
    input: &mut CompressedBytes<'_>,
) -> Result<Read<NextInStream>, InputError> {
    let Some(size_byte) = input.next_byte()? else {
        return Ok(Read::InputEnded);
    };
    if size_byte == INDEX_INDICATOR {
        return Ok(Read::Found(NextInStream::Index));
    }
    let header_length = usize::from(size_byte).saturating_add(1).saturating_mul(4);
    let mut header = vec![0u8; header_length];
    if let Some(first) = header.first_mut() {
        *first = size_byte;
    }
    if !fill(input, header.get_mut(1..).unwrap_or_default())? {
        return Ok(Read::InputEnded);
    }
    let Some((body, stored_crc)) = header.split_last_chunk::<CRC_BYTES>() else {
        return Ok(Read::Damaged(FoundAt::TheNextByte));
    };
    if crc32(body) != u32::from_le_bytes(*stored_crc) {
        return Ok(Read::Damaged(FoundAt::TheNextByte));
    }
    Ok(
        parse_block_header(body).map_or(Read::Damaged(FoundAt::TheNextByte), |mut parsed| {
            parsed.length = u64::try_from(header_length).unwrap_or(u64::MAX);
            Read::Found(NextInStream::Block(parsed))
        }),
    )
}

fn parse_block_header(body: &[u8]) -> Option<BlockHeader> {
    let mut fields = SliceFields { bytes: body, at: 1 };
    let flags = fields.byte()?;
    if flags & COMPRESSED_SIZE_PRESENT != 0 && fields.variable_length()? == 0 {
        return None;
    }
    if flags & UNCOMPRESSED_SIZE_PRESENT != 0 {
        fields.variable_length()?;
    }
    let mut filters = Vec::new();
    for _ in 0..=flags & FILTER_COUNT_BITS {
        let id = fields.variable_length()?;
        let properties_length = fields.variable_length()?;
        if properties_length > LARGEST_FILTER_PROPERTIES {
            return None;
        }
        let properties = fields.take(usize::try_from(properties_length).ok()?)?;
        filters.push(FilterFlags {
            id,
            properties: properties.to_vec(),
        });
    }
    let padding = body.get(fields.at..)?;
    if padding.iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(BlockHeader { filters, length: 0 })
}

pub fn read_index(input: &mut CompressedBytes<'_>) -> Result<Read<IndexSummary>, InputError> {
    let mut read = IndexBytes {
        input,
        check: Crc::new(),
        length: 1,
    };
    read.check.update(&[INDEX_INDICATOR]);
    let count = match read.variable_length()? {
        Read::Found(count) => count,
        Read::Damaged(found) => return Ok(Read::Damaged(found)),
        Read::InputEnded => return Ok(Read::InputEnded),
    };
    let mut summary = BlocksSummary::default();
    let mut counted = 0u64;
    while counted < count {
        let unpadded_size = match read.variable_length()? {
            Read::Found(size) => size,
            Read::Damaged(found) => return Ok(Read::Damaged(found)),
            Read::InputEnded => return Ok(Read::InputEnded),
        };
        let uncompressed_size = match read.variable_length()? {
            Read::Found(size) => size,
            Read::Damaged(found) => return Ok(Read::Damaged(found)),
            Read::InputEnded => return Ok(Read::InputEnded),
        };
        summary.add(IndexRecord {
            unpadded_size,
            uncompressed_size,
        });
        counted = counted.saturating_add(1);
    }
    while !read.length.is_multiple_of(4) {
        match read.byte()? {
            Some(0) => {}
            Some(_) => return Ok(Read::Damaged(FoundAt::TheLastByteRead)),
            None => return Ok(Read::InputEnded),
        }
    }
    let records_end = read.input.taken();
    let index_crc = read.check.sum();
    let mut stored = [0u8; CRC_BYTES];
    if !fill(read.input, &mut stored)? {
        return Ok(Read::InputEnded);
    }
    if index_crc != u32::from_le_bytes(stored) {
        return Ok(Read::Damaged(FoundAt::TheNextByte));
    }
    Ok(Read::Found(IndexSummary {
        blocks: summary,
        records_end,
        length: read.length.saturating_add(4),
    }))
}

fn fill(input: &mut CompressedBytes<'_>, into: &mut [u8]) -> Result<bool, InputError> {
    for slot in into {
        let Some(byte) = input.next_byte()? else {
            return Ok(false);
        };
        *slot = byte;
    }
    Ok(true)
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

struct SliceFields<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl<'b> SliceFields<'b> {
    fn byte(&mut self) -> Option<u8> {
        let byte = self.bytes.get(self.at).copied()?;
        self.at = self.at.checked_add(1)?;
        Some(byte)
    }

    fn take(&mut self, count: usize) -> Option<&'b [u8]> {
        let end = self.at.checked_add(count)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn variable_length(&mut self) -> Option<u64> {
        let mut value = VariableLength::default();
        loop {
            match value.add(self.byte()?) {
                Step::More => {}
                Step::Done(found) => return Some(found),
                Step::Damaged => return None,
            }
        }
    }
}

struct IndexBytes<'i, 'o> {
    input: &'i mut CompressedBytes<'o>,
    check: Crc,
    length: u64,
}

impl IndexBytes<'_, '_> {
    fn byte(&mut self) -> Result<Option<u8>, InputError> {
        let byte = self.input.next_byte()?;
        if let Some(byte) = byte {
            self.check.update(&[byte]);
            self.length = self.length.saturating_add(1);
        }
        Ok(byte)
    }

    fn variable_length(&mut self) -> Result<Read<u64>, InputError> {
        let mut value = VariableLength::default();
        loop {
            let Some(byte) = self.byte()? else {
                return Ok(Read::InputEnded);
            };
            match value.add(byte) {
                Step::More => {}
                Step::Done(found) => return Ok(Read::Found(found)),
                Step::Damaged => return Ok(Read::Damaged(FoundAt::TheLastByteRead)),
            }
        }
    }
}

#[derive(Default)]
struct VariableLength {
    value: u64,
    bytes: u32,
}

enum Step {
    More,
    Done(u64),
    Damaged,
}

impl VariableLength {
    fn add(&mut self, byte: u8) -> Step {
        if byte == 0 && self.bytes > 0 {
            return Step::Damaged;
        }
        let shift = self.bytes.saturating_mul(7);
        self.value |= u64::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
        self.bytes = self.bytes.saturating_add(1);
        if byte & 0x80 == 0 {
            Step::Done(self.value)
        } else if self.bytes >= LARGEST_VARIABLE_LENGTH_BYTES {
            Step::Damaged
        } else {
            Step::More
        }
    }
}
