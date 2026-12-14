use std::io::{self, Write as _};

use flate2::Crc;
use lzma_rust2::{Lzma2Options, Lzma2Writer};
use sha2::{Digest as _, Sha256};

const STREAM_MAGIC: &[u8] = b"\xfd7zXZ\0";
const FOOTER_MAGIC: &[u8] = b"YZ";
const LZMA2_FILTER: u8 = 0x21;
const SMALLEST_DICTIONARY_PROPERTY: u8 = 0;
const STORED_CHUNK_RESETTING_THE_DICTIONARY: u8 = 0x01;
const STORED_CHUNK: u8 = 0x02;
const LARGEST_STORED_CHUNK: usize = 64 * 1024;
const END_OF_LZMA2: u8 = 0x00;
const COMPRESSION_PRESET: u32 = 6;
const COMPRESSION_DICTIONARY: u32 = 1 << 20;
const COMPRESSION_DICTIONARY_PROPERTY: u8 = 16;
const CRC64_POLYNOMIAL: u64 = 0xc96c_5795_d787_0f42;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    None,
    Crc32,
    Crc64,
    Sha256,
}

impl Check {
    const fn id(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Crc32 => 1,
            Self::Crc64 => 4,
            Self::Sha256 => 10,
        }
    }

    fn of(self, contents: &[u8]) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            Self::Crc32 => crc32(contents).to_le_bytes().to_vec(),
            Self::Crc64 => crc64(contents).to_le_bytes().to_vec(),
            Self::Sha256 => Sha256::digest(contents).to_vec(),
        }
    }
}

pub struct XzBlock {
    pub header: Vec<u8>,
    pub data: Vec<u8>,
    pub padding: Vec<u8>,
    pub check: Vec<u8>,
    pub uncompressed_size: u64,
}

impl XzBlock {
    #[must_use]
    pub fn unpadded_size(&self) -> u64 {
        length(&self.header)
            .saturating_add(length(&self.data))
            .saturating_add(length(&self.check))
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [
            self.header.as_slice(),
            &self.data,
            &self.padding,
            &self.check,
        ]
        .concat()
    }
}

#[must_use]
pub fn xz_file(contents: &[u8], check: Check) -> Vec<u8> {
    xz_stream(&[stored_block(contents, check)], check)
}

#[must_use]
pub fn stored_block(contents: &[u8], check: Check) -> XzBlock {
    stored_block_with_dictionary(contents, check, SMALLEST_DICTIONARY_PROPERTY)
}

#[must_use]
pub fn stored_block_with_dictionary(contents: &[u8], check: Check, property: u8) -> XzBlock {
    stored_block_with_filters(contents, check, property, &[])
}

#[must_use]
pub fn stored_block_with_filters(
    contents: &[u8],
    check: Check,
    property: u8,
    pre_filters: &[u8],
) -> XzBlock {
    let pre_filters: Vec<(u8, &[u8])> = pre_filters.iter().map(|id| (*id, &[][..])).collect();
    block_holding(
        header_with_filters(property, &pre_filters),
        contents,
        check,
        stored_lzma2(contents),
    )
}

pub fn compressed_xz_file(contents: &[u8], check: Check) -> io::Result<Vec<u8>> {
    let mut options = Lzma2Options::with_preset(COMPRESSION_PRESET);
    options.lzma_options.dict_size = COMPRESSION_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(contents)?;
    let data = writer.finish()?;
    let stored = stored_block_with_dictionary(&[], check, COMPRESSION_DICTIONARY_PROPERTY);
    let block = block_holding(stored.header, contents, check, data);
    Ok(xz_stream(&[block], check))
}

#[must_use]
pub fn lzma2_block(
    lzma2: Vec<u8>,
    contents: &[u8],
    check: Check,
    property: u8,
    pre_filters: &[u8],
) -> XzBlock {
    let pre_filters: Vec<(u8, &[u8])> = pre_filters.iter().map(|id| (*id, &[][..])).collect();
    lzma2_block_with_filter_properties(lzma2, contents, check, property, &pre_filters)
}

#[must_use]
pub fn lzma2_block_with_filter_properties(
    lzma2: Vec<u8>,
    contents: &[u8],
    check: Check,
    property: u8,
    pre_filters: &[(u8, &[u8])],
) -> XzBlock {
    block_holding(
        header_with_filters(property, pre_filters),
        contents,
        check,
        lzma2,
    )
}

fn header_with_filters(property: u8, pre_filters: &[(u8, &[u8])]) -> Vec<u8> {
    let filters_less_one = u8::try_from(pre_filters.len()).unwrap_or(u8::MAX);
    let mut header = vec![0u8, filters_less_one];
    for (id, properties) in pre_filters {
        header.push(*id);
        header.push(u8::try_from(properties.len()).unwrap_or(u8::MAX));
        header.extend_from_slice(properties);
    }
    header.extend_from_slice(&[LZMA2_FILTER, 1, property]);
    while header.len() % 4 != 0 {
        header.push(0);
    }
    let size_byte = u8::try_from(header.len() / 4).unwrap_or(u8::MAX);
    if let Some(first) = header.first_mut() {
        *first = size_byte;
    }
    let header_crc = crc32(&header);
    header.extend_from_slice(&header_crc.to_le_bytes());
    header
}

fn block_holding(header: Vec<u8>, contents: &[u8], check: Check, data: Vec<u8>) -> XzBlock {
    let padding = vec![0u8; data.len().wrapping_neg() % 4];
    XzBlock {
        header,
        data,
        padding,
        check: check.of(contents),
        uncompressed_size: length(contents),
    }
}

#[must_use]
pub fn xz_stream(blocks: &[XzBlock], check: Check) -> Vec<u8> {
    let flags = [0u8, check.id()];
    let mut stream = STREAM_MAGIC.to_vec();
    stream.extend_from_slice(&flags);
    stream.extend_from_slice(&crc32(&flags).to_le_bytes());
    for block in blocks {
        stream.extend_from_slice(&block.bytes());
    }
    let index = index(blocks);
    stream.extend_from_slice(&index);
    let backward_size = u32::try_from((index.len() / 4).saturating_sub(1)).unwrap_or(u32::MAX);
    let mut footer = backward_size.to_le_bytes().to_vec();
    footer.extend_from_slice(&flags);
    stream.extend_from_slice(&crc32(&footer).to_le_bytes());
    stream.extend_from_slice(&footer);
    stream.extend_from_slice(FOOTER_MAGIC);
    stream
}

fn index(blocks: &[XzBlock]) -> Vec<u8> {
    let mut index = vec![0u8];
    variable_length(&mut index, length(blocks));
    for block in blocks {
        variable_length(&mut index, block.unpadded_size());
        variable_length(&mut index, block.uncompressed_size);
    }
    while index.len() % 4 != 0 {
        index.push(0);
    }
    let index_crc = crc32(&index);
    index.extend_from_slice(&index_crc.to_le_bytes());
    index
}

fn stored_lzma2(contents: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    for (number, chunk) in contents.chunks(LARGEST_STORED_CHUNK).enumerate() {
        data.push(if number == 0 {
            STORED_CHUNK_RESETTING_THE_DICTIONARY
        } else {
            STORED_CHUNK
        });
        let size_less_one = u16::try_from(chunk.len().saturating_sub(1)).unwrap_or(u16::MAX);
        data.extend_from_slice(&size_less_one.to_be_bytes());
        data.extend_from_slice(chunk);
    }
    data.push(END_OF_LZMA2);
    data
}

fn variable_length(into: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        into.push(u8::try_from(value & 0x7f).unwrap_or(0) | 0x80);
        value >>= 7;
    }
    into.push(u8::try_from(value).unwrap_or(0));
}

fn length<T>(items: &[T]) -> u64 {
    u64::try_from(items.len()).unwrap_or(u64::MAX)
}

#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

fn crc64(bytes: &[u8]) -> u64 {
    let mut crc = u64::MAX;
    for byte in bytes {
        crc ^= u64::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ CRC64_POLYNOMIAL
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
