use std::io::{self, Write as _};

use lzma_rust2::filter::bcj::BcjWriter;
use lzma_rust2::{LzmaOptions, LzmaWriter};

use crate::bzip2_files::bzip2_blocks_without_checksums;

pub const MARK: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
pub const FIRST_HEADER_BYTES: usize = 28;
pub const CHECKSUM: &[u8] = b"\x99\x88\x77\x66";
const PACKED: u32 = 1 << 31;
const LARGEST_CODED_BLOCK: usize = 90_000;
const LARGEST_STORED_BLOCK: usize = 60_000;
const LZMA_PRESET: u32 = 6;
const USUAL_DICTIONARY: u32 = 1 << 23;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Stored,
    Deflate,
    DeflateStoredByLengthsAlone,
    DeflateStoredWithComplements,
    Bzip2,
    Lzma { dictionary: u32 },
    LzmaBehindAFilterByte { is_filtered: bool },
}

impl Method {
    pub const USUAL_LZMA: Self = Self::Lzma {
        dictionary: USUAL_DICTIONARY,
    };

    pub fn packed(self, contents: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Stored => Ok(contents.to_vec()),
            Self::Deflate => {
                let level = flate2::Compression::best();
                let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), level);
                encoder.write_all(contents)?;
                encoder.finish()
            }
            Self::DeflateStoredByLengthsAlone => Ok(stored_blocks(contents, |_| Vec::new())),
            Self::DeflateStoredWithComplements => Ok(stored_blocks(contents, |length| {
                (!length).to_le_bytes().to_vec()
            })),
            Self::Bzip2 => Ok(bzip2_blocks_without_checksums(
                contents,
                LARGEST_CODED_BLOCK,
            )),
            Self::Lzma { dictionary } => lzma(contents, dictionary),
            Self::LzmaBehindAFilterByte { is_filtered } => {
                let contents = if is_filtered {
                    let mut filter = BcjWriter::new_x86(Vec::new(), 0);
                    filter.write_all(contents)?;
                    filter.finish()?
                } else {
                    contents.to_vec()
                };
                let packed = lzma(&contents, USUAL_DICTIONARY)?;
                Ok([&[u8::from(is_filtered)], packed.as_slice()].concat())
            }
        }
    }
}

fn stored_blocks(contents: &[u8], behind_the_length: impl Fn(u16) -> Vec<u8>) -> Vec<u8> {
    let mut packed = Vec::new();
    let mut blocks = contents.chunks(LARGEST_STORED_BLOCK).peekable();
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).unwrap_or(u16::MAX);
        packed.push(u8::from(blocks.peek().is_none()));
        packed.extend_from_slice(&length.to_le_bytes());
        packed.extend(behind_the_length(length));
        packed.extend_from_slice(block);
    }
    packed
}

fn lzma(contents: &[u8], dictionary: u32) -> io::Result<Vec<u8>> {
    let mut options = LzmaOptions::with_preset(LZMA_PRESET);
    options.dict_size = dictionary;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, true)?;
    writer.write_all(contents)?;
    let stream = writer.finish()?;
    let mut packed = vec![0x5d];
    packed.extend_from_slice(&dictionary.to_le_bytes());
    packed.extend(stream);
    Ok(packed)
}

fn as_word(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

pub fn block(contents: &[u8], method: Method) -> io::Result<Vec<u8>> {
    let packed = method.packed(contents)?;
    let is_packed = method != Method::Stored && !contents.is_empty();
    Ok(if is_packed {
        packed_block(&packed)
    } else {
        [&as_word(contents.len()).to_le_bytes(), contents].concat()
    })
}

#[must_use]
pub fn packed_block(packed: &[u8]) -> Vec<u8> {
    [&(as_word(packed.len()) | PACKED).to_le_bytes(), packed].concat()
}

#[must_use]
pub fn installer_around(
    blocks: &[u8],
    header_length: usize,
    flags: u32,
    checksum: &[u8],
) -> Vec<u8> {
    let whole = FIRST_HEADER_BYTES
        .saturating_add(blocks.len())
        .saturating_add(checksum.len());
    [
        &flags.to_le_bytes(),
        MARK,
        &as_word(header_length).to_le_bytes(),
        &as_word(whole).to_le_bytes(),
        blocks,
        checksum,
    ]
    .concat()
}

pub fn installer(files: &[&[u8]], method: Method) -> io::Result<Vec<u8>> {
    let mut blocks = Vec::new();
    for file in files {
        blocks.extend(block(file, method)?);
    }
    Ok(around(&blocks, files))
}

pub fn solid_installer(files: &[&[u8]], method: Method) -> io::Result<Vec<u8>> {
    let mut run = Vec::new();
    for file in files {
        run.extend_from_slice(&as_word(file.len()).to_le_bytes());
        run.extend_from_slice(file);
    }
    Ok(around(&method.packed(&run)?, files))
}

fn around(blocks: &[u8], files: &[&[u8]]) -> Vec<u8> {
    let header_length = files.first().map_or(0, |header| header.len());
    installer_around(blocks, header_length, 0, CHECKSUM)
}
