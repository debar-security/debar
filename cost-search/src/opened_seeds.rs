use std::io::Read as _;

use base64ct::{Base64, Encoding as _};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

use crate::assembling::FilePart;
use crate::piece_lists::joined;
use crate::recipe::{Code, Piece};

const PLACED_BY_OFFSET: [&[u8]; 3] = [b"\xd0\xcf\x11\xe0", b"PK\x03\x04", b"MZ"];
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const LEAST_BYTES_WORTH_OPENING: usize = 8;
const LEAST_BASE64_CHARACTERS: usize = 60;
const VBA_CONTAINER: u8 = 1;
const VBA_CHUNK_HEADER_BYTES: usize = 2;
const TAR_BLOCK: usize = 512;
const TAR_NAME: usize = 100;
const ZIP_LOCAL_HEADER: [u8; 4] = *b"PK\x03\x04";
const ZIP_DEFLATED: u16 = 8;

#[must_use]
pub fn opened(bytes: &[u8]) -> Vec<Piece> {
    if PLACED_BY_OFFSET
        .iter()
        .any(|magic| bytes.starts_with(magic))
    {
        return vec![Piece::Literal(bytes.to_vec())];
    }
    if bytes.starts_with(&GZIP_MAGIC) {
        let mut plain = Vec::new();
        if GzDecoder::new(bytes).read_to_end(&mut plain).is_ok() {
            return vec![Piece::Coded {
                code: Code::Gzip,
                body: opened(&plain),
            }];
        }
    }
    let mut pieces = Vec::new();
    let mut at = 0usize;
    let mut plain_from = 0usize;
    while at < bytes.len() {
        let rest = bytes.get(at..).unwrap_or_default();
        if let Some((piece, length)) = coded_stretch(rest) {
            pieces.push(Piece::Literal(
                bytes.get(plain_from..at).unwrap_or_default().to_vec(),
            ));
            pieces.push(piece);
            at = at.saturating_add(length.max(1));
            plain_from = at;
        } else {
            at = at.saturating_add(1);
        }
    }
    pieces.push(Piece::Literal(
        bytes.get(plain_from..).unwrap_or_default().to_vec(),
    ));
    joined(pieces)
}

fn coded_stretch(bytes: &[u8]) -> Option<(Piece, usize)> {
    zlib_stretch(bytes)
        .or_else(|| vba_stretch(bytes))
        .or_else(|| base64_stretch(bytes))
}

fn zlib_stretch(bytes: &[u8]) -> Option<(Piece, usize)> {
    let [method, flags, ..] = bytes else {
        return None;
    };
    let check = u16::from_be_bytes([*method, *flags]);
    if method & 0x0f != 8 || !check.is_multiple_of(31) {
        return None;
    }
    let mut decoder = ZlibDecoder::new(bytes);
    let mut plain = Vec::new();
    decoder.read_to_end(&mut plain).ok()?;
    (plain.len() >= LEAST_BYTES_WORTH_OPENING).then(|| {
        (
            Piece::Coded {
                code: Code::Zlib,
                body: vec![Piece::Literal(plain)],
            },
            usize::try_from(decoder.total_in()).unwrap_or(usize::MAX),
        )
    })
}

fn base64_stretch(bytes: &[u8]) -> Option<(Piece, usize)> {
    let after_a_blank_line = bytes
        .strip_prefix(b"\r\n\r\n")
        .map(|rest| (rest, 4usize))
        .or_else(|| bytes.strip_prefix(b"\n\n").map(|rest| (rest, 2)));
    let (body, before) = after_a_blank_line?;
    let length = body
        .iter()
        .position(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'\r' | b'\n'))
        })
        .unwrap_or(body.len());
    let written = body.get(..length)?;
    let characters: String = written
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| char::from(*byte))
        .collect();
    if characters.len() < LEAST_BASE64_CHARACTERS {
        return None;
    }
    let plain = Base64::decode_vec(&characters).ok()?;
    Some((
        Piece::Coded {
            code: Code::Base64Lines,
            body: vec![Piece::Literal(plain)],
        },
        before.saturating_add(length),
    ))
}

fn vba_stretch(bytes: &[u8]) -> Option<(Piece, usize)> {
    let (first, mut left) = bytes.split_first()?;
    if *first != VBA_CONTAINER {
        return None;
    }
    let mut plain = Vec::new();
    while let Some((header, rest)) = left.split_first_chunk::<VBA_CHUNK_HEADER_BYTES>() {
        let header = u16::from_le_bytes(*header);
        if header >> 12 != 0b1011 {
            break;
        }
        let length = usize::from(header & 0x0fff).saturating_add(1);
        let body = rest.get(..length)?;
        vba_chunk(body, &mut plain)?;
        left = rest.get(length..)?;
    }
    (plain.len() >= LEAST_BYTES_WORTH_OPENING).then(|| {
        (
            Piece::Coded {
                code: Code::VbaChunks,
                body: vec![Piece::Literal(plain)],
            },
            bytes.len().saturating_sub(left.len()),
        )
    })
}

fn vba_chunk(body: &[u8], plain: &mut Vec<u8>) -> Option<()> {
    let start = plain.len();
    let mut at = 0usize;
    while let Some(flags) = body.get(at) {
        at = at.saturating_add(1);
        for token in 0..8 {
            if at >= body.len() {
                return Some(());
            }
            if flags >> token & 1 == 0 {
                plain.push(*body.get(at)?);
                at = at.saturating_add(1);
                continue;
            }
            let copy = u16::from_le_bytes([*body.get(at)?, *body.get(at.checked_add(1)?)?]);
            at = at.saturating_add(2);
            let position = plain.len().saturating_sub(start);
            let offset_bits = (4u32..12)
                .find(|bits| 1usize << bits >= position)
                .unwrap_or(12);
            let length_bits = 16u32.saturating_sub(offset_bits);
            let length = usize::from(copy & (u16::MAX >> offset_bits)).saturating_add(3);
            let distance = usize::from(copy >> length_bits).saturating_add(1);
            for _ in 0..length {
                let from = plain.len().checked_sub(distance)?;
                plain.push(*plain.get(from)?);
            }
        }
    }
    Some(())
}

#[must_use]
pub fn zip_parts(bytes: &[u8]) -> Vec<FilePart> {
    let mut parts = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let record = bytes.get(at..).unwrap_or_default();
        match zip_member(record) {
            Some((part, length)) => {
                parts.push(part);
                at = at.saturating_add(length);
            }
            None => at = at.saturating_add(1),
        }
    }
    parts
}

fn zip_member(record: &[u8]) -> Option<(FilePart, usize)> {
    if !record.starts_with(&ZIP_LOCAL_HEADER) {
        return None;
    }
    let short = |at: usize| Some(u16::from_le_bytes(*record.get(at..)?.first_chunk()?));
    let packed = u32::from_le_bytes(*record.get(18..)?.first_chunk()?);
    let name_end = 30usize.saturating_add(usize::from(short(26)?));
    let data_start = name_end.saturating_add(usize::from(short(28)?));
    let declared_end = data_start.saturating_add(usize::try_from(packed).ok()?);
    let data = record.get(data_start..)?;
    let (contents, taken) = if short(8)? == ZIP_DEFLATED {
        let mut decoder = DeflateDecoder::new(data);
        let mut plain = Vec::new();
        decoder.read_to_end(&mut plain).ok()?;
        (plain, usize::try_from(decoder.total_in()).ok()?)
    } else {
        (
            record.get(data_start..declared_end)?.to_vec(),
            declared_end.saturating_sub(data_start),
        )
    };
    Some((
        FilePart {
            name: record.get(30..name_end)?.to_vec(),
            contents,
        },
        data_start.saturating_add(taken),
    ))
}

#[must_use]
pub fn tar_parts(bytes: &[u8]) -> Vec<FilePart> {
    let mut parts = Vec::new();
    let mut left = bytes;
    while let Some(header) = left.first_chunk::<TAR_BLOCK>() {
        let (name, _) = header.split_at(TAR_NAME);
        let name: Vec<u8> = name.iter().copied().take_while(|byte| *byte != 0).collect();
        let size: String = header
            .iter()
            .skip(124)
            .take(11)
            .map(|byte| char::from(*byte))
            .collect();
        let Ok(size) = usize::from_str_radix(size.trim_matches(['\0', ' ']), 8) else {
            break;
        };
        let Some(contents) = left.get(TAR_BLOCK..TAR_BLOCK.saturating_add(size)) else {
            break;
        };
        if !name.is_empty() {
            parts.push(FilePart {
                name,
                contents: contents.to_vec(),
            });
        }
        let taken = TAR_BLOCK.saturating_add(size.next_multiple_of(TAR_BLOCK));
        left = left.get(taken..).unwrap_or_default();
    }
    parts
}
