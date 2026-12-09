use std::fmt;
use std::io::{self, Read};

use flate2::read::GzDecoder;

use crate::header::HEADER_LENGTH;
use crate::tar_header::{TAR_BLOCK, TarBlock, TarHeaderError, tar_block};

const PLAIN_TAR_START: &[u8] = b"COPYING";
const LARGEST_PAYLOAD: u64 = 4 * 1024 * 1024 * 1024;
const INDEX_SUFFIX: &str = ".info";
const LONGEST_INDEX_LINE: usize = HEADER_LENGTH;
const VERSION_FIELD: usize = 2;
const BUILD_TIME_FIELD: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIndexLine {
    pub database: String,
    pub version: Option<u64>,
    pub build_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedIndexError {
    PayloadNotGzip(String),
    TarHeader(TarHeaderError),
    TarMemberTruncated { member: String },
    IndexMissing,
    IndexLineTooLong,
}

impl fmt::Display for SignedIndexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadNotGzip(reason) => write!(formatter, "the payload is not gzip: {reason}"),
            Self::TarHeader(TarHeaderError::Truncated) => {
                write!(formatter, "a tar header is cut short")
            }
            Self::TarHeader(TarHeaderError::SizeNotOctal { member }) => {
                write!(formatter, "the tar size of {member} is not octal")
            }
            Self::TarMemberTruncated { member } => write!(formatter, "{member} is cut short"),
            Self::IndexMissing => write!(formatter, "no .info member"),
            Self::IndexLineTooLong => write!(
                formatter,
                "the .info member's first line is longer than a container header"
            ),
        }
    }
}

pub fn signed_index_line(payload: &[u8]) -> Result<SignedIndexLine, SignedIndexError> {
    let (database, line) = if payload.starts_with(PLAIN_TAR_START) {
        first_index_line_in(payload.take(LARGEST_PAYLOAD))?
    } else {
        first_index_line_in(GzDecoder::new(payload).take(LARGEST_PAYLOAD))?
    };
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b':').collect();
    let number = |index: usize| fields.get(index).copied().and_then(leading_decimal);
    Ok(SignedIndexLine {
        database,
        version: number(VERSION_FIELD),
        build_seconds: number(BUILD_TIME_FIELD),
    })
}

fn first_index_line_in(mut tar: impl Read) -> Result<(String, Vec<u8>), SignedIndexError> {
    let mut block = [0u8; TAR_BLOCK];
    loop {
        let filled = read_as_much_as_fits(&mut tar, &mut block)?;
        if filled == 0 {
            return Err(SignedIndexError::IndexMissing);
        }
        let member = match tar_block(block.get(..filled).unwrap_or_default())
            .map_err(SignedIndexError::TarHeader)?
        {
            TarBlock::End => return Err(SignedIndexError::IndexMissing),
            TarBlock::Member(member) => member,
        };
        if let Some(database) = member.name.strip_suffix(INDEX_SUFFIX) {
            let line = first_line_of(&mut tar, member.size, &member.name)?;
            return Ok((database.to_owned(), line));
        }
        let padded = member.size.checked_next_multiple_of(TAR_BLOCK).ok_or(
            SignedIndexError::TarMemberTruncated {
                member: member.name.clone(),
            },
        )?;
        let skipped = io::copy(
            &mut (&mut tar).take(u64::try_from(padded).unwrap_or(u64::MAX)),
            &mut io::sink(),
        )
        .map_err(|error| not_gzip(&error))?;
        if usize::try_from(skipped).map_or(true, |skipped| skipped < member.size) {
            return Err(SignedIndexError::TarMemberTruncated {
                member: member.name,
            });
        }
    }
}

fn first_line_of(
    tar: &mut impl Read,
    size: usize,
    member: &str,
) -> Result<Vec<u8>, SignedIndexError> {
    let mut start = vec![0u8; size.min(LONGEST_INDEX_LINE.saturating_add(1))];
    let filled = read_as_much_as_fits(tar, &mut start)?;
    if filled < start.len() {
        return Err(SignedIndexError::TarMemberTruncated {
            member: member.to_owned(),
        });
    }
    match start.iter().position(|byte| *byte == b'\n') {
        Some(end) => {
            start.truncate(end);
            Ok(start)
        }
        None if size <= LONGEST_INDEX_LINE => Ok(start),
        None => Err(SignedIndexError::IndexLineTooLong),
    }
}

fn read_as_much_as_fits(tar: &mut impl Read, buffer: &mut [u8]) -> Result<usize, SignedIndexError> {
    let mut filled = 0;
    while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match tar.read(rest) {
            Ok(0) => break,
            Ok(read) => filled = filled.saturating_add(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(not_gzip(&error)),
        }
    }
    Ok(filled)
}

fn not_gzip(error: &io::Error) -> SignedIndexError {
    SignedIndexError::PayloadNotGzip(error.to_string())
}

fn leading_decimal(text: &[u8]) -> Option<u64> {
    let start = text
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(text.len());
    let digits = text.get(start..).unwrap_or_default();
    let digits = digits.strip_prefix(b"+").unwrap_or(digits);
    let digit_count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digit_count == 0 {
        return None;
    }
    digits
        .get(..digit_count)
        .unwrap_or_default()
        .iter()
        .try_fold(0u64, |value, digit| {
            value
                .checked_mul(10)?
                .checked_add(u64::from(digit.checked_sub(b'0')?))
        })
}
