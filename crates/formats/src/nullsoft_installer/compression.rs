use debar_platform::input::{InputError, ObjectBytes as _};

use crate::deflate_decoder::StoredLengths;
use crate::nullsoft_installer::first_header::{FIRST_HEADER_BYTES, FirstHeader};
use crate::nullsoft_installer::length_words::{LengthWords, WORD_BYTES};
use crate::nullsoft_installer::lzma_block::{FilterByte, LARGEST_DICTIONARY};
use crate::object::Object;

pub const COMPRESSED: u32 = 1 << 31;
pub const FIRST_BYTES_LOOKED_AT: usize = 7;
const UNITS_FOR_A_LENGTH_FOLLOWED: u64 = 1;
const LZMA_PROPERTIES: u8 = 0x5d;
const BZIP2_BLOCK: u8 = 0x31;
const HIGHEST_BYTE_OF_A_BZIP2_ORIGIN: u8 = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    Deflate(StoredLengths),
    Bzip2,
    Lzma(FilterByte),
}

impl Coding {
    pub fn of_a_block_starting_with(first_bytes: &[u8]) -> Self {
        let lzma = |bytes: &[u8]| {
            let Some(&[LZMA_PROPERTIES, d0, d1, d2, d3, 0]) = bytes.first_chunk() else {
                return false;
            };
            d0 == 0 && u32::from_le_bytes([d0, d1, d2, d3]) <= LARGEST_DICTIONARY
        };
        match first_bytes {
            _ if lzma(first_bytes) => Self::Lzma(FilterByte::NotWritten),
            [0 | 1, rest @ ..] if lzma(rest) => Self::Lzma(FilterByte::Written),
            [BZIP2_BLOCK, 0..=HIGHEST_BYTE_OF_A_BZIP2_ORIGIN, ..] => Self::Bzip2,
            _ => Self::Deflate(StoredLengths::Alone),
        }
    }

    pub fn is_the_same_form_as(self, other: Self) -> bool {
        match (self, other) {
            (Self::Deflate(_), Self::Deflate(_)) => true,
            _ => self == other,
        }
    }

    const fn guessed_from(word: u32) -> Self {
        let [first, ..] = word.to_le_bytes();
        if first == BZIP2_BLOCK {
            Self::Bzip2
        } else if word & !COMPRESSED == 0x5d {
            Self::Lzma(FilterByte::NotWritten)
        } else {
            Self::Deflate(StoredLengths::Alone)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    OneStream(Coding),
    BlockByBlock(Coding),
}

#[derive(Debug, Default, Clone, Copy)]
struct Votes {
    bzip2: u32,
    lzma: u32,
    deflate: u32,
}

impl Votes {
    const fn count(&mut self, coding: Coding) {
        let votes = match coding {
            Coding::Bzip2 => &mut self.bzip2,
            Coding::Lzma(_) => &mut self.lzma,
            Coding::Deflate(_) => &mut self.deflate,
        };
        *votes = votes.saturating_add(1);
    }

    const fn outcome(self) -> Coding {
        if self.deflate > self.bzip2 && self.deflate > self.lzma {
            Coding::Deflate(StoredLengths::Alone)
        } else if self.bzip2 < self.lzma {
            Coding::Lzma(FilterByte::NotWritten)
        } else {
            Coding::Bzip2
        }
    }
}

pub fn guessed_as_the_reference_does(
    installer: &Object<'_>,
    header: &FirstHeader,
) -> Result<Option<Layout>, InputError> {
    let size = header.length_the_reference_counts_down();
    let work = installer.work();
    let mut words = LengthWords::none_read();
    let mut votes = Votes::default();
    let mut of_one_stream = Coding::Bzip2;
    let mut followed = 0u64;
    let mut at = FIRST_HEADER_BYTES;
    let mut counted = 0u32;
    let mut is_one_stream = false;
    while counted < size.wrapping_sub(4) {
        work.charge_within_the_budget(UNITS_FOR_A_LENGTH_FOLLOWED)?;
        let read = |at, into: &mut [u8]| installer.read_at(at, into);
        let Some(length_word) = words.at(at, header.present, read)? else {
            return Ok(None);
        };
        let behind = at.saturating_add(WORD_BYTES);
        if followed == 0 {
            of_one_stream = Coding::guessed_from(length_word);
        }
        if length_word & COMPRESSED != 0 {
            let read = |at, into: &mut [u8]| installer.read_at(at, into);
            let Some(starts_with) = words.at(behind, header.present, read)? else {
                return Ok(None);
            };
            votes.count(Coding::guessed_from(starts_with));
        }
        let length = length_word & !COMPRESSED;
        counted = counted.wrapping_add(4).wrapping_add(length);
        at = behind.saturating_add(u64::from(length));
        if counted > size {
            is_one_stream = true;
            break;
        }
        followed = followed.saturating_add(1);
    }
    let guessed_wrong_when_cut_short = header.is_cut_short() && followed >= 2;
    Ok(Some(if is_one_stream && !guessed_wrong_when_cut_short {
        Layout::OneStream(of_one_stream)
    } else {
        Layout::BlockByBlock(votes.outcome())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_lzma_only_with_a_dictionary_whose_lowest_byte_is_zero() {
        let inflated = Coding::Deflate(StoredLengths::Alone);
        for (first_bytes, coding) in [
            (
                [0x5d, 0, 0, 0x80, 0, 0, 0x12],
                Coding::Lzma(FilterByte::NotWritten),
            ),
            ([0x5d, 1, 0, 0x80, 0, 0, 0x12], inflated),
            (
                [1, 0x5d, 0, 0, 0x80, 0, 0],
                Coding::Lzma(FilterByte::Written),
            ),
            ([1, 0x5d, 1, 0, 0x80, 0, 0], inflated),
        ] {
            assert_eq!(
                Coding::of_a_block_starting_with(&first_bytes),
                coding,
                "{first_bytes:?}"
            );
        }
    }
}
