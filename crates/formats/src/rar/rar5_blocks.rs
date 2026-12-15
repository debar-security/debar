use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::headers::Rar5Distances;
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};
use crate::rar::rar_codes::RarCode;

const FLAG_BITS: u32 = 8;
const LAST_BYTE_BITS_MASK: u32 = 0x07;
const SIZE_BYTES_SHIFT: u32 = 3;
const SIZE_BYTES_MASK: u32 = 0x03;
const LAST_BLOCK: u32 = 0x40;
const TABLES_PRESENT: u32 = 0x80;
const MOST_SIZE_BYTES: u32 = 3;
const HEADER_CHECK_SEED: u32 = 0x5a;
const BYTE_BITS: u64 = 8;

pub const MAIN_SYMBOLS: usize = 306;
const DISTANCE_SYMBOLS: usize = 64;
const EXTENDED_DISTANCE_SYMBOLS: usize = 80;
pub const LOW_DISTANCE_SYMBOLS: usize = 16;
pub const LENGTH_SYMBOLS: usize = 44;
const BASE_LENGTHS: usize = MAIN_SYMBOLS + DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
const EXTENDED_LENGTHS: usize =
    MAIN_SYMBOLS + EXTENDED_DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
const LENGTH_CODE_SYMBOLS: usize = 20;
const LENGTH_CODE_LENGTH_BITS: u32 = 4;
const ZEROS_ESCAPE: u32 = 15;
const ZEROS_AFTER_THE_ESCAPE: usize = 2;
const LITERAL_LENGTHS: u16 = 16;
const SHORT_REPEAT: u16 = 16;
const LONG_REPEAT: u16 = 17;
const SHORT_ZEROS: u16 = 18;
const SHORT_RUN_BITS: u32 = 3;
const SHORT_RUN_BASE: usize = 3;
const LONG_RUN_BITS: u32 = 7;
const LONG_RUN_BASE: usize = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    pub content_from: u64,
    pub end: u64,
    pub last: bool,
    pub tables_present: bool,
}

pub fn block_header(bits: &mut PackedBits<'_>) -> Result<Option<BlockHeader>, InputError> {
    if bits.beyond_the_data() {
        return Ok(None);
    }
    bits.skip_to_a_byte_boundary();
    let flags = bits.bits(FLAG_BITS)?;
    let stored_check = bits.bits(FLAG_BITS)?;
    let size_bytes = ((flags >> SIZE_BYTES_SHIFT) & SIZE_BYTES_MASK).saturating_add(1);
    if size_bytes > MOST_SIZE_BYTES {
        return Ok(None);
    }
    let mut size = 0u64;
    for index in 0..size_bytes {
        let byte = bits.bits(FLAG_BITS)?;
        size |= u64::from(byte) << index.saturating_mul(FLAG_BITS);
    }
    let check = u64::from(HEADER_CHECK_SEED ^ flags) ^ size ^ (size >> 8) ^ (size >> 16);
    if check & 0xff != u64::from(stored_check) {
        return Ok(None);
    }
    let bits_in_the_last_byte = u64::from((flags & LAST_BYTE_BITS_MASK).saturating_add(1));
    let end = bits
        .consumed()
        .saturating_add(size.saturating_mul(BYTE_BITS))
        .saturating_sub(BYTE_BITS)
        .saturating_add(bits_in_the_last_byte);
    Ok(Some(BlockHeader {
        content_from: bits.consumed(),
        end,
        last: flags & LAST_BLOCK != 0,
        tables_present: flags & TABLES_PRESENT != 0,
    }))
}

pub struct Tables {
    pub main: RarCode,
    pub distance: RarCode,
    pub low_distance: RarCode,
    pub length: RarCode,
}

impl Tables {
    pub fn zeroed(distances: Rar5Distances, packed: &Object<'_>) -> Result<Self, InputError> {
        Self::of(&[0; EXTENDED_LENGTHS], distances, packed)
    }

    fn of(
        lengths: &[u8],
        distances: Rar5Distances,
        packed: &Object<'_>,
    ) -> Result<Self, InputError> {
        let (main, rest) = lengths.split_at(MAIN_SYMBOLS.min(lengths.len()));
        let (distance, rest) = rest.split_at(distance_symbols(distances).min(rest.len()));
        let (low_distance, length) = rest.split_at(LOW_DISTANCE_SYMBOLS.min(rest.len()));
        Ok(Self {
            main: RarCode::of(main, packed)?,
            distance: RarCode::of(distance, packed)?,
            low_distance: RarCode::of(low_distance, packed)?,
            length: RarCode::of(length, packed)?,
        })
    }
}

pub enum TablesRead {
    Read(Box<Tables>),
    ReadPastTheData,
    Refused,
}

const fn distance_symbols(distances: Rar5Distances) -> usize {
    match distances {
        Rar5Distances::Base => DISTANCE_SYMBOLS,
        Rar5Distances::Extended => EXTENDED_DISTANCE_SYMBOLS,
    }
}

const fn all_lengths(distances: Rar5Distances) -> usize {
    match distances {
        Rar5Distances::Base => BASE_LENGTHS,
        Rar5Distances::Extended => EXTENDED_LENGTHS,
    }
}

pub fn tables(
    bits: &mut PackedBits<'_>,
    distances: Rar5Distances,
    packed: &Object<'_>,
) -> Result<TablesRead, InputError> {
    if bits.beyond_the_data() {
        return Ok(TablesRead::Refused);
    }
    let mut length_code_lengths = [0u8; LENGTH_CODE_SYMBOLS];
    let mut at = 0usize;
    while at < LENGTH_CODE_SYMBOLS {
        let length = bits.bits(LENGTH_CODE_LENGTH_BITS)?;
        if length == ZEROS_ESCAPE {
            let zeros = usize::try_from(bits.bits(LENGTH_CODE_LENGTH_BITS)?).unwrap_or(0);
            if zeros != 0 {
                at = at
                    .saturating_add(zeros.saturating_add(ZEROS_AFTER_THE_ESCAPE))
                    .min(LENGTH_CODE_SYMBOLS);
                continue;
            }
        }
        if let Some(slot) = length_code_lengths.get_mut(at) {
            *slot = u8::try_from(length).unwrap_or(0);
        }
        at = at.saturating_add(1);
    }
    let length_code = RarCode::of(&length_code_lengths, packed)?;
    let all = all_lengths(distances);
    let mut lengths = [0u8; EXTENDED_LENGTHS];
    let mut at = 0usize;
    while at < all {
        if bits.beyond_the_data() {
            return Ok(TablesRead::Refused);
        }
        let symbol = length_code.decoded(bits.peek(PEEKED_BITS)?);
        bits.skip(symbol.bits);
        let (value, run) = match symbol.symbol {
            literal if literal < LITERAL_LENGTHS => (u8::try_from(literal).unwrap_or(0), 1),
            repeat @ (SHORT_REPEAT | LONG_REPEAT) => {
                let Some(previous) = at.checked_sub(1).and_then(|before| lengths.get(before))
                else {
                    return Ok(TablesRead::Refused);
                };
                (*previous, run_of(bits, repeat == SHORT_REPEAT)?)
            }
            zeros => (0, run_of(bits, zeros == SHORT_ZEROS)?),
        };
        let end = at.saturating_add(run).min(all);
        if let Some(filled) = lengths.get_mut(at..end) {
            filled.fill(value);
        }
        at = end;
    }
    if bits.beyond_the_data() {
        return Ok(TablesRead::ReadPastTheData);
    }
    let lengths = lengths.get(..all).unwrap_or_default();
    Ok(TablesRead::Read(Box::new(Tables::of(
        lengths, distances, packed,
    )?)))
}

fn run_of(bits: &mut PackedBits<'_>, short: bool) -> Result<usize, InputError> {
    let (count_bits, base) = if short {
        (SHORT_RUN_BITS, SHORT_RUN_BASE)
    } else {
        (LONG_RUN_BITS, LONG_RUN_BASE)
    };
    Ok(usize::try_from(bits.bits(count_bits)?)
        .unwrap_or(0)
        .saturating_add(base))
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn bits_of(bytes: &[u8]) -> PackedBits<'static> {
        PackedBits::new(Object::held(bytes.to_vec(), WorkMeter::unlimited()))
    }

    fn header_of(bytes: &[u8]) -> Option<BlockHeader> {
        block_header(&mut bits_of(bytes)).unwrap()
    }

    fn with_check(flags: u8, size: &[u8]) -> Vec<u8> {
        let check = size.iter().fold(0x5a ^ flags, |check, byte| check ^ byte);
        let mut header = vec![flags, check];
        header.extend_from_slice(size);
        header.extend([0; 8]);
        header
    }

    #[test]
    fn a_header_names_the_end_of_its_block_in_bits_and_its_flags() {
        let header = header_of(&with_check(0x80 | 0x40 | 0x03, &[5])).unwrap();
        assert_eq!(header.content_from, 24);
        assert_eq!(header.end, 24 + 4 * 8 + 4);
        assert!(header.last);
        assert!(header.tables_present);
    }

    #[test]
    fn a_header_without_flags_is_neither_last_nor_carrying_tables() {
        let header = header_of(&with_check(0x00, &[1])).unwrap();
        assert!(!header.last);
        assert!(!header.tables_present);
    }

    #[test]
    fn a_size_of_up_to_three_bytes_is_read_little_endian() {
        let flags = 2 << 3;
        let header = header_of(&with_check(flags, &[0x01, 0x02, 0x03])).unwrap();
        assert_eq!(header.content_from, 40);
        assert_eq!(header.end, 40 + (0x03_0201 - 1) * 8 + 1);
    }

    #[test]
    fn a_header_whose_check_byte_is_wrong_ends_the_blocks() {
        let mut bytes = with_check(0x40, &[3]);
        bytes[1] ^= 0xff;
        assert_eq!(header_of(&bytes), None);
    }

    #[test]
    fn a_header_declaring_a_four_byte_size_ends_the_blocks() {
        assert_eq!(header_of(&with_check(3 << 3, &[1, 0, 0, 0])), None);
    }

    #[test]
    fn a_header_read_after_the_data_ends_ends_the_blocks() {
        assert_eq!(header_of(&[]), None);
    }

    #[test]
    fn a_header_starts_at_the_next_byte_boundary() {
        let mut bits = bits_of(&[0xff, 0x40, 0x5a ^ 0x40 ^ 1, 1, 0, 0]);
        bits.bits(3).unwrap();
        let header = block_header(&mut bits).unwrap().unwrap();
        assert_eq!(header.content_from, 32);
        assert!(header.last);
    }

    #[test]
    fn tables_asked_of_nothing_are_refused() {
        let object = Object::held(Vec::new(), WorkMeter::unlimited());
        let mut bits = bits_of(&[]);
        let read = tables(&mut bits, Rar5Distances::Base, &object).unwrap();
        assert!(matches!(read, TablesRead::Refused));
    }

    #[test]
    fn tables_whose_lengths_run_out_of_data_are_refused() {
        let object = Object::held(Vec::new(), WorkMeter::unlimited());
        let mut bits = bits_of(&[0x44; 10]);
        let read = tables(&mut bits, Rar5Distances::Base, &object).unwrap();
        assert!(matches!(read, TablesRead::Refused));
    }
}
