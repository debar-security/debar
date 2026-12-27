use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::headers::Rar5Distances;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_codes::RarCode;

const ALL_HEADER_BYTES_COMBINED: u8 = 0x5a;
const MOST_SIZE_BYTES: usize = 3;
const BYTE_BITS: u64 = 8;

pub const MAIN_SYMBOLS: usize = 306;
const DISTANCE_SYMBOLS: usize = 64;
pub const EXTENDED_DISTANCE_SYMBOLS: usize = 80;
pub const LOW_DISTANCE_SYMBOLS: usize = 16;
pub const LENGTH_SYMBOLS: usize = 44;
const BASE_LENGTHS: usize = MAIN_SYMBOLS + DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
const EXTENDED_LENGTHS: usize =
    MAIN_SYMBOLS + EXTENDED_DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
const LENGTH_CODE_SYMBOLS: usize = 20;
const LENGTH_CODE_LENGTH_BITS: u32 = 4;
const LENGTH_THAT_MAY_START_ZEROS: u8 = 15;
const ZEROS_BEYOND_THEIR_COUNT: usize = 2;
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

#[derive(Clone, Copy)]
struct BlockFlags(u8);

impl BlockFlags {
    fn bits_in_the_last_byte(self) -> u64 {
        u64::from(self.0 & 0b111).saturating_add(1)
    }

    fn size_bytes(self) -> usize {
        usize::from((self.0 >> 3) & 0b11).saturating_add(1)
    }

    const fn last_block(self) -> bool {
        self.0 & (1 << 6) != 0
    }

    const fn tables_present(self) -> bool {
        self.0 & (1 << 7) != 0
    }
}

pub fn block_header(bits: &mut PackedBits<'_>) -> Result<Option<BlockHeader>, InputError> {
    if bits.beyond_the_data() {
        return Ok(None);
    }
    bits.skip_to_a_byte_boundary();
    let flags = BlockFlags(bits.byte()?);
    let check = bits.byte()?;
    if flags.size_bytes() > MOST_SIZE_BYTES {
        return Ok(None);
    }
    let size = bits.number_least_byte_first(flags.size_bytes())?;
    let combined = size
        .to_le_bytes()
        .into_iter()
        .fold(flags.0 ^ check, |combined, byte| combined ^ byte);
    if combined != ALL_HEADER_BYTES_COMBINED {
        return Ok(None);
    }
    let content_from = bits.consumed();
    let past_its_last_byte = content_from.saturating_add(u64::from(size).saturating_mul(BYTE_BITS));
    Ok(Some(BlockHeader {
        content_from,
        end: past_its_last_byte
            .saturating_sub(BYTE_BITS)
            .saturating_add(flags.bits_in_the_last_byte()),
        last: flags.last_block(),
        tables_present: flags.tables_present(),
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

struct Run {
    length: u8,
    places: usize,
}

impl Run {
    const fn of_one(length: u8) -> Self {
        Self { length, places: 1 }
    }
}

struct LengthsBeingListed<'l> {
    listed: usize,
    places: &'l mut [u8],
}

impl<'l> LengthsBeingListed<'l> {
    const fn into(places: &'l mut [u8]) -> Self {
        Self { listed: 0, places }
    }

    const fn complete(&self) -> bool {
        self.listed >= self.places.len()
    }

    fn latest(&self) -> Option<u8> {
        self.places.get(self.listed.checked_sub(1)?).copied()
    }

    fn list(&mut self, run: &Run) {
        let end = self
            .listed
            .saturating_add(run.places)
            .min(self.places.len());
        if let Some(places) = self.places.get_mut(self.listed..end) {
            places.fill(run.length);
        }
        self.listed = end;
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
    let length_code = length_code(bits, packed)?;
    let mut lengths = [0u8; EXTENDED_LENGTHS];
    let lengths = lengths
        .get_mut(..all_lengths(distances))
        .unwrap_or_default();
    let mut being_listed = LengthsBeingListed::into(lengths);
    while !being_listed.complete() {
        if bits.beyond_the_data() {
            return Ok(TablesRead::Refused);
        }
        let Some(run) = coded_run(bits, &length_code, being_listed.latest())? else {
            return Ok(TablesRead::Refused);
        };
        being_listed.list(&run);
    }
    if bits.beyond_the_data() {
        return Ok(TablesRead::ReadPastTheData);
    }
    Ok(TablesRead::Read(Box::new(Tables::of(
        lengths, distances, packed,
    )?)))
}

fn length_code(bits: &mut PackedBits<'_>, packed: &Object<'_>) -> Result<RarCode, InputError> {
    let mut lengths = [0u8; LENGTH_CODE_SYMBOLS];
    let mut being_listed = LengthsBeingListed::into(&mut lengths);
    while !being_listed.complete() {
        let run = plain_run(bits)?;
        being_listed.list(&run);
    }
    RarCode::of(&lengths, packed)
}

fn plain_run(bits: &mut PackedBits<'_>) -> Result<Run, InputError> {
    let length = u8::try_from(bits.bits(LENGTH_CODE_LENGTH_BITS)?).unwrap_or(0);
    if length != LENGTH_THAT_MAY_START_ZEROS {
        return Ok(Run::of_one(length));
    }
    Ok(match bits.bits(LENGTH_CODE_LENGTH_BITS)? {
        0 => Run::of_one(length),
        count => Run {
            length: 0,
            places: usize::try_from(count)
                .unwrap_or(0)
                .saturating_add(ZEROS_BEYOND_THEIR_COUNT),
        },
    })
}

fn coded_run(
    bits: &mut PackedBits<'_>,
    length_code: &RarCode,
    latest: Option<u8>,
) -> Result<Option<Run>, InputError> {
    let symbol = length_code.read_from(bits)?;
    let repeated = match symbol {
        SHORT_REPEAT | LONG_REPEAT => latest,
        SHORT_ZEROS.. => Some(0),
        length => return Ok(u8::try_from(length).ok().map(Run::of_one)),
    };
    let Some(length) = repeated else {
        return Ok(None);
    };
    let short = matches!(symbol, SHORT_REPEAT | SHORT_ZEROS);
    Ok(Some(Run {
        length,
        places: run_of(bits, short)?,
    }))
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
