use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};
use crate::rar::rar_codes::RarCode;

pub const MAIN_SYMBOLS: usize = 299;
const DISTANCE_SYMBOLS: usize = 60;
const LOW_DISTANCE_SYMBOLS: usize = 17;
const LENGTH_SYMBOLS: usize = 28;
pub const ALL_LENGTHS: usize =
    MAIN_SYMBOLS + DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
const LENGTH_CODE_SYMBOLS: usize = 20;
const LENGTH_CODE_LENGTH_BITS: u32 = 4;
const ZEROS_ESCAPE: u32 = 15;
const ZEROS_AFTER_THE_ESCAPE: usize = 2;
const ADDED_LENGTHS: u16 = 16;
const SHORT_REPEAT: u16 = 16;
const LONG_REPEAT: u16 = 17;
const SHORT_ZEROS: u16 = 18;
const SHORT_RUN_BITS: u32 = 3;
const SHORT_RUN_BASE: usize = 3;
const LONG_RUN_BITS: u32 = 7;
const LONG_RUN_BASE: usize = 11;
const LENGTH_MASK: u8 = 0x0f;
const PPMD_BLOCK_BIT: u32 = 0b10;
const KEEP_THE_LENGTHS_BIT: u32 = 0b01;
const HEADER_BITS: u32 = 2;

pub struct Tables {
    pub main: RarCode,
    pub distance: RarCode,
    pub low_distance: RarCode,
    pub length: RarCode,
}

impl Tables {
    pub fn empty(packed: &Object<'_>) -> Result<Self, InputError> {
        Self::of(&[0; ALL_LENGTHS], packed)
    }

    fn of(lengths: &[u8; ALL_LENGTHS], packed: &Object<'_>) -> Result<Self, InputError> {
        let (main, rest) = lengths.split_at(MAIN_SYMBOLS);
        let (distance, rest) = rest.split_at(DISTANCE_SYMBOLS);
        let (low_distance, length) = rest.split_at(LOW_DISTANCE_SYMBOLS);
        Ok(Self {
            main: RarCode::of(main, packed)?,
            distance: RarCode::of(distance, packed)?,
            low_distance: RarCode::of(low_distance, packed)?,
            length: RarCode::of(length, packed)?,
        })
    }
}

pub enum TableHeader {
    Lz {
        tables: Box<Tables>,
        lengths: Box<[u8; ALL_LENGTHS]>,
    },
    PpmdBlock,
    RepeatAtTheStart,
    ReadPastTheData,
}

pub fn table_header(
    bits: &mut PackedBits<'_>,
    previous_lengths: &[u8; ALL_LENGTHS],
    packed: &Object<'_>,
) -> Result<TableHeader, InputError> {
    packed
        .work()
        .charge_setup_within_the_budget(SetupWork::RarBlock)?;
    bits.skip_to_a_byte_boundary();
    let header = bits.peek(HEADER_BITS)?;
    if header & PPMD_BLOCK_BIT != 0 {
        return Ok(TableHeader::PpmdBlock);
    }
    bits.skip(HEADER_BITS);
    let added_to = if header & KEEP_THE_LENGTHS_BIT == 0 {
        [0; ALL_LENGTHS]
    } else {
        *previous_lengths
    };
    let length_code = RarCode::of(&length_code_lengths(bits)?, packed)?;
    let mut lengths = [0u8; ALL_LENGTHS];
    let mut at = 0usize;
    while at < ALL_LENGTHS {
        let symbol = length_code.decoded(bits.peek(PEEKED_BITS)?);
        bits.skip(symbol.bits);
        let (value, run) = match symbol.symbol {
            added if added < ADDED_LENGTHS => {
                let before = added_to.get(at).copied().unwrap_or(0);
                let value = u8::try_from(added).unwrap_or(0).wrapping_add(before) & LENGTH_MASK;
                (value, 1)
            }
            repeat @ (SHORT_REPEAT | LONG_REPEAT) => {
                let Some(previous) = at.checked_sub(1).and_then(|before| lengths.get(before))
                else {
                    return Ok(TableHeader::RepeatAtTheStart);
                };
                (*previous, run_of(bits, repeat == SHORT_REPEAT)?)
            }
            zeros => (0, run_of(bits, zeros == SHORT_ZEROS)?),
        };
        let end = at.saturating_add(run).min(ALL_LENGTHS);
        if let Some(filled) = lengths.get_mut(at..end) {
            filled.fill(value);
        }
        at = end;
    }
    if bits.beyond_the_data() {
        return Ok(TableHeader::ReadPastTheData);
    }
    Ok(TableHeader::Lz {
        tables: Box::new(Tables::of(&lengths, packed)?),
        lengths: Box::new(lengths),
    })
}

fn length_code_lengths(bits: &mut PackedBits<'_>) -> Result<[u8; LENGTH_CODE_SYMBOLS], InputError> {
    let mut lengths = [0u8; LENGTH_CODE_SYMBOLS];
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
        if let Some(slot) = lengths.get_mut(at) {
            *slot = u8::try_from(length).unwrap_or(0);
        }
        at = at.saturating_add(1);
    }
    Ok(lengths)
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
