use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::rar_bits::{PEEKED_BITS, PackedBits};
use crate::rar::rar_codes::RarCode;

pub const MAIN_SYMBOLS: usize = 298;
const DISTANCE_SYMBOLS: usize = 48;
const LENGTH_SYMBOLS: usize = 28;
const LZ_LENGTHS: usize = MAIN_SYMBOLS + DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
pub const AUDIO_SYMBOLS: usize = 257;
pub const MOST_CHANNELS: usize = 4;
pub const ALL_LENGTHS: usize = AUDIO_SYMBOLS * MOST_CHANNELS;
const LENGTH_CODE_SYMBOLS: usize = 19;
const LENGTH_CODE_LENGTH_BITS: u32 = 4;
const ADDED_LENGTHS: u16 = 16;
const REPEAT: u16 = 16;
const SHORT_ZEROS: u16 = 17;
const REPEAT_BITS: u32 = 2;
const SHORT_ZEROS_BITS: u32 = 3;
const SHORT_RUN_BASE: usize = 3;
const LONG_ZEROS_BITS: u32 = 7;
const LONG_ZEROS_BASE: usize = 11;
const LENGTH_MASK: u8 = 0x0f;
const CHANNEL_BITS: u32 = 2;

pub struct LzCodes {
    pub main: RarCode,
    pub distance: RarCode,
    pub length: RarCode,
}

pub struct Rar20Codes {
    pub lz: LzCodes,
    pub audio: [RarCode; MOST_CHANNELS],
}

impl Rar20Codes {
    pub fn cleared(packed: &Object<'_>) -> Result<Self, InputError> {
        Ok(Self {
            lz: lz_codes(&[0; LZ_LENGTHS], packed)?,
            audio: [
                RarCode::of(&[0; AUDIO_SYMBOLS], packed)?,
                RarCode::of(&[0; AUDIO_SYMBOLS], packed)?,
                RarCode::of(&[0; AUDIO_SYMBOLS], packed)?,
                RarCode::of(&[0; AUDIO_SYMBOLS], packed)?,
            ],
        })
    }
}

fn lz_codes(lengths: &[u8], packed: &Object<'_>) -> Result<LzCodes, InputError> {
    let (main, rest) = lengths.split_at(MAIN_SYMBOLS.min(lengths.len()));
    let (distance, length) = rest.split_at(DISTANCE_SYMBOLS.min(rest.len()));
    Ok(LzCodes {
        main: RarCode::of(main, packed)?,
        distance: RarCode::of(distance, packed)?,
        length: RarCode::of(length, packed)?,
    })
}

pub struct HeaderState<'s> {
    pub audio: &'s mut bool,
    pub channels: &'s mut usize,
    pub channel: &'s mut usize,
    pub lengths: &'s mut [u8; ALL_LENGTHS],
    pub tables_read: &'s mut bool,
}

pub enum HeaderRead {
    Built(Built),
    EndedPastTheData,
    Failed,
}

pub enum Built {
    Lz(Box<LzCodes>),
    Audio(Vec<RarCode>),
}

pub fn table_header(
    bits: &mut PackedBits<'_>,
    state: &mut HeaderState<'_>,
    packed: &Object<'_>,
) -> Result<HeaderRead, InputError> {
    packed
        .work()
        .charge_setup_within_the_budget(SetupWork::RarBlock)?;
    if bits.beyond_the_data() {
        return Ok(HeaderRead::Failed);
    }
    let audio = bits.bits(1)? == 1;
    let keep = bits.bits(1)? == 1;
    *state.audio = audio;
    if audio {
        *state.channels = usize::try_from(bits.bits(CHANNEL_BITS)?)
            .unwrap_or(0)
            .saturating_add(1);
        if *state.channel >= *state.channels {
            *state.channel = 0;
        }
    }
    if !keep {
        state.lengths.fill(0);
    }
    let mut code_lengths = [0u8; LENGTH_CODE_SYMBOLS];
    for length in &mut code_lengths {
        *length = u8::try_from(bits.bits(LENGTH_CODE_LENGTH_BITS)?).unwrap_or(0);
    }
    let length_code = RarCode::of(&code_lengths, packed)?;
    let size = if audio {
        AUDIO_SYMBOLS.saturating_mul(*state.channels)
    } else {
        LZ_LENGTHS
    };
    let mut lengths = [0u8; ALL_LENGTHS];
    let mut at = 0usize;
    while at < size {
        if bits.beyond_the_data() {
            return Ok(HeaderRead::Failed);
        }
        let symbol = length_code.decoded(bits.peek(PEEKED_BITS)?);
        bits.skip(symbol.bits);
        let (value, run) = match symbol.symbol {
            added if added < ADDED_LENGTHS => {
                let before = state.lengths.get(at).copied().unwrap_or(0);
                let value = u8::try_from(added).unwrap_or(0).wrapping_add(before) & LENGTH_MASK;
                (value, 1)
            }
            REPEAT => {
                let run = run_of(bits, REPEAT_BITS, SHORT_RUN_BASE)?;
                let Some(previous) = at.checked_sub(1).and_then(|before| lengths.get(before))
                else {
                    return Ok(HeaderRead::Failed);
                };
                (*previous, run)
            }
            SHORT_ZEROS => (0, run_of(bits, SHORT_ZEROS_BITS, SHORT_RUN_BASE)?),
            _ => (0, run_of(bits, LONG_ZEROS_BITS, LONG_ZEROS_BASE)?),
        };
        let end = at.saturating_add(run).min(size);
        if let Some(filled) = lengths.get_mut(at..end) {
            filled.fill(value);
        }
        at = end;
    }
    *state.tables_read = true;
    if bits.beyond_the_data() {
        return Ok(HeaderRead::EndedPastTheData);
    }
    let read = lengths.get(..size).unwrap_or_default();
    let built = if audio {
        read.chunks(AUDIO_SYMBOLS)
            .map(|channel| RarCode::of(channel, packed))
            .collect::<Result<Vec<_>, _>>()
            .map(Built::Audio)?
    } else {
        Built::Lz(Box::new(lz_codes(read, packed)?))
    };
    if let Some(kept) = state.lengths.get_mut(..size) {
        kept.copy_from_slice(read);
    }
    Ok(HeaderRead::Built(built))
}

fn run_of(bits: &mut PackedBits<'_>, count: u32, base: usize) -> Result<usize, InputError> {
    Ok(usize::try_from(bits.bits(count)?)
        .unwrap_or(0)
        .saturating_add(base))
}
