use debar_platform::input::{InputError, ObjectBytes};

use crate::decoding_tally::DecodingTally;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar3_decoder::{
    LENGTH_BASES, LENGTH_EXTRA_BITS, SHORT_DISTANCE_BASES, SHORT_DISTANCE_EXTRA_BITS,
    distance_slots,
};
use crate::rar::rar4_stream::Rar4Stream;
use crate::rar::rar20_tables::{
    ALL_LENGTHS, Built, HeaderRead, HeaderState, MOST_CHANNELS, Rar20Codes, table_header,
};

const LITERALS: u16 = 256;
const REPEAT_LAST_SYMBOL: u16 = 256;
const FIRST_OLD_DISTANCE_SYMBOL: u16 = 257;
const FIRST_SHORT_MATCH_SYMBOL: u16 = 261;
const TABLE_HEADER_SYMBOL: u16 = 269;
const FIRST_MATCH_SYMBOL: u16 = 270;
const AUDIO_TABLE_HEADER_SYMBOL: u16 = 256;
const SHORT_MATCH_LENGTH: u32 = 2;
const SHORTEST_REPEAT: u32 = 2;
const SHORTEST_MATCH: u32 = 3;
const OLD_DISTANCE_LONGER_FROM: [u32; 3] = [0x101, 0x2000, 0x4_0000];
const MATCH_LONGER_FROM: [u32; 2] = [0x2000, 0x4_0000];
const DISTANCE_SLOTS: usize = 48;
const BYTES_LEFT_FOR_THE_LAST_TABLES: u64 = 5;
const WEIGHTS: usize = 5;
const PAST_DELTAS: usize = 4;
const ERROR_SUMS: usize = 11;
const LOWEST_WEIGHT: i32 = -16;
const HIGHEST_WEIGHT: i32 = 16;
const BYTES_BETWEEN_WEIGHT_CHOICES: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rar20Step {
    Going,
    TablesFailed,
}

#[derive(Default, Clone, Copy)]
struct AudioChannel {
    weights: [i32; WEIGHTS],
    deltas: [i32; PAST_DELTAS],
    last_delta: i32,
    last: i32,
    error_sums: [u32; ERROR_SUMS],
    bytes: u32,
}

pub struct Rar20State {
    codes: Option<Box<Rar20Codes>>,
    lengths: [u8; ALL_LENGTHS],
    tables_read: bool,
    audio: bool,
    channels: usize,
    channel: usize,
    channel_delta: i32,
    voices: [AudioChannel; MOST_CHANNELS],
    distance_slots: [(u32, u32); DISTANCE_SLOTS],
}

impl Rar20State {
    pub fn new() -> Self {
        let mut slots = [(0, 0); DISTANCE_SLOTS];
        for (slot, shared) in slots.iter_mut().zip(distance_slots()) {
            *slot = shared;
        }
        Self {
            codes: None,
            lengths: [0; ALL_LENGTHS],
            tables_read: false,
            audio: false,
            channels: 1,
            channel: 0,
            channel_delta: 0,
            voices: [AudioChannel::default(); MOST_CHANNELS],
            distance_slots: slots,
        }
    }

    pub fn stream_started(&mut self) {
        let distance_slots = self.distance_slots;
        *self = Self {
            distance_slots,
            ..Self::new()
        };
    }

    pub const fn needs_tables(&self, solid: bool) -> bool {
        !(solid && self.tables_read)
    }

    pub fn tables_read(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Rar20Step, ModuleError> {
        let read = table_header(
            bits,
            &mut HeaderState {
                audio: &mut self.audio,
                channels: &mut self.channels,
                channel: &mut self.channel,
                lengths: &mut self.lengths,
                tables_read: &mut self.tables_read,
            },
            packed,
        )?;
        let built = match read {
            HeaderRead::Built(built) => built,
            HeaderRead::EndedPastTheData => return Ok(Rar20Step::Going),
            HeaderRead::Failed => return Ok(Rar20Step::TablesFailed),
        };
        let codes = self.codes_in_force(packed)?;
        match built {
            Built::Lz(lz) => codes.lz = *lz,
            Built::Audio(audio) => {
                for (held, read) in codes.audio.iter_mut().zip(audio) {
                    *held = read;
                }
            }
        }
        Ok(Rar20Step::Going)
    }

    pub fn step(
        &mut self,
        lz: &mut Rar4Stream,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        decoded: &mut u64,
    ) -> Result<Rar20Step, ModuleError> {
        if self.audio {
            let symbol = self.audio_symbol(bits, packed)?;
            if symbol == AUDIO_TABLE_HEADER_SYMBOL {
                return self.tables_read(bits, packed);
            }
            let byte = self.audio_byte(u8::try_from(symbol).unwrap_or(0), bits.tally())?;
            lz.put(byte, bits);
            *decoded = decoded.saturating_add(1);
            return Ok(Rar20Step::Going);
        }
        let symbol = self.codes_in_force(packed)?.lz.main.read_from(bits)?;
        if symbol < LITERALS {
            lz.put(u8::try_from(symbol).unwrap_or(0), bits);
            *decoded = decoded.saturating_add(1);
            return Ok(Rar20Step::Going);
        }
        let (length, distance) = match symbol {
            REPEAT_LAST_SYMBOL => (lz.last_length, lz.last_distance),
            TABLE_HEADER_SYMBOL => return self.tables_read(bits, packed),
            old if old < FIRST_SHORT_MATCH_SYMBOL => {
                let back =
                    usize::from(old.saturating_sub(FIRST_OLD_DISTANCE_SYMBOL)).saturating_add(1);
                let distance = lz.back_in_the_ring(back);
                let slot = self.codes_in_force(packed)?.lz.length.read_from(bits)?;
                let length = longer_from(
                    SHORTEST_REPEAT.wrapping_add(slot_value(bits, slot)?),
                    distance,
                    &OLD_DISTANCE_LONGER_FROM,
                );
                (length, distance)
            }
            short if short < TABLE_HEADER_SYMBOL => {
                let slot = usize::from(short.saturating_sub(FIRST_SHORT_MATCH_SYMBOL));
                let base = SHORT_DISTANCE_BASES.get(slot).copied().unwrap_or(0);
                let extra_bits = SHORT_DISTANCE_EXTRA_BITS.get(slot).copied().unwrap_or(0);
                let distance = 1u32.wrapping_add(base).wrapping_add(bits.bits(extra_bits)?);
                (SHORT_MATCH_LENGTH, distance)
            }
            slot => {
                let length = SHORTEST_MATCH
                    .wrapping_add(slot_value(bits, slot.saturating_sub(FIRST_MATCH_SYMBOL))?);
                let distance_slot =
                    usize::from(self.codes_in_force(packed)?.lz.distance.read_from(bits)?);
                let (base, extra_bits) = self
                    .distance_slots
                    .get(distance_slot)
                    .copied()
                    .unwrap_or((0, 0));
                let distance = 1u32.wrapping_add(base).wrapping_add(bits.bits(extra_bits)?);
                (longer_from(length, distance, &MATCH_LONGER_FROM), distance)
            }
        };
        lz.pushed_into_the_ring(distance);
        lz.last_match_set(length, distance);
        lz.copied(length, distance, bits)?;
        *decoded = decoded.saturating_add(u64::from(length));
        Ok(Rar20Step::Going)
    }

    pub fn last_tables_read(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Rar20Step, ModuleError> {
        let byte_read_at = bits.consumed() >> 3;
        if packed.length() < byte_read_at.saturating_add(BYTES_LEFT_FOR_THE_LAST_TABLES) {
            return Ok(Rar20Step::Going);
        }
        let header_follows = if self.audio {
            self.audio_symbol(bits, packed)? == AUDIO_TABLE_HEADER_SYMBOL
        } else {
            self.codes_in_force(packed)?.lz.main.read_from(bits)? == TABLE_HEADER_SYMBOL
        };
        if header_follows {
            return self.tables_read(bits, packed);
        }
        Ok(Rar20Step::Going)
    }

    fn codes_in_force(&mut self, packed: &Object<'_>) -> Result<&mut Rar20Codes, ModuleError> {
        let codes = match self.codes.take() {
            Some(codes) => codes,
            None => Box::new(Rar20Codes::cleared(packed)?),
        };
        Ok(self.codes.insert(codes))
    }

    fn audio_symbol(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<u16, ModuleError> {
        let channel = self.channel;
        let codes = self.codes_in_force(packed)?;
        let Some(code) = codes.audio.get(channel) else {
            return Ok(AUDIO_TABLE_HEADER_SYMBOL);
        };
        Ok(code.read_from(bits)?)
    }

    fn audio_byte(&mut self, delta: u8, tally: &mut DecodingTally) -> Result<u8, InputError> {
        tally.audio_byte_predicted()?;
        let channel_delta = self.channel_delta;
        let Some(voice) = self.voices.get_mut(self.channel) else {
            return Ok(0);
        };
        let [first, second, third, _] = voice.deltas;
        voice.deltas = [
            voice.last_delta,
            voice.last_delta.wrapping_sub(first),
            second,
            third,
        ];
        let [k1, k2, k3, k4, k5] = voice.weights;
        let [d1, d2, d3, d4] = voice.deltas;
        let weighted = voice
            .last
            .wrapping_mul(8)
            .wrapping_add(k1.wrapping_mul(d1))
            .wrapping_add(k2.wrapping_mul(d2))
            .wrapping_add(k3.wrapping_mul(d3))
            .wrapping_add(k4.wrapping_mul(d4))
            .wrapping_add(k5.wrapping_mul(channel_delta));
        let prediction = (weighted >> 3) & 0xff;
        let value = prediction.wrapping_sub(i32::from(delta));
        let scaled = i32::from(i8::from_ne_bytes([delta])).wrapping_mul(8);
        let compared = [
            0,
            d1,
            d1.wrapping_neg(),
            d2,
            d2.wrapping_neg(),
            d3,
            d3.wrapping_neg(),
            d4,
            d4.wrapping_neg(),
            channel_delta,
            channel_delta.wrapping_neg(),
        ];
        for (sum, against) in voice.error_sums.iter_mut().zip(compared) {
            *sum = sum.wrapping_add(scaled.wrapping_sub(against).unsigned_abs());
        }
        let new_delta = i32::from(i8::from_ne_bytes([low_byte(
            value.wrapping_sub(voice.last),
        )]));
        voice.last_delta = new_delta;
        voice.last = value;
        voice.bytes = voice.bytes.wrapping_add(1);
        if voice.bytes & (BYTES_BETWEEN_WEIGHT_CHOICES - 1) == 0 {
            weights_chosen(voice);
        }
        self.channel_delta = new_delta;
        self.channel = self
            .channel
            .wrapping_add(1)
            .checked_rem(self.channels)
            .unwrap_or(0);
        Ok(low_byte(value))
    }
}

fn weights_chosen(voice: &mut AudioChannel) {
    let mut smallest = 0usize;
    let mut smallest_sum = u32::MAX;
    for (index, sum) in voice.error_sums.iter().enumerate() {
        if *sum < smallest_sum {
            smallest = index;
            smallest_sum = *sum;
        }
    }
    voice.error_sums = [0; ERROR_SUMS];
    let Some(weight_index) = smallest.checked_sub(1).map(|index| index >> 1) else {
        return;
    };
    let Some(weight) = voice.weights.get_mut(weight_index) else {
        return;
    };
    if smallest & 1 == 1 {
        if *weight >= LOWEST_WEIGHT {
            *weight = weight.wrapping_sub(1);
        }
    } else if *weight < HIGHEST_WEIGHT {
        *weight = weight.wrapping_add(1);
    }
}

fn low_byte(value: i32) -> u8 {
    value.to_le_bytes().first().copied().unwrap_or(0)
}

fn longer_from(length: u32, distance: u32, thresholds: &[u32]) -> u32 {
    thresholds
        .iter()
        .filter(|threshold| distance >= **threshold)
        .fold(length, |length, _| length.saturating_add(1))
}

fn slot_value(bits: &mut PackedBits<'_>, slot: u16) -> Result<u32, ModuleError> {
    let slot = usize::from(slot);
    let base = LENGTH_BASES.get(slot).copied().unwrap_or(0);
    let extra_bits = LENGTH_EXTRA_BITS.get(slot).copied().unwrap_or(0);
    Ok(base.wrapping_add(bits.bits(extra_bits)?))
}

#[cfg(test)]
mod tests {
    use debar_matching::{Codec, WorkMeter};

    use super::Rar20State;
    use crate::decoding_tally::DecodingTally;

    #[test]
    fn each_predicted_audio_byte_is_tallied() {
        let mut state = Rar20State::new();
        let mut tally = DecodingTally::new(WorkMeter::unlimited(), Codec::Rar);
        for delta in [1, 2, 3] {
            state.audio_byte(delta, &mut tally).unwrap();
        }
        assert_eq!(tally.uncharged().audio_bytes_predicted, 3);
    }
}
