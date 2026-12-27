use debar_platform::input::{InputError, ObjectBytes};

use crate::decoding_tally::DecodingTally;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar4_matches::Match;
use crate::rar::rar4_slots::{DISTANCE_SLOTS, LENGTH_SLOTS, SHORT_DISTANCE_SLOTS};
use crate::rar::rar4_stream::Rar4Stream;
use crate::rar::rar20_audio::AudioPrediction;
use crate::rar::rar20_tables::{
    ALL_LENGTHS, Built, HeaderRead, HeaderState, Rar20Codes, table_header,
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
pub const BYTES_OF_A_RAR20_SYMBOL_AT_MOST: u32 =
    SHORTEST_MATCH + LENGTH_SLOTS.highest_value() + BYTES_ADDED_TO_THE_FARTHEST_MATCH;
const BYTES_ADDED_TO_THE_FARTHEST_MATCH: u32 = 2;
const BYTES_LEFT_FOR_THE_LAST_TABLES: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rar20Step {
    Going,
    TablesFailed,
}

pub struct Rar20State {
    codes: Option<Box<Rar20Codes>>,
    lengths: [u8; ALL_LENGTHS],
    tables_read: bool,
    audio: bool,
    channels: usize,
    channel: usize,
    audio_prediction: AudioPrediction,
}

impl Rar20State {
    pub fn new() -> Self {
        Self {
            codes: None,
            lengths: [0; ALL_LENGTHS],
            tables_read: false,
            audio: false,
            channels: 1,
            channel: 0,
            audio_prediction: AudioPrediction::default(),
        }
    }

    pub fn stream_started(&mut self) {
        *self = Self::new();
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
        let found = match symbol {
            REPEAT_LAST_SYMBOL => lz.matches.last(),
            TABLE_HEADER_SYMBOL => return self.tables_read(bits, packed),
            old if old < FIRST_SHORT_MATCH_SYMBOL => {
                let back =
                    usize::from(old.saturating_sub(FIRST_OLD_DISTANCE_SYMBOL)).saturating_add(1);
                let distance = lz.matches.distance_back(back);
                let slot = self.codes_in_force(packed)?.lz.length.read_from(bits)?;
                let length = longer_from(
                    SHORTEST_REPEAT.wrapping_add(LENGTH_SLOTS.slot(slot).value(bits)?),
                    distance,
                    &OLD_DISTANCE_LONGER_FROM,
                );
                Match { length, distance }
            }
            short if short < TABLE_HEADER_SYMBOL => {
                let slot =
                    SHORT_DISTANCE_SLOTS.slot(short.saturating_sub(FIRST_SHORT_MATCH_SYMBOL));
                Match {
                    length: SHORT_MATCH_LENGTH,
                    distance: slot.value(bits)?.saturating_add(1),
                }
            }
            long => {
                let length_slot = LENGTH_SLOTS.slot(long.saturating_sub(FIRST_MATCH_SYMBOL));
                let length = SHORTEST_MATCH.wrapping_add(length_slot.value(bits)?);
                let distance_slot = self.codes_in_force(packed)?.lz.distance.read_from(bits)?;
                let distance = DISTANCE_SLOTS
                    .slot(distance_slot)
                    .value(bits)?
                    .saturating_add(1);
                Match {
                    length: longer_from(length, distance, &MATCH_LONGER_FROM),
                    distance,
                }
            }
        };
        lz.matches.remember_in_turn(found);
        lz.copied(found.length, found.distance, bits)?;
        *decoded = decoded.saturating_add(u64::from(found.length));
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

    fn audio_byte(&mut self, symbol: u8, tally: &mut DecodingTally) -> Result<u8, InputError> {
        tally.audio_byte_predicted()?;
        let Some(byte) = self.audio_prediction.byte(self.channel, symbol) else {
            return Ok(0);
        };
        self.channel = self
            .channel
            .wrapping_add(1)
            .checked_rem(self.channels)
            .unwrap_or(0);
        Ok(byte)
    }
}

fn longer_from(length: u32, distance: u32, thresholds: &[u32]) -> u32 {
    thresholds
        .iter()
        .filter(|threshold| distance >= **threshold)
        .fold(length, |length, _| length.saturating_add(1))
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
