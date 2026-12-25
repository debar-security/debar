use debar_matching::DecodingWork;
use debar_platform::input::InputError;

use crate::decoder_history::{DecoderHistory, DecoderMemory};
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::ppmd_model::{
    BINARY_SCALE, Choice, PpmdModel, StateRecord, SymbolCoding, UnmaskedStates,
};
use crate::rar::ppmd_units::{Steps, Stop};
use crate::rar::rar_bits::PackedBits;

const TOP: u32 = 1 << 24;
const BOTTOM: u32 = 1 << 15;
const BYTE_BITS: u32 = 8;
const CODER_START_BYTES: usize = 4;
const RESET_FLAG: u8 = 0x20;
const ESCAPE_FLAG: u8 = 0x40;
const ORDER_BITS: u8 = 0x1f;
const DIRECT_ORDERS: u32 = 16;
const ORDER_STEP_ABOVE_THE_DIRECT: u32 = 3;
const ORDER_THAT_FAILS: u32 = 1;
const MEGABYTE_SHIFT: u32 = 20;
const ORDER_AFTER_AN_ERROR: u32 = 2;
const MEMORY_AFTER_AN_ERROR: u32 = 1 << MEGABYTE_SHIFT;
const STEPS_FOR_A_RUN_STARTED: u32 = 40;
const STEPS_CHARGED_TOGETHER: u32 = 4096;
pub const ESCAPE_AT_THE_START: u8 = 2;

pub enum PpmdModelHeld {
    Missing,
    Held(Box<HeldModel>),
    Lost(Limit),
}

pub struct HeldModel {
    model: PpmdModel,
    memory: DecoderHistory,
    size: u32,
}

pub enum BlockStart {
    Started,
    Failed,
    NotHeld(Limit),
}

#[derive(Clone, Copy)]
pub struct PpmdCoder {
    low: u32,
    range: u32,
    code: u32,
}

pub struct Run {
    pub decoded: usize,
    pub end: RunEnd,
}

pub enum RunEnd {
    Paused,
    Escaped,
    Failed,
}

impl PpmdModelHeld {
    pub fn lost_to(&mut self, limit: Limit) {
        *self = Self::Lost(limit);
    }

    pub fn block_started(
        &mut self,
        coder: &mut PpmdCoder,
        escape: &mut u8,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        memory: &DecoderMemory,
    ) -> Result<BlockStart, ModuleError> {
        let flags = byte(bits)?;
        let megabytes = if flags & RESET_FLAG == 0 {
            None
        } else {
            Some(byte(bits)?)
        };
        if flags & ESCAPE_FLAG != 0 {
            *escape = byte(bits)?;
        }
        *coder = PpmdCoder::started(bits)?;
        let Some(megabytes) = megabytes else {
            return Ok(match self {
                Self::Held(_) => BlockStart::Started,
                Self::Missing => BlockStart::Failed,
                Self::Lost(limit) => BlockStart::NotHeld(*limit),
            });
        };
        let order = order_of(flags);
        if order == ORDER_THAT_FAILS {
            *self = Self::Missing;
            return Ok(BlockStart::Failed);
        }
        let size = u32::from(megabytes)
            .wrapping_add(1)
            .wrapping_shl(MEGABYTE_SHIFT);
        self.restarted(size, order, packed, memory)
    }

    pub fn replaced_after_an_error(
        &mut self,
        packed: &Object<'_>,
        memory: &DecoderMemory,
    ) -> Result<(), ModuleError> {
        self.restarted(MEMORY_AFTER_AN_ERROR, ORDER_AFTER_AN_ERROR, packed, memory)?;
        Ok(())
    }

    pub fn run(
        &mut self,
        coder: &mut PpmdCoder,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
        escape: Option<u8>,
        into: &mut [u8],
    ) -> Result<Run, ModuleError> {
        let Some((model, heap)) = self.model_and_heap() else {
            return Ok(Run {
                decoded: 0,
                end: RunEnd::Failed,
            });
        };
        let mut decoding = Decoding::new(*coder, bits, packed);
        let mut decoded = 0usize;
        let mut end = RunEnd::Paused;
        for slot in into {
            let Ok(Some(symbol)) = model.coded(heap, &mut decoding) else {
                end = RunEnd::Failed;
                break;
            };
            if escape == Some(symbol) {
                end = RunEnd::Escaped;
                break;
            }
            *slot = symbol;
            decoded = decoded.wrapping_add(1);
            if decoding.bits.beyond_the_data() {
                break;
            }
        }
        *coder = decoding.coder;
        decoding.charged_for(decoded)?;
        Ok(Run { decoded, end })
    }

    pub fn symbol(
        &mut self,
        coder: &mut PpmdCoder,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Option<u8>, ModuleError> {
        let mut symbol = [0u8];
        let run = self.run(coder, bits, packed, None, &mut symbol)?;
        Ok(matches!(run.end, RunEnd::Paused).then_some(symbol[0]))
    }

    fn model_and_heap(&mut self) -> Option<(&mut PpmdModel, &mut [u8])> {
        let Self::Held(held) = self else {
            return None;
        };
        let size = usize::try_from(held.size).ok()?;
        Some((&mut held.model, held.memory.bytes_mut(0..size)?))
    }

    fn restarted(
        &mut self,
        size: u32,
        order: u32,
        packed: &Object<'_>,
        memory: &DecoderMemory,
    ) -> Result<BlockStart, ModuleError> {
        if !matches!(self, Self::Held(held) if held.size == size) {
            *self = Self::Missing;
            let length = usize::try_from(size).unwrap_or(usize::MAX);
            let history = match memory.history(length) {
                Ok(history) => history,
                Err(limit) => {
                    *self = Self::Lost(limit);
                    return Ok(BlockStart::NotHeld(limit));
                }
            };
            packed.charge_decoded(length)?;
            *self = Self::Held(Box::new(HeldModel {
                model: PpmdModel::new(size),
                memory: history,
                size,
            }));
        }
        let Self::Held(held) = self else {
            return Ok(BlockStart::Failed);
        };
        let length = usize::try_from(held.size).unwrap_or(usize::MAX);
        let Some(heap) = held.memory.bytes_mut(0..length) else {
            return Ok(BlockStart::Failed);
        };
        let mut charging = Charging::new(packed);
        let started = held.model.started(heap, order, &mut charging);
        charging.finished(0)?;
        if started.is_err() {
            *self = Self::Missing;
            return Ok(BlockStart::Failed);
        }
        Ok(BlockStart::Started)
    }
}

impl PpmdCoder {
    pub const fn new() -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            code: 0,
        }
    }

    fn started(bits: &mut PackedBits<'_>) -> Result<Self, InputError> {
        let mut code = 0u32;
        for _ in 0..CODER_START_BYTES {
            code = code.wrapping_shl(BYTE_BITS) | u32::from(byte(bits)?);
        }
        Ok(Self {
            low: 0,
            range: u32::MAX,
            code,
        })
    }

    #[inline]
    fn normalised(&mut self, bits: &mut PackedBits<'_>) -> Result<(), CoderStop> {
        loop {
            if self.low ^ self.low.wrapping_add(self.range) >= TOP {
                if self.range >= BOTTOM {
                    return Ok(());
                }
                self.range = self.low.wrapping_neg() & (BOTTOM - 1);
                if self.range == 0 {
                    return Err(CoderStop::Broken);
                }
            }
            self.code = self.code.wrapping_shl(BYTE_BITS) | u32::from(byte(bits)?);
            self.range = self.range.wrapping_shl(BYTE_BITS);
            self.low = self.low.wrapping_shl(BYTE_BITS);
        }
    }

    #[inline]
    fn narrowed(&mut self, start: u32, size: u32) {
        let skipped = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(skipped);
        self.code = self.code.wrapping_sub(skipped);
        self.range = self.range.wrapping_mul(size);
    }
}

enum CoderStop {
    Broken,
    Input(InputError),
}

impl From<InputError> for CoderStop {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

struct Charging<'c, 'o> {
    packed: &'c Object<'o>,
    uncharged: u32,
    refused: Option<InputError>,
}

impl<'c, 'o> Charging<'c, 'o> {
    const fn new(packed: &'c Object<'o>) -> Self {
        Self {
            packed,
            uncharged: STEPS_FOR_A_RUN_STARTED,
            refused: None,
        }
    }

    #[cold]
    #[inline(never)]
    fn charged(&mut self) -> Result<(), Stop> {
        let steps = u64::from(std::mem::take(&mut self.uncharged));
        self.packed
            .charge_decoding(DecodingWork::RarPpmd { symbols: 0, steps })
            .map_err(|error| self.refused_with(error))
    }

    fn refused_with(&mut self, error: InputError) -> Stop {
        self.refused = Some(error);
        Stop::Refused
    }

    fn finished(self, symbols: usize) -> Result<(), InputError> {
        if let Some(error) = self.refused {
            return Err(error);
        }
        self.packed.charge_decoding(DecodingWork::RarPpmd {
            symbols: u64::try_from(symbols).unwrap_or(u64::MAX),
            steps: u64::from(self.uncharged),
        })
    }
}

impl Steps for Charging<'_, '_> {
    #[inline]
    fn take(&mut self, steps: u32) -> Result<(), Stop> {
        self.uncharged = self.uncharged.wrapping_add(steps);
        if self.uncharged >= STEPS_CHARGED_TOGETHER {
            return self.charged();
        }
        Ok(())
    }
}

struct Decoding<'c, 'b, 'o> {
    coder: PpmdCoder,
    bits: &'c mut PackedBits<'b>,
    charging: Charging<'c, 'o>,
}

impl<'c, 'b, 'o> Decoding<'c, 'b, 'o> {
    const fn new(coder: PpmdCoder, bits: &'c mut PackedBits<'b>, packed: &'c Object<'o>) -> Self {
        Self {
            coder,
            bits,
            charging: Charging::new(packed),
        }
    }

    fn charged_for(self, decoded: usize) -> Result<(), InputError> {
        self.charging.finished(decoded.saturating_add(1))
    }

    #[inline]
    fn normalised(&mut self) -> Result<(), Stop> {
        self.coder.normalised(self.bits).map_err(|stop| match stop {
            CoderStop::Broken => Stop::Broken,
            CoderStop::Input(error) => self.charging.refused_with(error),
        })
    }

    #[inline]
    fn threshold(&mut self, total: u32) -> Result<u32, Stop> {
        let coder = &mut self.coder;
        coder.range = coder.range.checked_div(total).ok_or(Stop::Broken)?;
        let threshold = coder.code.checked_div(coder.range).ok_or(Stop::Broken)?;
        if threshold >= total {
            return Err(Stop::Broken);
        }
        Ok(threshold)
    }

    #[inline]
    fn found(&mut self, index: usize, below: u32, frequency: u32) -> Result<Choice, Stop> {
        self.coder.narrowed(below, frequency);
        self.normalised()?;
        Ok(Choice::Found(index))
    }
}

impl Steps for Decoding<'_, '_, '_> {
    #[inline]
    fn take(&mut self, steps: u32) -> Result<(), Stop> {
        self.charging.take(steps)
    }
}

impl SymbolCoding for Decoding<'_, '_, '_> {
    #[inline]
    fn one_of_two(&mut self, _symbol: u8, probability: u32) -> Result<bool, Stop> {
        let coder = &mut self.coder;
        let bound = (coder.range >> 14).wrapping_mul(probability);
        if coder.code < bound {
            coder.range = bound;
            self.normalised()?;
            return Ok(true);
        }
        coder.low = coder.low.wrapping_add(bound);
        coder.code = coder.code.wrapping_sub(bound);
        coder.range = (coder.range & !(BINARY_SCALE - 1)).wrapping_sub(bound);
        Ok(false)
    }

    #[inline]
    fn among_all(&mut self, states: &[StateRecord], total: u32) -> Result<Choice, Stop> {
        let threshold = self.threshold(total)?;
        let mut left = threshold;
        for (index, state) in states.iter().enumerate() {
            let frequency = u32::from(state[1]);
            if left < frequency {
                return self.found(index, threshold.wrapping_sub(left), frequency);
            }
            left = left.wrapping_sub(frequency);
        }
        let below = threshold.wrapping_sub(left);
        self.coder.narrowed(below, total.wrapping_sub(below));
        Ok(Choice::Escaped)
    }

    #[inline]
    fn among_the_unmasked(&mut self, unmasked: &UnmaskedStates<'_>) -> Result<Choice, Stop> {
        let threshold = self.threshold(unmasked.total)?;
        if threshold >= unmasked.frequencies {
            self.coder.narrowed(
                unmasked.frequencies,
                unmasked.total.wrapping_sub(unmasked.frequencies),
            );
            return Ok(Choice::Escaped);
        }
        let mut left = threshold;
        for (index, (_, frequency)) in unmasked.each().enumerate() {
            if left < frequency {
                return self.found(index, threshold.wrapping_sub(left), frequency);
            }
            left = left.wrapping_sub(frequency);
        }
        Err(Stop::Broken)
    }

    #[inline]
    fn after_an_escape(&mut self) -> Result<(), Stop> {
        self.normalised()
    }
}

fn order_of(flags: u8) -> u32 {
    let field = u32::from(flags & ORDER_BITS).wrapping_add(1);
    if field > DIRECT_ORDERS {
        DIRECT_ORDERS.wrapping_add(
            ORDER_STEP_ABOVE_THE_DIRECT.wrapping_mul(field.wrapping_sub(DIRECT_ORDERS)),
        )
    } else {
        field
    }
}

#[inline]
fn byte(bits: &mut PackedBits<'_>) -> Result<u8, InputError> {
    bits.byte()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use debar_matching::WorkMeter;
    use ppmd_rust::Ppmd7aEncoder;

    use super::*;

    fn decoded_by_debar(encoded: &[u8], order: u32, size: u32, count: usize) -> Vec<u8> {
        let packed = Object::held(encoded.to_vec(), WorkMeter::unlimited());
        let mut bits = PackedBits::new(packed.clone());
        let Ok(mut memory) = DecoderHistory::held_alone(usize::try_from(size).unwrap()) else {
            panic!("the model's memory is held");
        };
        let mut model = PpmdModel::new(size);
        let heap = memory.bytes_mut(0..usize::try_from(size).unwrap()).unwrap();
        let Ok(()) = model.started(heap, order, &mut Charging::new(&packed)) else {
            panic!("the model starts");
        };
        let Ok(coder) = PpmdCoder::started(&mut bits) else {
            panic!("the coder starts");
        };
        let mut decoding = Decoding::new(coder, &mut bits, &packed);
        let mut decoded = Vec::new();
        while decoded.len() < count {
            match model.coded(heap, &mut decoding) {
                Ok(Some(symbol)) => decoded.push(symbol),
                _ => break,
            }
        }
        decoded
    }

    fn encoded_by_the_rar_coder_of_ppmd_rust(data: &[u8], order: u32, size: u32) -> Vec<u8> {
        let mut stream = Vec::new();
        let mut encoder = Ppmd7aEncoder::new(&mut stream, order, size).unwrap();
        encoder.write_all(data).unwrap();
        encoder.finish(false).unwrap();
        stream
    }

    fn text_of(length: usize, seed: u32) -> Vec<u8> {
        let words: [&[u8]; 8] = [
            b"model ",
            b"context ",
            b"escape ",
            b"symbol ",
            b"\x00\x01",
            b"frequency ",
            b"\xff\xfe",
            b"successor ",
        ];
        let mut state = seed;
        let mut text = Vec::with_capacity(length);
        while text.len() < length {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let word = words[usize::try_from(state >> 29).unwrap()];
            text.extend_from_slice(word);
            if state & 0x100 != 0 {
                text.push(u8::try_from((state >> 9) & 0xff).unwrap());
            }
        }
        text.truncate(length);
        text
    }

    #[test]
    fn a_stream_of_the_rar_coder_decodes_to_what_was_encoded_at_every_order() {
        let data = text_of(40_000, 7);
        for order in [2, 3, 4, 6, 8, 12, 16, 25, 40, 64] {
            let encoded = encoded_by_the_rar_coder_of_ppmd_rust(&data, order, 1 << 20);
            assert_eq!(
                decoded_by_debar(&encoded, order, 1 << 20, data.len()),
                data,
                "order {order}"
            );
        }
    }

    #[test]
    fn a_model_whose_memory_runs_out_restarts_where_the_encoder_restarted() {
        let mut data = text_of(120_000, 11);
        let mut state = 5u32;
        for byte in data.iter_mut().step_by(3) {
            state = state.wrapping_mul(22_695_477).wrapping_add(1);
            *byte = u8::try_from(state >> 24).unwrap();
        }
        for (order, size) in [(64, 1 << 20), (16, 1 << 20), (5, 1 << 20)] {
            let encoded = encoded_by_the_rar_coder_of_ppmd_rust(&data, order, size);
            assert_ne!(
                encoded,
                encoded_by_the_rar_coder_of_ppmd_rust(&data, order, 16 << 20),
                "order {order} runs out of {size} bytes"
            );
            assert_eq!(
                decoded_by_debar(&encoded, order, size, data.len()),
                data,
                "order {order}"
            );
        }
    }

    #[test]
    fn the_order_field_counts_one_by_one_to_sixteen_and_then_by_three() {
        assert_eq!(order_of(0x00), 1);
        assert_eq!(order_of(0x01), 2);
        assert_eq!(order_of(0x0f), 16);
        assert_eq!(order_of(0x10), 19);
        assert_eq!(order_of(0x1f), 64);
        assert_eq!(order_of(0xe7), 8);
    }
}
