use debar_matching::DecodingWork;
use debar_platform::input::InputError;

use crate::decoder_history::{DecoderHistory, DecoderMemory};
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::ppmd_model::{BINARY_SCALE, Choice, Choices, PpmdModel, SymbolCoding};
use crate::rar::ppmd_units::{Broken, Steps};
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

pub struct PpmdCoder {
    low: u32,
    range: u32,
    code: u32,
}

pub enum PpmdStop {
    Broken,
    Input(InputError),
}

impl From<Broken> for PpmdStop {
    fn from(_: Broken) -> Self {
        Self::Broken
    }
}

impl From<InputError> for PpmdStop {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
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

    pub fn symbol(
        &mut self,
        coder: &mut PpmdCoder,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Option<u8>, ModuleError> {
        let Self::Held(held) = self else {
            return Ok(None);
        };
        let size = usize::try_from(held.size).unwrap_or(usize::MAX);
        let Some(heap) = held.memory.bytes_mut(0..size) else {
            return Ok(None);
        };
        packed.charge_decoding(DecodingWork::RarPpmd {
            symbols: 1,
            steps: 0,
        })?;
        let mut decoding = Decoding {
            coder,
            bits,
            packed,
        };
        match held.model.coded(heap, &mut decoding) {
            Ok(symbol) => Ok(symbol),
            Err(PpmdStop::Broken) => Ok(None),
            Err(PpmdStop::Input(error)) => Err(ModuleError::Input(error)),
        }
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
        match held.model.started(heap, order, &mut Charged(packed)) {
            Ok(()) => Ok(BlockStart::Started),
            Err(PpmdStop::Broken) => {
                *self = Self::Missing;
                Ok(BlockStart::Failed)
            }
            Err(PpmdStop::Input(error)) => Err(ModuleError::Input(error)),
        }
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

    fn normalised(&mut self, bits: &mut PackedBits<'_>) -> Result<(), PpmdStop> {
        loop {
            if self.low ^ self.low.wrapping_add(self.range) >= TOP {
                if self.range >= BOTTOM {
                    return Ok(());
                }
                self.range = self.low.wrapping_neg() & (BOTTOM - 1);
                if self.range == 0 {
                    return Err(PpmdStop::Broken);
                }
            }
            self.code = self.code.wrapping_shl(BYTE_BITS) | u32::from(byte(bits)?);
            self.range = self.range.wrapping_shl(BYTE_BITS);
            self.low = self.low.wrapping_shl(BYTE_BITS);
        }
    }

    fn narrowed(&mut self, start: u32, size: u32) {
        let skipped = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(skipped);
        self.code = self.code.wrapping_sub(skipped);
        self.range = self.range.wrapping_mul(size);
    }
}

struct Charged<'p, 'o>(&'p Object<'o>);

impl Steps for Charged<'_, '_> {
    type Stop = PpmdStop;

    fn take(&mut self, steps: u32) -> Result<(), PpmdStop> {
        Ok(self.0.charge_decoding(DecodingWork::RarPpmd {
            symbols: 0,
            steps: u64::from(steps),
        })?)
    }
}

struct Decoding<'c, 'b, 'o> {
    coder: &'c mut PpmdCoder,
    bits: &'c mut PackedBits<'b>,
    packed: &'c Object<'o>,
}

impl Steps for Decoding<'_, '_, '_> {
    type Stop = PpmdStop;

    fn take(&mut self, steps: u32) -> Result<(), PpmdStop> {
        Ok(self.packed.charge_decoding(DecodingWork::RarPpmd {
            symbols: 0,
            steps: u64::from(steps),
        })?)
    }
}

impl SymbolCoding for Decoding<'_, '_, '_> {
    fn one_of_two(&mut self, _symbol: u8, probability: u32) -> Result<bool, PpmdStop> {
        let coder = &mut *self.coder;
        let bound = (coder.range >> 14).wrapping_mul(probability);
        if coder.code < bound {
            coder.range = bound;
            coder.normalised(self.bits)?;
            return Ok(true);
        }
        coder.low = coder.low.wrapping_add(bound);
        coder.code = coder.code.wrapping_sub(bound);
        coder.range = (coder.range & !(BINARY_SCALE - 1)).wrapping_sub(bound);
        Ok(false)
    }

    fn among(&mut self, choices: &Choices<'_>) -> Result<Choice, PpmdStop> {
        let coder = &mut *self.coder;
        coder.range = coder.range.checked_div(choices.total).ok_or(Broken)?;
        let count = coder.code.checked_div(coder.range).ok_or(Broken)?;
        if count >= choices.total {
            return Err(PpmdStop::Broken);
        }
        let mut below = 0u32;
        for (index, (_, frequency)) in choices.each().enumerate() {
            if count < below.wrapping_add(frequency) {
                coder.narrowed(below, frequency);
                coder.normalised(self.bits)?;
                return Ok(Choice::Found(index));
            }
            below = below.wrapping_add(frequency);
        }
        coder.narrowed(below, choices.total.wrapping_sub(below));
        Ok(Choice::Escaped)
    }

    fn after_an_escape(&mut self) -> Result<(), PpmdStop> {
        self.coder.normalised(self.bits)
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

fn byte(bits: &mut PackedBits<'_>) -> Result<u8, InputError> {
    Ok(u8::try_from(bits.bits(BYTE_BITS)?).unwrap_or(0))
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
        let Ok(()) = model.started(heap, order, &mut Charged(&packed)) else {
            panic!("the model starts");
        };
        let Ok(mut coder) = PpmdCoder::started(&mut bits) else {
            panic!("the coder starts");
        };
        let mut decoded = Vec::new();
        while decoded.len() < count {
            let mut decoding = Decoding {
                coder: &mut coder,
                bits: &mut bits,
                packed: &packed,
            };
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
