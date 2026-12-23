use std::rc::Rc;

use debar_matching::{Decoded as DecodedWork, DecodingWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::cabinet::data_blocks::DataBlocks;
use crate::cabinet::decoder_input::{DecoderInput, InputHalt};
use crate::decoded_folder::{FRAME_BYTES, FolderFrames, Frame};
use crate::decoder_history::DecoderHistory;
use crate::object::Object;
use crate::prefix_codes::{Decoded, PrefixCode, Shape};

const SYMBOL_LOOKAHEAD_BITS: u32 = 16;
const CODE_LENGTH_LOOKAHEAD_BITS: u32 = 7;
const LITERAL_SYMBOLS: usize = 288;
const DISTANCE_SYMBOLS: usize = 32;
const CODE_LENGTH_SYMBOLS: usize = 19;
const END_OF_BLOCK: u16 = 256;
const FIRST_LENGTH_SYMBOL: u16 = 257;
const LENGTH_CODES: usize = 29;
const DISTANCE_CODES: usize = 30;
const CODE_LENGTH_ORDER: [usize; CODE_LENGTH_SYMBOLS] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LENGTH_BASES: [u32; LENGTH_CODES] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA_BITS: [u32; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASES: [u32; DISTANCE_CODES] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA_BITS: [u32; DISTANCE_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const STORED_BLOCK: u32 = 0;
const FIXED_BLOCK: u32 = 1;
const DYNAMIC_BLOCK: u32 = 2;
const REPEAT_PREVIOUS: u16 = 16;
const REPEAT_ZERO_SHORT: u16 = 17;
const REPEAT_ZERO_LONG: u16 = 18;

enum Halt {
    Input(InputError),
    InputFailed,
    Malformed,
}

impl From<InputError> for Halt {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

type Step<T> = Result<T, Halt>;

struct Codes {
    literal: PrefixCode,
    distance: PrefixCode,
}

pub struct MszipFrames<'o> {
    input: DecoderInput<'o>,
    failed: bool,
    repaired: bool,
    bit_buffer: u64,
    bits_left: u32,
    bits_after_the_input: u32,
    window: DecoderHistory,
    window_position: usize,
    flushed: usize,
    decoded: DecodedWork,
    fixed: Option<Rc<Codes>>,
    work: WorkMeter,
}

impl FolderFrames for MszipFrames<'_> {
    fn read_up_to(&self) -> u64 {
        self.input.read_up_to()
    }

    fn repaired(&self) -> bool {
        self.repaired || self.input.data_taken_past_its_end()
    }

    fn decoded(&self, length: usize) -> Option<&[u8]> {
        self.window.bytes(0..length)
    }

    fn next_frame(&mut self) -> Result<Frame, InputError> {
        if self.failed {
            return Ok(Frame::NoMore);
        }
        match self.frame_mark() {
            Ok(()) => {}
            Err(Halt::Input(error)) => return Err(error),
            Err(Halt::InputFailed | Halt::Malformed) => return Ok(Frame::NoMore),
        }
        self.window_position = 0;
        self.flushed = 0;
        self.decoded = DecodedWork::default();
        let inflated = self.inflate();
        self.work
            .charge_decoding_within_the_budget(DecodingWork::Mszip(self.decoded))?;
        self.input.charge_what_was_handed_out()?;
        let frame = match inflated {
            Ok(()) => Frame::Decoded {
                length: self.flushed,
            },
            Err(Halt::Input(error)) => return Err(error),
            Err(Halt::Malformed) => {
                self.repair();
                Frame::Decoded {
                    length: FRAME_BYTES,
                }
            }
            Err(Halt::InputFailed) => {
                self.repair();
                Frame::LastBeforeTheInputFailed
            }
        };
        Ok(frame)
    }
}

impl<'o> MszipFrames<'o> {
    pub fn new(cabinet: Object<'o>, blocks: DataBlocks, window: DecoderHistory) -> Self {
        Self {
            work: cabinet.work(),
            fixed: None,
            input: DecoderInput::new(cabinet, blocks, |bytes| DecodingWork::BytesTakenByMszip {
                bytes,
            }),
            failed: false,
            repaired: false,
            bit_buffer: 0,
            bits_left: 0,
            bits_after_the_input: 0,
            window,
            window_position: 0,
            flushed: 0,
            decoded: DecodedWork::default(),
        }
    }

    fn repair(&mut self) {
        self.repaired = true;
        if self.flushed == 0 && self.window_position > 0 {
            self.flushed = self.window_position;
        }
        if let Some(lost) = self.window.bytes_mut(self.flushed..FRAME_BYTES) {
            lost.fill(0);
        }
        self.flushed = FRAME_BYTES;
    }

    fn frame_mark(&mut self) -> Step<()> {
        self.skip(self.bits_left & 7);
        let mut after_c = false;
        loop {
            let byte = self.bits(8)?;
            if byte == u32::from(b'C') {
                after_c = true;
            } else if after_c && byte == u32::from(b'K') {
                return Ok(());
            } else {
                after_c = false;
            }
        }
    }

    fn inflate(&mut self) -> Step<()> {
        loop {
            let last_block = self.bits(1)? == 1;
            let kind = self.bits(2)?;
            self.work
                .charge_setup_within_the_budget(SetupWork::DeflateBlock)?;
            match kind {
                STORED_BLOCK => self.stored_block()?,
                FIXED_BLOCK => {
                    let codes = self.fixed_codes()?;
                    self.coded_block(&codes)?;
                }
                DYNAMIC_BLOCK => {
                    let codes = self.dynamic_codes()?;
                    self.coded_block(&codes)?;
                }
                _ => return Err(Halt::Malformed),
            }
            if last_block {
                break;
            }
        }
        if self.window_position > 0 {
            self.flush(self.window_position)?;
        }
        Ok(())
    }

    fn fixed_codes(&mut self) -> Step<Rc<Codes>> {
        if let Some(fixed) = &self.fixed {
            return Ok(Rc::clone(fixed));
        }
        let fixed = Rc::new(fixed_codes(&self.work)?);
        self.fixed = Some(Rc::clone(&fixed));
        Ok(fixed)
    }

    fn stored_block(&mut self) -> Step<()> {
        self.skip(self.bits_left & 7);
        let mut sizes = [0u8; 4];
        let mut filled = 0usize;
        while self.bits_left >= 8 {
            let Some(slot) = sizes.get_mut(filled) else {
                return Err(Halt::Malformed);
            };
            *slot = u8::try_from(self.peek(8)).unwrap_or(0);
            self.remove(8);
            filled = filled.saturating_add(1);
        }
        for slot in sizes.iter_mut().skip(filled) {
            *slot = self.input_data_byte()?;
        }
        let length = u16::from_le_bytes([sizes[0], sizes[1]]);
        let complement = u16::from_le_bytes([sizes[2], sizes[3]]);
        if length != !complement {
            return Err(Halt::Malformed);
        }
        for _ in 0..length {
            let byte = self.input_data_byte()?;
            self.put(byte)?;
        }
        Ok(())
    }

    fn coded_block(&mut self, codes: &Codes) -> Step<()> {
        loop {
            let symbol = self.symbol(&codes.literal, SYMBOL_LOOKAHEAD_BITS)?;
            self.decoded.symbols = self.decoded.symbols.saturating_add(1);
            if symbol < END_OF_BLOCK {
                self.put(u8::try_from(symbol).unwrap_or(0))?;
                continue;
            }
            if symbol == END_OF_BLOCK {
                return Ok(());
            }
            let index = usize::from(symbol.saturating_sub(FIRST_LENGTH_SYMBOL));
            let (Some(base), Some(extra)) = (LENGTH_BASES.get(index), LENGTH_EXTRA_BITS.get(index))
            else {
                return Err(Halt::Malformed);
            };
            let length = base.saturating_add(self.bits(*extra)?);
            let index = usize::from(self.symbol(&codes.distance, SYMBOL_LOOKAHEAD_BITS)?);
            let (Some(base), Some(extra)) =
                (DISTANCE_BASES.get(index), DISTANCE_EXTRA_BITS.get(index))
            else {
                return Err(Halt::Malformed);
            };
            let distance = usize::try_from(base.saturating_add(self.bits(*extra)?)).unwrap_or(0);
            self.decoded.symbols = self.decoded.symbols.saturating_add(1);
            self.copy_match(usize::try_from(length).unwrap_or(0), distance)?;
        }
    }

    fn dynamic_codes(&mut self) -> Step<Codes> {
        let literal_count = usize::try_from(self.bits(5)?.saturating_add(257)).unwrap_or(0);
        let distance_count = usize::try_from(self.bits(5)?.saturating_add(1)).unwrap_or(0);
        let length_count = usize::try_from(self.bits(4)?.saturating_add(4)).unwrap_or(0);
        let mut code_length_lengths = [0u8; CODE_LENGTH_SYMBOLS];
        for symbol in CODE_LENGTH_ORDER.iter().take(length_count) {
            let length = self.bits(3)?;
            if let Some(slot) = code_length_lengths.get_mut(*symbol) {
                *slot = u8::try_from(length).unwrap_or(0);
            }
        }
        let code_length_code = complete(&code_length_lengths, &self.work)?;
        let total = literal_count.saturating_add(distance_count);
        let mut lengths = Vec::with_capacity(total);
        let mut last_length = 0u8;
        while lengths.len() < total {
            let code = self.symbol(&code_length_code, CODE_LENGTH_LOOKAHEAD_BITS)?;
            let (run, value) = match code {
                REPEAT_PREVIOUS => (self.bits(2)?.saturating_add(3), last_length),
                REPEAT_ZERO_SHORT => (self.bits(3)?.saturating_add(3), 0),
                REPEAT_ZERO_LONG => (self.bits(7)?.saturating_add(11), 0),
                length => {
                    last_length = u8::try_from(length).map_err(|_| Halt::Malformed)?;
                    lengths.push(last_length);
                    continue;
                }
            };
            let filled = lengths
                .len()
                .saturating_add(usize::try_from(run).unwrap_or(usize::MAX));
            if filled > total {
                return Err(Halt::Malformed);
            }
            lengths.resize(filled, value);
        }
        let (literal_lengths, distance_lengths) = lengths.split_at(literal_count.min(total));
        let mut literal = [0u8; LITERAL_SYMBOLS];
        for (slot, length) in literal.iter_mut().zip(literal_lengths) {
            *slot = *length;
        }
        let mut distance = [0u8; DISTANCE_SYMBOLS];
        for (slot, length) in distance.iter_mut().zip(distance_lengths) {
            *slot = *length;
        }
        Ok(Codes {
            literal: complete(&literal, &self.work)?,
            distance: complete(&distance, &self.work)?,
        })
    }

    fn copy_match(&mut self, length: usize, distance: usize) -> Step<()> {
        let mut left = length;
        while left > 0 {
            let run = left.min(FRAME_BYTES.saturating_sub(self.window_position));
            self.window
                .copy_from_behind(FRAME_BYTES, self.window_position, distance, run)
                .ok_or(Halt::Malformed)?;
            self.moved_on(run)?;
            left = left.saturating_sub(run);
        }
        Ok(())
    }

    fn put(&mut self, byte: u8) -> Step<()> {
        if let Some(slot) = self.window.byte_mut(self.window_position) {
            *slot = byte;
        }
        self.moved_on(1)
    }

    fn moved_on(&mut self, count: usize) -> Step<()> {
        self.window_position = self.window_position.saturating_add(count);
        self.decoded.bytes = self
            .decoded
            .bytes
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if self.window_position == FRAME_BYTES {
            self.flush(FRAME_BYTES)?;
            self.window_position = 0;
        }
        Ok(())
    }

    fn flush(&mut self, count: usize) -> Step<()> {
        self.flushed = self.flushed.saturating_add(count);
        if self.flushed > FRAME_BYTES {
            return Err(Halt::Malformed);
        }
        Ok(())
    }

    fn symbol(&mut self, code: &PrefixCode, lookahead: u32) -> Step<u16> {
        self.ensure(lookahead)?;
        let mut taken = 0u32;
        let buffered = self.bit_buffer;
        let decoded = code.decode(|| {
            let bit = (buffered >> taken) & 1 == 1;
            taken = taken.saturating_add(1);
            Ok(Some(bit))
        })?;
        match decoded {
            Decoded::Symbol(symbol) if taken <= self.bits_left => {
                self.remove(taken);
                Ok(symbol)
            }
            Decoded::Symbol(_) | Decoded::NoSuchCode | Decoded::InputEnded => Err(Halt::Malformed),
        }
    }

    fn bits(&mut self, count: u32) -> Step<u32> {
        self.ensure(count)?;
        let value = self.peek(count);
        self.remove(count);
        Ok(value)
    }

    fn peek(&self, count: u32) -> u32 {
        let mask = 1u64
            .checked_shl(count)
            .map_or(u64::MAX, |bit| bit.saturating_sub(1));
        u32::try_from(self.bit_buffer & mask).unwrap_or(u32::MAX)
    }

    fn remove(&mut self, count: u32) {
        if count > self.bits_left.saturating_sub(self.bits_after_the_input) {
            self.input.note_data_taken_past_its_end();
        }
        self.skip(count);
    }

    fn skip(&mut self, count: u32) {
        self.bit_buffer = self.bit_buffer.checked_shr(count).unwrap_or(0);
        self.bits_left = self.bits_left.saturating_sub(count);
        self.bits_after_the_input = self.bits_after_the_input.min(self.bits_left);
    }

    fn ensure(&mut self, count: u32) -> Step<()> {
        while self.bits_left < count {
            let byte = self.input_byte()?;
            self.bit_buffer |= u64::from(byte) << self.bits_left;
            self.bits_left = self.bits_left.saturating_add(8);
            if self.input.handing_out_bytes_after_its_end() {
                self.bits_after_the_input = self.bits_after_the_input.saturating_add(8);
            }
        }
        Ok(())
    }

    fn input_byte(&mut self) -> Step<u8> {
        let byte = self.input.byte();
        self.halted_by(byte)
    }

    fn input_data_byte(&mut self) -> Step<u8> {
        let byte = self.input.data_byte();
        self.halted_by(byte)
    }

    fn halted_by(&mut self, byte: Result<u8, InputHalt>) -> Step<u8> {
        byte.map_err(|halt| match halt {
            InputHalt::Input(error) => Halt::Input(error),
            InputHalt::Failed => {
                self.failed = true;
                Halt::InputFailed
            }
        })
    }
}

fn complete(lengths: &[u8], work: &WorkMeter) -> Step<PrefixCode> {
    let code = PrefixCode::canonical(lengths, work)?;
    if code.shape() == Shape::Complete {
        Ok(code)
    } else {
        Err(Halt::Malformed)
    }
}

fn fixed_codes(work: &WorkMeter) -> Result<Codes, InputError> {
    let mut literal = [8u8; LITERAL_SYMBOLS];
    for (symbol, length) in literal.iter_mut().enumerate() {
        *length = match symbol {
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Ok(Codes {
        literal: PrefixCode::canonical(&literal, work)?,
        distance: PrefixCode::canonical(&[5u8; DISTANCE_SYMBOLS], work)?,
    })
}
