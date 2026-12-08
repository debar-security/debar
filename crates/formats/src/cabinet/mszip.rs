use std::rc::Rc;

use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::cabinet::data_blocks::DataBlocks;
use crate::object::Object;
use crate::prefix_codes::{Decoded, PrefixCode, Shape};

pub const FRAME_BYTES: usize = 32 * 1024;
const INPUT_READ_BYTES: usize = 4096;
const BYTES_AFTER_THE_INPUT: [u8; 2] = [0, 0];
const INPUT_HELD_BYTES: usize = INPUT_READ_BYTES + BYTES_AFTER_THE_INPUT.len();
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Decoded { length: usize },
    LastBeforeTheInputFailed,
    NoMore,
}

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
    cabinet: Object<'o>,
    blocks: DataBlocks,
    input: Vec<u8>,
    input_used: usize,
    input_ended: bool,
    failed: bool,
    repaired: bool,
    bit_buffer: u64,
    bits_left: u32,
    window: Vec<u8>,
    window_position: usize,
    flushed: usize,
    fixed: Option<Rc<Codes>>,
    work: WorkMeter,
}

impl<'o> MszipFrames<'o> {
    pub fn new(cabinet: Object<'o>, blocks: DataBlocks) -> Self {
        Self {
            work: cabinet.work(),
            fixed: None,
            cabinet,
            blocks,
            input: Vec::with_capacity(INPUT_HELD_BYTES),
            input_used: 0,
            input_ended: false,
            failed: false,
            repaired: false,
            bit_buffer: 0,
            bits_left: 0,
            window: vec![0u8; FRAME_BYTES],
            window_position: 0,
            flushed: 0,
        }
    }

    pub const fn read_up_to(&self) -> u64 {
        self.blocks.read_up_to()
    }

    pub const fn repaired(&self) -> bool {
        self.repaired
    }

    pub fn decoded(&self, length: usize) -> &[u8] {
        self.window.get(..length).unwrap_or_default()
    }

    pub fn next_frame(&mut self) -> Result<Frame, InputError> {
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
        let frame = match self.inflate() {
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
        if let Frame::Decoded { length } = frame {
            self.cabinet.charge_decoded(length)?;
        } else {
            self.cabinet.charge_decoded(FRAME_BYTES)?;
        }
        Ok(frame)
    }

    fn repair(&mut self) {
        self.repaired = true;
        if self.flushed == 0 && self.window_position > 0 {
            self.flushed = self.window_position;
        }
        if let Some(lost) = self.window.get_mut(self.flushed..) {
            lost.fill(0);
        }
        self.flushed = FRAME_BYTES;
    }

    fn frame_mark(&mut self) -> Step<()> {
        self.remove(self.bits_left & 7);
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
        self.remove(self.bits_left & 7);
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
            *slot = self.input_byte()?;
        }
        let length = u16::from_le_bytes([sizes[0], sizes[1]]);
        let complement = u16::from_le_bytes([sizes[2], sizes[3]]);
        if length != !complement {
            return Err(Halt::Malformed);
        }
        for _ in 0..length {
            let byte = self.input_byte()?;
            self.put(byte)?;
        }
        Ok(())
    }

    fn coded_block(&mut self, codes: &Codes) -> Step<()> {
        loop {
            let symbol = self.symbol(&codes.literal, SYMBOL_LOOKAHEAD_BITS)?;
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
            let mut from = self
                .window_position
                .wrapping_add(FRAME_BYTES)
                .wrapping_sub(distance)
                % FRAME_BYTES;
            for _ in 0..length {
                let byte = self.window.get(from).copied().unwrap_or(0);
                self.put(byte)?;
                from = from.saturating_add(1) % FRAME_BYTES;
            }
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

    fn put(&mut self, byte: u8) -> Step<()> {
        if let Some(slot) = self.window.get_mut(self.window_position) {
            *slot = byte;
        }
        self.window_position = self.window_position.saturating_add(1);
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
        self.bit_buffer = self.bit_buffer.checked_shr(count).unwrap_or(0);
        self.bits_left = self.bits_left.saturating_sub(count);
    }

    fn ensure(&mut self, count: u32) -> Step<()> {
        while self.bits_left < count {
            let byte = self.input_byte()?;
            self.bit_buffer |= u64::from(byte) << self.bits_left;
            self.bits_left = self.bits_left.saturating_add(8);
        }
        Ok(())
    }

    fn input_byte(&mut self) -> Step<u8> {
        if self.input_used >= self.input.len() {
            self.read_input()?;
        }
        let byte = self.input.get(self.input_used).copied().unwrap_or(0);
        self.input_used = self.input_used.saturating_add(1);
        Ok(byte)
    }

    fn read_input(&mut self) -> Step<()> {
        self.input.clear();
        self.input_used = 0;
        if !self.blocks.read_into(
            &self.cabinet,
            u64::try_from(INPUT_READ_BYTES).unwrap_or(u64::MAX),
            &mut self.input,
        )? {
            self.input.clear();
            self.failed = true;
            return Err(Halt::InputFailed);
        }
        if self.input.is_empty() {
            if self.input_ended {
                self.failed = true;
                return Err(Halt::InputFailed);
            }
            self.input_ended = true;
            self.input.extend_from_slice(&BYTES_AFTER_THE_INPUT);
        }
        Ok(())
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
