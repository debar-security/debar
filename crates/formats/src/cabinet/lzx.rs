use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::cabinet::data_blocks::DataBlocks;
use crate::cabinet::decoder_input::{DecoderInput, InputHalt};
use crate::cabinet::folder_bytes::{FRAME_BYTES, FolderFrames, Frame};
use crate::cabinet::lzx_calls::{CALL_BYTE, calls_translated_back};
use crate::cabinet::lzx_codes::{LONGEST_CODE_BITS, LzxCode, TABLE_ENTRIES};
use crate::cabinet::lzx_window::LzxWindow;
use crate::decoder_history::DecoderHistory;
use crate::object::Object;

const LITERALS: usize = 256;
const LENGTH_HEADERS: usize = 8;
const LENGTH_SYMBOLS: usize = 249;
const MAIN_TREE_SYMBOLS: usize = LITERALS + 290 * LENGTH_HEADERS;
const LENGTH_TREE_SYMBOLS: usize = LENGTH_SYMBOLS + 1;
const LENGTHS_PAST_THE_TREE: usize = 64;
const PRETREE_SYMBOLS: usize = 20;
const PRETREE_LENGTH_BITS: u32 = 4;
const ALIGNED_SYMBOLS: usize = 8;
const ALIGNED_LENGTH_BITS: u32 = 3;
const ALIGNED_OFFSET_BITS: u32 = 3;
const LENGTH_MODULUS: i32 = 17;
const LENGTH_BYTE_VALUES: i32 = 256;
const ZEROS_SHORT: u16 = 17;
const ZEROS_LONG: u16 = 18;
const SAME_RUN: u16 = 19;
const ZEROS_SHORT_BASE: usize = 4;
const ZEROS_SHORT_BITS: u32 = 4;
const ZEROS_LONG_BASE: usize = 20;
const ZEROS_LONG_BITS: u32 = 5;
const SAME_RUN_BASE: usize = 4;
const SAME_RUN_BITS: u32 = 1;
const VERBATIM_BLOCK: u32 = 1;
const ALIGNED_BLOCK: u32 = 2;
const UNCOMPRESSED_BLOCK: u32 = 3;
const BLOCK_TYPE_BITS: u32 = 3;
const BLOCK_SIZE_HIGH_BITS: u32 = 16;
const BLOCK_SIZE_LOW_BITS: u32 = 8;
const TRANSLATION_SIZE_HALF_BITS: u32 = 16;
const SHORTEST_MATCH: usize = 2;
const LONGEST_LENGTH_HEADER: usize = LENGTH_HEADERS - 1;
const REPEATED_OFFSETS: usize = 3;
const OFFSET_FORMAT_SHIFT: usize = 2;
const LARGEST_EXTRA_BITS: u32 = 17;
const WORD_BITS: u32 = 16;
const BUFFER_BITS: u32 = 64;

enum Halt {
    Input(InputError),
    InputFailed,
    Malformed,
    HistoryOutgrown,
}

impl From<InputHalt> for Halt {
    fn from(halt: InputHalt) -> Self {
        match halt {
            InputHalt::Input(error) => Self::Input(error),
            InputHalt::Failed => Self::InputFailed,
        }
    }
}

type Step<T> = Result<T, Halt>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Going,
    Failed,
    HistoryOutgrown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Verbatim,
    Aligned,
    Uncompressed,
}

struct Block {
    kind: BlockKind,
    declared: usize,
    remaining: usize,
}

struct Codes {
    main: LzxCode,
    length: Option<LzxCode>,
    aligned: Option<LzxCode>,
}

pub struct LzxFrames<'o> {
    input: DecoderInput<'o>,
    bit_buffer: u64,
    bits_left: u32,
    bits_after_the_input: u32,
    ending: Ending,
    header_read: bool,
    translation_size: u32,
    translation_possible: bool,
    window: DecoderHistory,
    window_size: usize,
    history: usize,
    window_position: usize,
    frame_start: usize,
    frames_decoded: u64,
    produced: u64,
    repeated: [usize; REPEATED_OFFSETS],
    main_lengths: Vec<u8>,
    length_lengths: Vec<u8>,
    main_symbols: usize,
    block: Option<Block>,
    codes: Option<Codes>,
    frame: Vec<u8>,
    position_bases: Vec<usize>,
}

impl FolderFrames for LzxFrames<'_> {
    fn next_frame(&mut self) -> Result<Frame, InputError> {
        if self.ending != Ending::Going {
            return Ok(Frame::NoMore);
        }
        match self.decoded_frame() {
            Ok(0) => Ok(Frame::NoMore),
            Ok(length) => Ok(Frame::Decoded { length }),
            Err(Halt::Input(error)) => Err(error),
            Err(Halt::InputFailed | Halt::Malformed) => {
                self.ending = Ending::Failed;
                Ok(Frame::NoMore)
            }
            Err(Halt::HistoryOutgrown) => {
                self.ending = Ending::HistoryOutgrown;
                Ok(Frame::NoMore)
            }
        }
    }

    fn decoded(&self, length: usize) -> Option<&[u8]> {
        self.frame.get(..length)
    }

    fn read_up_to(&self) -> u64 {
        self.input.read_up_to()
    }

    fn repaired(&self) -> bool {
        self.input.data_taken_past_its_end()
    }

    fn history_outgrown(&self) -> bool {
        self.ending == Ending::HistoryOutgrown
    }
}

impl<'o> LzxFrames<'o> {
    pub fn new(
        cabinet: Object<'o>,
        blocks: DataBlocks,
        window: LzxWindow,
        history: DecoderHistory,
    ) -> Self {
        let main_symbols =
            LITERALS.saturating_add(window.position_slots().saturating_mul(LENGTH_HEADERS));
        Self {
            input: DecoderInput::new(cabinet, blocks),
            bit_buffer: 0,
            bits_left: 0,
            bits_after_the_input: 0,
            ending: Ending::Going,
            header_read: false,
            translation_size: 0,
            translation_possible: false,
            window_size: window.bytes(),
            history: history.len(),
            window: history,
            window_position: 0,
            frame_start: 0,
            frames_decoded: 0,
            produced: 0,
            repeated: [1; REPEATED_OFFSETS],
            main_lengths: vec![0; MAIN_TREE_SYMBOLS + LENGTHS_PAST_THE_TREE],
            length_lengths: vec![0; LENGTH_TREE_SYMBOLS + LENGTHS_PAST_THE_TREE],
            main_symbols,
            block: None,
            codes: None,
            frame: Vec::new(),
            position_bases: position_bases(),
        }
    }

    fn decoded_frame(&mut self) -> Step<usize> {
        if !self.header_read {
            if self.bits(1)? == 1 {
                let high = self.bits(TRANSLATION_SIZE_HALF_BITS)?;
                let low = self.bits(TRANSLATION_SIZE_HALF_BITS)?;
                self.translation_size = (high << TRANSLATION_SIZE_HALF_BITS) | low;
            }
            self.header_read = true;
        }
        let frame_size = self.frame_size()?;
        if frame_size == 0 {
            return Ok(0);
        }
        if self.history < FRAME_BYTES {
            return Err(Halt::HistoryOutgrown);
        }
        let frame_end = self.frame_start.saturating_add(frame_size);
        while self.window_position < frame_end {
            if self.block.as_ref().is_none_or(|block| block.remaining == 0) {
                self.next_block()?;
            }
            let wanted = frame_end.saturating_sub(self.window_position);
            let Some(block) = self.block.as_ref() else {
                return Err(Halt::Malformed);
            };
            let run = block.remaining.min(wanted);
            let kind = block.kind;
            let produced = match kind {
                BlockKind::Uncompressed => self.copied_bytes(run)?,
                BlockKind::Verbatim | BlockKind::Aligned => self.coded_bytes(run, kind)?,
            };
            let Some(block) = self.block.as_mut() else {
                return Err(Halt::Malformed);
            };
            block.remaining = block
                .remaining
                .checked_sub(produced)
                .ok_or(Halt::Malformed)?;
        }
        if self.window_position != frame_end {
            return Err(Halt::Malformed);
        }
        if self.bits_left > 0 {
            self.ensure(WORD_BITS)?;
        }
        self.skip(self.bits_left & (WORD_BITS - 1));
        self.frame.clear();
        let held_start = self.held_at(self.frame_start);
        self.frame.extend_from_slice(
            self.window
                .bytes(held_start..held_start.saturating_add(frame_size))
                .ok_or(Halt::Malformed)?,
        );
        if self.translation_possible {
            calls_translated_back(
                &mut self.frame,
                self.frames_decoded,
                self.produced,
                self.translation_size,
            );
        }
        self.frames_decoded = self.frames_decoded.saturating_add(1);
        self.produced = self
            .produced
            .saturating_add(u64::try_from(frame_size).unwrap_or(u64::MAX));
        self.frame_start = frame_end;
        if self.frame_start == self.window_size {
            self.frame_start = 0;
            self.window_position = 0;
        }
        Ok(frame_size)
    }

    fn frame_size(&self) -> Step<usize> {
        let Some(length) = self
            .input
            .declared_decoded_length()
            .filter(|length| *length > 0)
        else {
            return Ok(FRAME_BYTES);
        };
        let left = length.checked_sub(self.produced).ok_or(Halt::Malformed)?;
        Ok(usize::try_from(left).map_or(FRAME_BYTES, |left| left.min(FRAME_BYTES)))
    }

    fn next_block(&mut self) -> Step<()> {
        if let Some(block) = &self.block
            && block.kind == BlockKind::Uncompressed
            && block.declared % 2 == 1
        {
            self.input.byte()?;
        }
        let kind = match self.bits(BLOCK_TYPE_BITS)? {
            VERBATIM_BLOCK => BlockKind::Verbatim,
            ALIGNED_BLOCK => BlockKind::Aligned,
            UNCOMPRESSED_BLOCK => BlockKind::Uncompressed,
            _ => return Err(Halt::Malformed),
        };
        let high = self.bits(BLOCK_SIZE_HIGH_BITS)?;
        let low = self.bits(BLOCK_SIZE_LOW_BITS)?;
        let declared =
            usize::try_from((high << BLOCK_SIZE_LOW_BITS) | low).map_err(|_| Halt::Malformed)?;
        self.input
            .cabinet()
            .work()
            .charge_setup_within_the_budget(SetupWork::LzxBlock)
            .map_err(Halt::Input)?;
        match kind {
            BlockKind::Verbatim | BlockKind::Aligned => self.read_codes(kind)?,
            BlockKind::Uncompressed => self.start_uncompressed()?,
        }
        self.block = Some(Block {
            kind,
            declared,
            remaining: declared,
        });
        Ok(())
    }

    fn read_codes(&mut self, kind: BlockKind) -> Step<()> {
        let aligned = if kind == BlockKind::Aligned {
            let mut lengths = [0u8; ALIGNED_SYMBOLS];
            for length in &mut lengths {
                *length =
                    u8::try_from(self.bits(ALIGNED_LENGTH_BITS)?).map_err(|_| Halt::Malformed)?;
            }
            self.charge_a_tree(ALIGNED_SYMBOLS)?;
            Some(LzxCode::complete(&lengths).ok_or(Halt::Malformed)?)
        } else {
            None
        };
        let mut main_lengths = std::mem::take(&mut self.main_lengths);
        let read = self
            .read_lengths(&mut main_lengths, 0, LITERALS)
            .and_then(|()| self.read_lengths(&mut main_lengths, LITERALS, self.main_symbols));
        let charged = self.charge_a_tree(MAIN_TREE_SYMBOLS);
        let main = main_lengths
            .get(..MAIN_TREE_SYMBOLS)
            .and_then(LzxCode::complete);
        if main_lengths
            .get(usize::from(CALL_BYTE))
            .is_some_and(|length| *length != 0)
        {
            self.translation_possible = true;
        }
        self.main_lengths = main_lengths;
        read?;
        charged?;
        let main = main.ok_or(Halt::Malformed)?;
        let mut length_lengths = std::mem::take(&mut self.length_lengths);
        let read = self.read_lengths(&mut length_lengths, 0, LENGTH_SYMBOLS);
        let built = length_lengths.get(..LENGTH_TREE_SYMBOLS).map(|used| {
            (
                LzxCode::complete(used),
                used.iter().all(|length| *length == 0),
            )
        });
        self.length_lengths = length_lengths;
        let (length, empty) = built.ok_or(Halt::Malformed)?;
        read?;
        self.charge_a_tree(LENGTH_TREE_SYMBOLS)?;
        if length.is_none() && !empty {
            return Err(Halt::Malformed);
        }
        self.codes = Some(Codes {
            main,
            length,
            aligned,
        });
        Ok(())
    }

    fn read_lengths(&mut self, lengths: &mut [u8], first: usize, last: usize) -> Step<()> {
        let mut pretree_lengths = [0u8; PRETREE_SYMBOLS];
        for length in &mut pretree_lengths {
            *length = u8::try_from(self.bits(PRETREE_LENGTH_BITS)?).map_err(|_| Halt::Malformed)?;
        }
        self.charge_a_tree(PRETREE_SYMBOLS)?;
        let pretree = LzxCode::complete(&pretree_lengths).ok_or(Halt::Malformed)?;
        let mut at = first;
        while at < last {
            let symbol = self.symbol(&pretree)?;
            let (run, value) = match symbol {
                ZEROS_SHORT => (
                    ZEROS_SHORT_BASE.saturating_add(self.count(ZEROS_SHORT_BITS)?),
                    0,
                ),
                ZEROS_LONG => (
                    ZEROS_LONG_BASE.saturating_add(self.count(ZEROS_LONG_BITS)?),
                    0,
                ),
                SAME_RUN => {
                    let run = SAME_RUN_BASE.saturating_add(self.count(SAME_RUN_BITS)?);
                    let delta = self.symbol(&pretree)?;
                    let previous = lengths.get(at).copied().ok_or(Halt::Malformed)?;
                    (run, less_by(previous, delta)?)
                }
                delta => {
                    let previous = lengths.get(at).copied().ok_or(Halt::Malformed)?;
                    (1, less_by(previous, delta)?)
                }
            };
            let end = at.saturating_add(run);
            lengths.get_mut(at..end).ok_or(Halt::Malformed)?.fill(value);
            at = end;
        }
        Ok(())
    }

    fn start_uncompressed(&mut self) -> Step<()> {
        self.translation_possible = true;
        if self.bits_left == 0 {
            self.ensure(WORD_BITS)?;
        }
        self.bit_buffer = 0;
        self.bits_left = 0;
        self.bits_after_the_input = 0;
        for slot in &mut self.repeated {
            let mut bytes = [0u8; 4];
            for byte in &mut bytes {
                *byte = self.input.data_byte()?;
            }
            *slot = usize::try_from(u32::from_le_bytes(bytes)).unwrap_or(usize::MAX);
        }
        self.codes = None;
        Ok(())
    }

    fn copied_bytes(&mut self, run: usize) -> Step<usize> {
        for _ in 0..run {
            let byte = self.input.data_byte()?;
            self.put(byte)?;
        }
        Ok(run)
    }

    fn coded_bytes(&mut self, run: usize, kind: BlockKind) -> Step<usize> {
        let codes = self.codes.take().ok_or(Halt::Malformed)?;
        let produced = self.coded_run(run, kind, &codes);
        self.codes = Some(codes);
        produced
    }

    fn coded_run(&mut self, run: usize, kind: BlockKind, codes: &Codes) -> Step<usize> {
        let mut produced = 0usize;
        while produced < run {
            let symbol = usize::from(self.symbol(&codes.main)?);
            if symbol < LITERALS {
                self.put(u8::try_from(symbol).map_err(|_| Halt::Malformed)?)?;
                produced = produced.saturating_add(1);
                continue;
            }
            let element = symbol.saturating_sub(LITERALS);
            let mut length = element % LENGTH_HEADERS;
            if length == LONGEST_LENGTH_HEADER {
                let code = codes.length.as_ref().ok_or(Halt::Malformed)?;
                length = length.saturating_add(usize::from(self.symbol(code)?));
            }
            length = length.saturating_add(SHORTEST_MATCH);
            let offset = self.offset(element / LENGTH_HEADERS, kind, codes)?;
            self.copy_match(offset, length)?;
            produced = produced.saturating_add(length);
        }
        Ok(produced)
    }

    fn offset(&mut self, slot: usize, kind: BlockKind, codes: &Codes) -> Step<usize> {
        let [first, second, third] = self.repeated;
        let offset = match slot {
            0 => first,
            1 => {
                self.repeated = [second, first, third];
                return Ok(second);
            }
            2 => {
                self.repeated = [third, second, first];
                return Ok(third);
            }
            _ => {
                let extra = extra_bits(slot);
                let base = self
                    .position_bases
                    .get(slot)
                    .copied()
                    .ok_or(Halt::Malformed)?
                    .saturating_sub(OFFSET_FORMAT_SHIFT);
                let added = match (kind, codes.aligned.as_ref()) {
                    (BlockKind::Aligned, Some(aligned)) if extra >= ALIGNED_OFFSET_BITS => {
                        let verbatim = self.count(extra.saturating_sub(ALIGNED_OFFSET_BITS))?
                            << ALIGNED_OFFSET_BITS;
                        verbatim.saturating_add(usize::from(self.symbol(aligned)?))
                    }
                    _ => self.count(extra)?,
                };
                let offset = base.saturating_add(added);
                self.repeated = [offset, first, second];
                return Ok(offset);
            }
        };
        Ok(offset)
    }

    fn copy_match(&mut self, offset: usize, length: usize) -> Step<()> {
        if self.window_position.saturating_add(length) > self.window_size {
            return Err(Halt::Malformed);
        }
        let frame_start_total = usize::try_from(self.produced).unwrap_or(usize::MAX);
        let from = if offset > self.window_position {
            let behind_the_start = offset.saturating_sub(self.window_position);
            if offset > frame_start_total || behind_the_start > self.window_size {
                return Err(Halt::Malformed);
            }
            self.window_size
                .checked_sub(offset.saturating_sub(self.window_position))
                .ok_or(Halt::Malformed)?
        } else {
            self.window_position.saturating_sub(offset)
        };
        if self.distance_back_to(from) > self.history {
            return Err(Halt::HistoryOutgrown);
        }
        let mut source = from;
        for _ in 0..length {
            let byte = self
                .window
                .byte(self.held_at(source))
                .ok_or(Halt::Malformed)?;
            self.put(byte)?;
            source = source.saturating_add(1);
            if source == self.window_size {
                source = 0;
            }
        }
        Ok(())
    }

    fn distance_back_to(&self, from: usize) -> usize {
        match self
            .window_position
            .saturating_add(self.window_size)
            .saturating_sub(from)
            .checked_rem(self.window_size)
        {
            Some(0) | None => self.window_size,
            Some(distance) => distance,
        }
    }

    fn held_at(&self, position: usize) -> usize {
        position & self.history.saturating_sub(1)
    }

    fn charge_a_tree(&self, symbols: usize) -> Step<()> {
        self.input
            .cabinet()
            .charge_decoded(symbols.saturating_add(TABLE_ENTRIES))
            .map_err(Halt::Input)
    }

    fn put(&mut self, byte: u8) -> Step<()> {
        self.input
            .cabinet()
            .charge_decoded(1)
            .map_err(Halt::Input)?;
        let held_at = self.held_at(self.window_position);
        let slot = self.window.byte_mut(held_at).ok_or(Halt::Malformed)?;
        *slot = byte;
        self.window_position = self.window_position.saturating_add(1);
        Ok(())
    }

    fn symbol(&mut self, code: &LzxCode) -> Step<u16> {
        self.ensure(LONGEST_CODE_BITS)?;
        let next = self.peek(LONGEST_CODE_BITS);
        let symbol = code.symbol(next).ok_or(Halt::Malformed)?;
        self.remove(symbol.bits);
        Ok(symbol.value)
    }

    fn count(&mut self, bits: u32) -> Step<usize> {
        Ok(usize::try_from(self.bits(bits)?).unwrap_or(usize::MAX))
    }

    fn bits(&mut self, count: u32) -> Step<u32> {
        if count == 0 {
            return Ok(0);
        }
        self.ensure(count)?;
        let value = self.peek(count);
        self.remove(count);
        Ok(value)
    }

    fn peek(&self, count: u32) -> u32 {
        u32::try_from(
            self.bit_buffer
                .checked_shr(BUFFER_BITS.saturating_sub(count))
                .unwrap_or(0),
        )
        .unwrap_or(0)
    }

    fn remove(&mut self, count: u32) {
        if count > self.bits_left.saturating_sub(self.bits_after_the_input) {
            self.input.note_data_taken_past_its_end();
        }
        self.skip(count);
    }

    fn skip(&mut self, count: u32) {
        self.bit_buffer = self.bit_buffer.checked_shl(count).unwrap_or(0);
        self.bits_left = self.bits_left.saturating_sub(count);
        self.bits_after_the_input = self.bits_after_the_input.min(self.bits_left);
    }

    fn ensure(&mut self, count: u32) -> Step<()> {
        while self.bits_left < count {
            let low = self.input.byte()?;
            let high = self.input.byte()?;
            let word = u64::from(u16::from_le_bytes([low, high]));
            self.bit_buffer |= word
                .checked_shl(
                    BUFFER_BITS
                        .saturating_sub(WORD_BITS)
                        .saturating_sub(self.bits_left),
                )
                .unwrap_or(0);
            self.bits_left = self.bits_left.saturating_add(WORD_BITS);
            if self.input.handing_out_bytes_after_its_end() {
                self.bits_after_the_input = self.bits_after_the_input.saturating_add(WORD_BITS);
            }
        }
        Ok(())
    }
}

fn less_by(previous: u8, delta: u16) -> Step<u8> {
    let mut length = i32::from(previous).saturating_sub(i32::from(delta));
    if length < 0 {
        length = length.saturating_add(LENGTH_MODULUS);
    }
    u8::try_from(length.rem_euclid(LENGTH_BYTE_VALUES)).map_err(|_| Halt::Malformed)
}

pub fn lzx_history_bytes(window: LzxWindow, largest_history: u64) -> usize {
    let largest = usize::try_from(largest_history).unwrap_or(usize::MAX);
    if window.bytes() <= largest {
        return window.bytes();
    }
    largest
        .checked_ilog2()
        .and_then(|bits| 1usize.checked_shl(bits))
        .unwrap_or(0)
}

const MAIN_TREE_SLOTS: usize = (MAIN_TREE_SYMBOLS - LITERALS) / LENGTH_HEADERS;
pub const LZX_STARTING_WORK: usize =
    MAIN_TREE_SYMBOLS + LENGTH_TREE_SYMBOLS + 2 * LENGTHS_PAST_THE_TREE + MAIN_TREE_SLOTS;

fn extra_bits(slot: usize) -> u32 {
    u32::try_from(slot.saturating_sub(2) / 2)
        .unwrap_or(LARGEST_EXTRA_BITS)
        .min(LARGEST_EXTRA_BITS)
}

fn position_bases() -> Vec<usize> {
    let mut bases = Vec::with_capacity(MAIN_TREE_SLOTS);
    let mut base = 0usize;
    for slot in 0..MAIN_TREE_SLOTS {
        bases.push(base);
        base = base.saturating_add(1usize << extra_bits(slot));
    }
    bases
}

#[cfg(test)]
mod tests {
    use super::{extra_bits, position_bases};

    #[test]
    fn position_bases_grow_by_each_slots_extra_bits() {
        let bases = position_bases();
        assert_eq!(bases.get(3), Some(&3));
        assert_eq!(bases.get(4), Some(&4));
        assert_eq!(bases.get(6), Some(&8));
        assert_eq!(extra_bits(49), 17);
        assert_eq!(bases.get(36), Some(&262_144));
        assert_eq!(bases.get(56), Some(&2_883_584));
    }
}
