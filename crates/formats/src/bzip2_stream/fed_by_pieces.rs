use debar_matching::{DecodingWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use super::{
    BLOCK_BYTES_PER_LEVEL, BLOCK_MAGIC, BYTES_BEFORE_A_COUNT, Block, BlockReading,
    END_OF_STREAM_MAGIC, FEWEST_GROUPS, FlippedBits, LARGEST_LEVEL, LONGEST_CODE,
    LONGEST_RUN_WEIGHT, MOST_GROUPS, MOST_SELECTORS_KEPT, RUN_A, RUN_B, SHORTEST_CODE,
    SMALLEST_LEVEL, STREAM_MAGIC, SYMBOLS_PER_GROUP, as_count, inverted,
};
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::fed_by_pieces::{Answered, FedByPieces, NotDecoded, Went};

const BYTES_HELD_BESIDE_A_BLOCK: u64 = 32_768;
const MADE_TOGETHER: usize = 4_096;
const FEWEST_ENTRIES: usize = 4_096;
const BITS_KEPT: u32 = 56;
const BITS_READ_BEFORE_NO_CODE_IS_THAT_LONG: u32 = LONGEST_CODE + 1;
const CODE_LENGTHS: usize = 21;
const ORIGINS_PAST_THE_LARGEST_BLOCK: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bzip2Answer {
    GoesOn,
    Ended,
    IsDamaged,
    IsNoBzip2,
    HasEndedBefore,
}

struct BitsHeld {
    bits: u64,
    count: u32,
    piece: Vec<u8>,
    piece_at: usize,
    fed: usize,
}

struct Short;

type Taken<T> = Result<T, Short>;

impl BitsHeld {
    fn refill(&mut self) {
        while self.count <= BITS_KEPT
            && let Some(byte) = self.piece.get(self.piece_at)
        {
            self.bits = (self.bits << 8) | u64::from(*byte);
            self.count = self.count.wrapping_add(8);
            self.piece_at = self.piece_at.wrapping_add(1);
            self.fed = self.fed.wrapping_add(1);
        }
    }

    fn look(&mut self, bits: u32) -> Taken<u32> {
        if self.count < bits {
            self.refill();
        }
        let behind = self.count.checked_sub(bits).ok_or(Short)?;
        let mask = 1u64.wrapping_shl(bits).wrapping_sub(1);
        u32::try_from(self.bits.wrapping_shr(behind) & mask).map_err(|_| Short)
    }

    const fn pass(&mut self, bits: u32) {
        self.count = self.count.saturating_sub(bits);
    }

    fn take(&mut self, bits: u32) -> Taken<u32> {
        let value = self.look(bits)?;
        self.pass(bits);
        Ok(value)
    }

    fn byte(&mut self) -> Taken<u8> {
        self.take(8)
            .and_then(|byte| u8::try_from(byte).map_err(|_| Short))
    }

    fn give_back_whole_bytes(&mut self) {
        let whole = self.count / 8;
        self.bits = self.bits.wrapping_shr(whole.saturating_mul(8));
        self.count %= 8;
        self.fed = self.fed.saturating_sub(usize::try_from(whole).unwrap_or(0));
    }
}

struct Codes {
    shortest: u32,
    ends: [u32; CODE_LENGTHS],
    first_symbols: [u32; CODE_LENGTHS],
    firsts: [u32; CODE_LENGTHS],
    symbols: Vec<u16>,
}

enum Coded {
    Symbol { symbol: u16, bits: u32 },
    NoSuchCode,
}

impl Codes {
    fn of(lengths: &[u8]) -> Self {
        let mut codes = Self {
            shortest: lengths.iter().copied().min().map_or(1, u32::from),
            ends: [0; CODE_LENGTHS],
            first_symbols: [0; CODE_LENGTHS],
            firsts: [0; CODE_LENGTHS],
            symbols: Vec::with_capacity(lengths.len()),
        };
        let mut first = 0u32;
        let tables = codes
            .firsts
            .iter_mut()
            .zip(&mut codes.ends)
            .zip(&mut codes.first_symbols);
        for (length, ((first_code, end), first_symbol)) in (0u8..).zip(tables).skip(1) {
            *first_symbol = u32::try_from(codes.symbols.len()).unwrap_or(u32::MAX);
            let of_this_length = (0u16..)
                .zip(lengths)
                .filter(|(_, given)| **given == length)
                .map(|(symbol, _)| symbol);
            codes.symbols.extend(of_this_length);
            let through = u32::try_from(codes.symbols.len()).unwrap_or(u32::MAX);
            *first_code = first;
            *end = first.saturating_add(through.saturating_sub(*first_symbol));
            first = end.saturating_mul(2);
        }
        codes
    }

    fn look(&self, bits: &mut BitsHeld) -> Taken<Coded> {
        for length in self.shortest..=LONGEST_CODE {
            let code = bits.look(length)?;
            let at = usize::try_from(length).unwrap_or(0);
            if self.ends.get(at).is_some_and(|end| code < *end) {
                let first = self.firsts.get(at).copied().unwrap_or(0);
                let place = self
                    .first_symbols
                    .get(at)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(code.saturating_sub(first));
                let symbol = usize::try_from(place)
                    .ok()
                    .and_then(|place| self.symbols.get(place))
                    .copied()
                    .unwrap_or(RUN_A);
                return Ok(Coded::Symbol {
                    symbol,
                    bits: length,
                });
            }
        }
        bits.look(BITS_READ_BEFORE_NO_CODE_IS_THAT_LONG)?;
        Ok(Coded::NoSuchCode)
    }
}

#[derive(Default)]
struct BlockInHand {
    stored_sum: u32,
    is_randomised: bool,
    origin: u32,
    ranges: u32,
    range: u32,
    used: Vec<u8>,
    groups: u32,
    selectors_left: u32,
    order: Vec<u8>,
    moved: usize,
    selectors: Vec<u8>,
    length: u32,
    lengths: Vec<u8>,
    codes: Vec<Codes>,
    decoded: u32,
    run: u32,
    run_weight: u32,
}

enum Stage {
    StreamMark { at: usize },
    Level,
    FirstOfAMark,
    BlockMark { at: usize },
    EndMark { at: usize },
    BlockSum,
    EndSum,
    IsRandomised,
    Origin,
    Ranges,
    Used,
    GroupCount,
    SelectorCount,
    Selectors,
    FirstLength,
    Lengths,
    Symbols,
    Emitting(Box<Block>),
    SumDiffers { sum: u32 },
    DamagedInsideABlock,
    Ended,
}

enum Paused {
    ForInput,
    ForMemory,
    ToHandOver,
    ForRoom,
    Answering(Bzip2Answer),
}

enum Stopped {
    Paused(Paused),
    ByTheWork(InputError),
}

impl From<Short> for Stopped {
    fn from(Short: Short) -> Self {
        Self::Paused(Paused::ForInput)
    }
}

impl From<InputError> for Stopped {
    fn from(error: InputError) -> Self {
        Self::ByTheWork(error)
    }
}

const fn answering(answer: Bzip2Answer) -> Stopped {
    Stopped::Paused(Paused::Answering(answer))
}

#[derive(Default)]
struct Call {
    room: usize,
    made: usize,
    made_before_this_block: usize,
    bytes_charged: usize,
}

pub struct Bzip2FedByPieces {
    bits: BitsHeld,
    stage: Stage,
    largest_block: u32,
    combined_sum: u32,
    block: BlockInHand,
    vector: Vec<u32>,
    entries_wanted: usize,
    call: Call,
    work: WorkMeter,
    memory: DecoderMemory,
    charged: HistoryCharged,
}

impl Bzip2FedByPieces {
    pub const fn bytes_held_at_first() -> u64 {
        BYTES_HELD_BESIDE_A_BLOCK
    }

    pub fn new(memory: DecoderMemory, work: &WorkMeter) -> Result<Self, NotDecoded> {
        let charged = memory
            .charged(BYTES_HELD_BESIDE_A_BLOCK)
            .map_err(|_| NotDecoded::OutOfMemory)?;
        Ok(Self {
            bits: BitsHeld {
                bits: 0,
                count: 0,
                piece: Vec::new(),
                piece_at: 0,
                fed: 0,
            },
            stage: Stage::StreamMark { at: 0 },
            largest_block: 0,
            combined_sum: 0,
            block: BlockInHand::default(),
            vector: Vec::new(),
            entries_wanted: 0,
            call: Call::default(),
            work: work.clone(),
            memory,
            charged,
        })
    }

    fn charge_what_was_taken(&mut self) -> Result<(), InputError> {
        let bytes = self.bits.fed.saturating_sub(self.call.bytes_charged);
        self.call.bytes_charged = self.call.bytes_charged.max(self.bits.fed);
        self.work
            .charge_decoding_within_the_budget(DecodingWork::TakenByBzip2 {
                bytes: as_count(bytes),
            })
    }

    fn up_to_a_pause(&mut self, output: &mut Vec<u8>) -> Stopped {
        loop {
            match self.next_stage(output) {
                Ok(stage) => self.stage = stage,
                Err(stopped) => return stopped,
            }
        }
    }

    fn next_stage(&mut self, output: &mut Vec<u8>) -> Result<Stage, Stopped> {
        match self.stage {
            Stage::StreamMark { at } => {
                let is_right = STREAM_MAGIC.get(at) == Some(&self.bits.byte()?);
                if !is_right {
                    return Err(answering(Bzip2Answer::IsNoBzip2));
                }
                let next = at.saturating_add(1);
                Ok(if next < STREAM_MAGIC.len() {
                    Stage::StreamMark { at: next }
                } else {
                    Stage::Level
                })
            }
            Stage::Level => {
                let level = self.bits.byte()?;
                if !(SMALLEST_LEVEL..=LARGEST_LEVEL).contains(&level) {
                    return Err(answering(Bzip2Answer::IsNoBzip2));
                }
                self.largest_block =
                    u32::from(level.saturating_sub(b'0')).saturating_mul(BLOCK_BYTES_PER_LEVEL);
                Ok(Stage::FirstOfAMark)
            }
            Stage::FirstOfAMark => match self.bits.byte()? {
                first if first == BLOCK_MAGIC[0] => Ok(Stage::BlockMark { at: 1 }),
                first if first == END_OF_STREAM_MAGIC[0] => Ok(Stage::EndMark { at: 1 }),
                _ => Err(answering(Bzip2Answer::IsDamaged)),
            },
            Stage::BlockMark { at } => {
                let next = self.next_of_a_mark(BLOCK_MAGIC, at)?;
                Ok(next.map_or(Stage::BlockSum, |at| Stage::BlockMark { at }))
            }
            Stage::EndMark { at } => {
                let next = self.next_of_a_mark(END_OF_STREAM_MAGIC, at)?;
                Ok(next.map_or(Stage::EndSum, |at| Stage::EndMark { at }))
            }
            Stage::EndSum => {
                let stored = self.bits.take(32)?;
                self.stage = Stage::Ended;
                Err(answering(if stored == self.combined_sum {
                    Bzip2Answer::Ended
                } else {
                    Bzip2Answer::IsDamaged
                }))
            }
            Stage::Emitting(_) => self.emitted(output),
            Stage::SumDiffers { sum } => {
                let sum = !sum;
                if sum == self.block.stored_sum {
                    return Ok(self.block_closed());
                }
                self.stage = Stage::SumDiffers { sum };
                Err(answering(Bzip2Answer::IsDamaged))
            }
            Stage::DamagedInsideABlock => Err(answering(Bzip2Answer::IsDamaged)),
            Stage::Ended => Err(answering(Bzip2Answer::HasEndedBefore)),
            Stage::BlockSum
            | Stage::IsRandomised
            | Stage::Origin
            | Stage::Ranges
            | Stage::Used
            | Stage::GroupCount
            | Stage::SelectorCount
            | Stage::Selectors
            | Stage::FirstLength
            | Stage::Lengths
            | Stage::Symbols => match self.next_stage_of_a_block()? {
                Some(stage) => Ok(stage),
                None => Ok(Stage::DamagedInsideABlock),
            },
        }
    }

    fn next_of_a_mark(&mut self, mark: [u8; 6], at: usize) -> Result<Option<usize>, Stopped> {
        if mark.get(at) != Some(&self.bits.byte()?) {
            return Err(answering(Bzip2Answer::IsDamaged));
        }
        let next = at.saturating_add(1);
        Ok((next < mark.len()).then_some(next))
    }

    fn next_stage_of_a_block(&mut self) -> Result<Option<Stage>, Stopped> {
        Ok(match self.stage {
            Stage::BlockSum => {
                let stored_sum = self.bits.take(32)?;
                self.work
                    .charge_setup_within_the_budget(SetupWork::Bzip2Block)?;
                self.block = BlockInHand {
                    stored_sum,
                    ..BlockInHand::default()
                };
                self.vector.clear();
                Some(Stage::IsRandomised)
            }
            Stage::IsRandomised => {
                self.block.is_randomised = self.bits.take(1)? == 1;
                Some(Stage::Origin)
            }
            Stage::Origin => {
                self.block.origin = self.bits.take(24)?;
                let most = self
                    .largest_block
                    .saturating_add(ORIGINS_PAST_THE_LARGEST_BLOCK);
                (self.block.origin <= most).then_some(Stage::Ranges)
            }
            Stage::Ranges => {
                self.block.ranges = self.bits.take(16)?;
                Some(Stage::Used)
            }
            Stage::Used => {
                self.used_bytes()?;
                (!self.block.used.is_empty()).then_some(Stage::GroupCount)
            }
            Stage::GroupCount => {
                self.block.groups = self.bits.take(3)?;
                (FEWEST_GROUPS..=MOST_GROUPS)
                    .contains(&self.block.groups)
                    .then_some(Stage::SelectorCount)
            }
            Stage::SelectorCount => {
                let count = self.bits.take(15)?;
                self.block.selectors_left = count;
                let kept = usize::try_from(count).unwrap_or(0).min(MOST_SELECTORS_KEPT);
                self.block.selectors = Vec::with_capacity(kept);
                let groups = u8::try_from(self.block.groups).unwrap_or(0);
                self.block.order = (0..groups).collect();
                (count > 0).then_some(Stage::Selectors)
            }
            Stage::Selectors => self.selectors()?.then_some(Stage::FirstLength),
            Stage::FirstLength => {
                self.block.length = self.bits.take(5)?;
                self.block.lengths.clear();
                Some(Stage::Lengths)
            }
            Stage::Lengths => self.code_lengths()?,
            Stage::Symbols => {
                if self.symbols()? {
                    self.block_to_emit()?
                } else {
                    None
                }
            }
            _ => None,
        })
    }

    fn used_bytes(&mut self) -> Result<(), Stopped> {
        while self.block.range < 16 {
            let range = self.block.range;
            if self.block.ranges & (0x8000 >> range) != 0 {
                let within = self.bits.take(16)?;
                let used = (0..16u32)
                    .filter(|byte| within & (0x8000 >> byte) != 0)
                    .filter_map(|byte| {
                        u8::try_from(range.saturating_mul(16).saturating_add(byte)).ok()
                    });
                self.block.used.extend(used);
            }
            self.block.range = range.saturating_add(1);
        }
        Ok(())
    }

    fn selectors(&mut self) -> Result<bool, Stopped> {
        let block = &mut self.block;
        while block.selectors_left > 0 {
            if self.bits.take(1)? == 1 {
                block.moved = block.moved.saturating_add(1);
                if block.moved >= block.order.len() {
                    return Ok(false);
                }
                continue;
            }
            if let Some(moved) = block.order.get_mut(..=block.moved) {
                moved.rotate_right(1);
            }
            block.moved = 0;
            block.selectors_left = block.selectors_left.saturating_sub(1);
            if block.selectors.len() < MOST_SELECTORS_KEPT {
                block.selectors.extend(block.order.first());
            }
        }
        Ok(true)
    }

    fn code_lengths(&mut self) -> Result<Option<Stage>, Stopped> {
        let block = &mut self.block;
        let alphabet = block.used.len().saturating_add(2);
        while block.lengths.len() < alphabet {
            if !(SHORTEST_CODE..=LONGEST_CODE).contains(&block.length) {
                return Ok(None);
            }
            if self.bits.look(1)? == 0 {
                self.bits.pass(1);
                block
                    .lengths
                    .push(u8::try_from(block.length).unwrap_or(u8::MAX));
            } else if self.bits.take(2)? & 1 == 1 {
                block.length = block.length.saturating_sub(1);
            } else {
                block.length = block.length.saturating_add(1);
            }
        }
        self.work
            .charge_setup_within_the_budget(SetupWork::CanonicalCodeTable {
                lengths: block.lengths.len(),
            })?;
        block.codes.push(Codes::of(&block.lengths));
        let groups = usize::try_from(block.groups).unwrap_or(0);
        if block.codes.len() < groups {
            return Ok(Some(Stage::FirstLength));
        }
        block.order.clone_from(&block.used);
        block.run_weight = 1;
        Ok(Some(Stage::Symbols))
    }

    fn symbols(&mut self) -> Result<bool, Stopped> {
        let block = &mut self.block;
        let largest = usize::try_from(self.largest_block).unwrap_or(0);
        let end_of_block = block.used.len().saturating_add(1);
        loop {
            let group = usize::try_from(block.decoded / SYMBOLS_PER_GROUP).unwrap_or(usize::MAX);
            let Some(codes) = block
                .selectors
                .get(group)
                .and_then(|selector| block.codes.get(usize::from(*selector)))
            else {
                return Ok(false);
            };
            let Coded::Symbol { symbol, bits } = codes.look(&mut self.bits)? else {
                self.bits.pass(BITS_READ_BEFORE_NO_CODE_IS_THAT_LONG);
                return Ok(false);
            };
            if symbol == RUN_A || symbol == RUN_B {
                self.bits.pass(bits);
                block.decoded = block.decoded.saturating_add(1);
                if block.run_weight >= LONGEST_RUN_WEIGHT {
                    return Ok(false);
                }
                let weight = block
                    .run_weight
                    .saturating_mul(u32::from(symbol).saturating_add(1));
                block.run = block.run.saturating_add(weight);
                block.run_weight = block.run_weight.saturating_mul(2);
                continue;
            }
            let run = usize::try_from(block.run).unwrap_or(usize::MAX);
            let with_the_run = self.vector.len().saturating_add(run);
            let symbol = usize::from(symbol);
            let is_the_end = symbol == end_of_block;
            let entries = with_the_run.saturating_add(usize::from(!is_the_end));
            if with_the_run > largest || entries > largest {
                self.bits.pass(bits);
                return Ok(false);
            }
            if entries > self.vector.capacity() {
                self.entries_wanted = entries;
                return Err(Stopped::Paused(Paused::ForMemory));
            }
            self.bits.pass(bits);
            block.decoded = block.decoded.saturating_add(1);
            if run > 0 {
                let byte = block.order.first().copied().unwrap_or(0);
                self.vector.resize(with_the_run, u32::from(byte));
                block.run = 0;
                block.run_weight = 1;
            }
            if is_the_end {
                return Ok(true);
            }
            let Some(moved) = block.order.get_mut(..symbol) else {
                return Ok(false);
            };
            moved.rotate_right(1);
            self.vector
                .extend(moved.first().map(|byte| u32::from(*byte)));
        }
    }

    fn block_to_emit(&mut self) -> Result<Option<Stage>, Stopped> {
        self.work
            .charge_decoding_within_the_budget(DecodingWork::SortedBackByBzip2 {
                bytes: as_count(self.vector.len()),
            })?;
        self.call.made_before_this_block = self.call.made;
        let vector = std::mem::take(&mut self.vector);
        let flipped = self.block.is_randomised.then(FlippedBits::from_the_start);
        Ok(inverted(vector, self.block.origin).map(|vector| {
            Stage::Emitting(Box::new(Block::new(
                vector,
                self.block.origin,
                Some(self.block.stored_sum),
                flipped,
                BlockReading::ByTheReferenceInEgg,
            )))
        }))
    }

    fn emitted(&mut self, output: &mut Vec<u8>) -> Result<Stage, Stopped> {
        let Stage::Emitting(block) = &mut self.stage else {
            return Ok(Stage::DamagedInsideABlock);
        };
        let left = self.call.room.saturating_sub(self.call.made);
        let written_before = output.len();
        let room = left.min(MADE_TOGETHER.saturating_sub(written_before));
        output.resize(written_before.saturating_add(room), 0);
        let written = block.emit(output.get_mut(written_before..).unwrap_or_default());
        output.truncate(written_before.saturating_add(written));
        self.call.made = self.call.made.saturating_add(written);
        self.work
            .charge_decoding_within_the_budget(DecodingWork::HandedOutByBzip2 {
                bytes: as_count(written),
            })?;
        block.take_a_count_that_is_due();
        let is_full = self.call.made >= self.call.room;
        let waits_for_room = block.a_count_was_missing && block.flipped.is_some() && is_full;
        if !block.finished() || waits_for_room {
            return Err(Stopped::Paused(if is_full {
                Paused::ForRoom
            } else {
                Paused::ToHandOver
            }));
        }
        let sum = !block.crc;
        let lacks_a_count = block.a_count_was_missing;
        let is_plain = block.flipped.is_none();
        self.vector = std::mem::take(&mut block.vector);
        if lacks_a_count {
            if is_plain {
                self.call.made = self.call.made_before_this_block;
            }
            return Ok(Stage::DamagedInsideABlock);
        }
        if sum == self.block.stored_sum {
            return Ok(self.block_closed());
        }
        self.stage = Stage::SumDiffers { sum };
        Err(answering(Bzip2Answer::IsDamaged))
    }

    const fn block_closed(&mut self) -> Stage {
        self.combined_sum = self.combined_sum.rotate_left(1) ^ self.block.stored_sum;
        Stage::FirstOfAMark
    }

    fn capacity_wanted(&self) -> usize {
        let largest = usize::try_from(self.largest_block).unwrap_or(0);
        self.entries_wanted
            .max(self.vector.capacity().saturating_mul(2))
            .max(FEWEST_ENTRIES)
            .min(largest)
    }
}

impl Block {
    fn take_a_count_that_is_due(&mut self) {
        let is_due = self.run_left == 0
            && self.repeats == BYTES_BEFORE_A_COUNT
            && (self.fetched < self.length || self.takes_a_byte_past_its_last());
        if !is_due {
            return;
        }
        self.a_count_was_missing |= self.fetched >= self.length;
        let flipped = self.flipped.as_mut().map_or(0, FlippedBits::next_bit);
        let count = self.fetch() ^ flipped;
        self.run_byte = self.previous.unwrap_or(0);
        self.run_left = u32::from(count);
        self.start_the_next_run();
    }
}

impl FedByPieces for Bzip2FedByPieces {
    type Answer = Bzip2Answer;

    fn begin_a_call(&mut self, room: u32, work: &WorkMeter) {
        self.work = work.clone();
        self.bits.piece.clear();
        self.bits.piece_at = 0;
        self.bits.fed = 0;
        self.call = Call {
            room: usize::try_from(room).unwrap_or(usize::MAX),
            ..Call::default()
        };
    }

    fn take_in(&mut self, piece: &[u8]) {
        self.bits.piece.clear();
        self.bits.piece.extend_from_slice(piece);
        self.bits.piece_at = 0;
    }

    fn bytes_to_grow_by(&self) -> u64 {
        if self.entries_wanted <= self.vector.capacity() {
            return 0;
        }
        let more = self
            .capacity_wanted()
            .saturating_sub(self.vector.capacity());
        as_count(more.saturating_mul(size_of::<u32>()))
    }

    fn grow(&mut self) -> Result<(), NotDecoded> {
        let more = self.bytes_to_grow_by();
        let entries = self.capacity_wanted();
        self.memory
            .charged_more(&mut self.charged, more)
            .map_err(|_| NotDecoded::OutOfMemory)?;
        self.entries_wanted = 0;
        self.vector
            .try_reserve_exact(entries.saturating_sub(self.vector.len()))
            .map_err(|_| NotDecoded::OutOfMemory)
    }

    fn go_on(
        &mut self,
        follows: u32,
        output: &mut Vec<u8>,
    ) -> Result<Went<Bzip2Answer>, NotDecoded> {
        let stopped = self.up_to_a_pause(output);
        self.charge_what_was_taken()?;
        let paused = match stopped {
            Stopped::Paused(paused) => paused,
            Stopped::ByTheWork(error) => return Err(NotDecoded::Input(error)),
        };
        let answer = match paused {
            Paused::ForInput if follows > 0 => return Ok(Went::WantsInput),
            Paused::ForMemory | Paused::ToHandOver => return Ok(Went::HandsOver),
            Paused::ForInput | Paused::ForRoom => Bzip2Answer::GoesOn,
            Paused::Answering(answer) => answer,
        };
        if !matches!(paused, Paused::ForInput) {
            self.bits.give_back_whole_bytes();
        }
        Ok(Went::Answers(Answered {
            answer,
            used: u32::try_from(self.bits.fed).unwrap_or(u32::MAX),
            made: u32::try_from(self.call.made).unwrap_or(u32::MAX),
        }))
    }
}
