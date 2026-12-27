mod codes_by_place;
mod fed_by_pieces;
mod randomised_blocks;
mod symbol_words;

use std::sync::LazyLock;

use debar_matching::{ByteWork, DecodingWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::bzip2_stream::codes_by_place::CodesByPlace;
pub use crate::bzip2_stream::fed_by_pieces::{Bzip2Answer, Bzip2FedByPieces};
use crate::bzip2_stream::randomised_blocks::FlippedBits;
use crate::bzip2_stream::symbol_words::{NotFollowed, SymbolWords, SymbolsFollowed};
use crate::compressed_bits::HighBitsFirst;
use crate::decoding::{Decoding, Filled};
use crate::object::Object;
use crate::prefix_codes::{Decoded, PrefixCode};

pub const STREAM_MAGIC: [u8; 3] = *b"BZh";
const SMALLEST_LEVEL: u8 = b'1';
const LARGEST_LEVEL: u8 = b'9';
const BLOCK_BYTES_PER_LEVEL: u32 = 100_000;
const BLOCK_MAGIC: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
const END_OF_STREAM_MAGIC: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
const ALZ_BLOCK_MAGIC: [u8; 4] = *b"DLZ\x01";
const ALZ_END_OF_STREAM_MAGIC: [u8; 4] = *b"DLZ\x02";
const BLOCK_BYTE: u8 = BLOCK_MAGIC[0];
const END_OF_STREAM_BYTE: u8 = END_OF_STREAM_MAGIC[0];
const LARGEST_BLOCK: u32 = 900_000;
const FEWEST_GROUPS: u32 = 2;
const MOST_GROUPS: u32 = 6;
const MOST_SELECTORS_KEPT: usize = 18_002;
const SYMBOLS_PER_GROUP: u32 = 50;
const SHORTEST_CODE: u32 = 1;
const LONGEST_CODE: u32 = 20;
const RUN_A: u16 = 0;
const RUN_B: u16 = 1;
const LONGEST_RUN_WEIGHT: u32 = 2 * 1024 * 1024;
const BYTES_BEFORE_A_COUNT: u32 = 4;
const CRC_POLYNOMIAL: u32 = 0x04c1_1db7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockHeads {
    Bzip2 { randomised: RandomisedBlocks },
    Alz,
    OneByte,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RandomisedBlocks {
    Refused,
    Decoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockReading {
    OfTheFormat,
    ByTheReferenceInEgg,
    ByTheReferenceInAlz,
}

enum CodesOfABlock {
    Canonical(Vec<PrefixCode>),
    ByPlace(Vec<CodesByPlace>),
}

impl CodesOfABlock {
    const fn none_yet(reading: BlockReading) -> Self {
        match reading {
            BlockReading::OfTheFormat | BlockReading::ByTheReferenceInEgg => {
                Self::Canonical(Vec::new())
            }
            BlockReading::ByTheReferenceInAlz => Self::ByPlace(Vec::new()),
        }
    }

    fn take_in(&mut self, lengths: &[u8], work: &WorkMeter) -> Result<Read<()>, InputError> {
        match self {
            Self::Canonical(codes) => codes.push(PrefixCode::canonical(lengths, work)?),
            Self::ByPlace(codes) => match CodesByPlace::of(lengths, work)? {
                Some(code) => codes.push(code),
                None => return Ok(Read::Invalid),
            },
        }
        Ok(Read::Value(()))
    }
}

trait SymbolCode {
    fn decode(
        &self,
        next_bit: impl FnMut() -> Result<Option<bool>, InputError>,
    ) -> Result<Decoded, InputError>;
}

impl SymbolCode for PrefixCode {
    fn decode(
        &self,
        next_bit: impl FnMut() -> Result<Option<bool>, InputError>,
    ) -> Result<Decoded, InputError> {
        self.decode(next_bit)
    }
}

impl SymbolCode for CodesByPlace {
    fn decode(
        &self,
        next_bit: impl FnMut() -> Result<Option<bool>, InputError>,
    ) -> Result<Decoded, InputError> {
        self.decode(next_bit)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockRead {
    pub starts_at_bit: u64,
    pub ends_at_bit: u64,
    pub words_reach: u64,
    pub states_more_selectors_than_fit: bool,
    randomised: bool,
}

pub struct Bzip2<'o> {
    heads: BlockHeads,
    reading: BlockReading,
    last_block: BlockRead,
    bits: HighBitsFirst<'o>,
    largest_block: u32,
    combined_crc: u32,
    state: State,
    bytes_charged: u64,
    work: WorkMeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    BlockDecoded,
    StreamEnded,
    Failed,
    InputEnded,
}

impl Event {
    const fn decoding(self) -> Decoding {
        match self {
            Self::BlockDecoded => Decoding::Going,
            Self::StreamEnded => Decoding::Ended,
            Self::InputEnded => Decoding::CutShort,
            Self::Failed => Decoding::Failed,
        }
    }
}

enum State {
    StreamHeader,
    BlockHeader,
    Emitting(Box<Block>),
    Ended(Event),
}

struct Block {
    vector: Vec<u32>,
    at: u32,
    fetched: u32,
    length: u32,
    previous: Option<u8>,
    repeats: u32,
    run_byte: u8,
    run_left: u32,
    crc: u32,
    stored_crc: Option<u32>,
    flipped: Option<FlippedBits>,
    reading: BlockReading,
    a_count_was_missing: bool,
}

enum Read<T> {
    Value(T),
    Invalid,
}

impl<'o> Bzip2<'o> {
    pub fn new(compressed: Object<'o>) -> Self {
        Self {
            heads: BlockHeads::Bzip2 {
                randomised: RandomisedBlocks::Decoded,
            },
            reading: BlockReading::OfTheFormat,
            last_block: BlockRead::default(),
            work: compressed.work(),
            bits: HighBitsFirst::new(compressed),
            largest_block: 0,
            combined_crc: 0,
            state: State::StreamHeader,
            bytes_charged: 0,
        }
    }

    pub fn as_the_reference_reads_egg(compressed: Object<'o>) -> Self {
        Self {
            reading: BlockReading::ByTheReferenceInEgg,
            ..Self::new(compressed)
        }
    }

    pub fn as_the_reference_reads_alz(compressed: Object<'o>) -> Self {
        Self {
            heads: BlockHeads::Bzip2 {
                randomised: RandomisedBlocks::Refused,
            },
            reading: BlockReading::ByTheReferenceInAlz,
            ..Self::new(compressed)
        }
    }

    pub fn of_alz_blocks(compressed: Object<'o>) -> Self {
        Self {
            heads: BlockHeads::Alz,
            largest_block: LARGEST_BLOCK,
            state: State::BlockHeader,
            ..Self::new(compressed)
        }
    }

    pub fn of_an_installer(compressed: Object<'o>) -> Self {
        Self {
            heads: BlockHeads::OneByte,
            reading: BlockReading::ByTheReferenceInEgg,
            ..Self::of_alz_blocks(compressed)
        }
    }

    pub const fn last_block(&self) -> BlockRead {
        self.last_block
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let mut written = 0usize;
        loop {
            if let State::Ended(event) = self.state {
                return Ok(Filled {
                    written,
                    decoding: event.decoding(),
                });
            }
            if !self.is_emitting() {
                self.next_event()?;
                continue;
            }
            let rest = into.get_mut(written..).unwrap_or_default();
            let written_before = written;
            written = written.saturating_add(self.emit(rest));
            if !self.block_emitted() {
                return Ok(Filled {
                    written,
                    decoding: Decoding::Going,
                });
            }
            if self.the_reference_loses_what_it_just_wrote() {
                written = written_before;
            }
            self.close_block();
        }
    }

    pub fn next_event(&mut self) -> Result<Event, InputError> {
        loop {
            let state = std::mem::replace(&mut self.state, State::Ended(Event::Failed));
            self.state = match state {
                State::Ended(event) => {
                    self.state = State::Ended(event);
                    return Ok(event);
                }
                State::Emitting(block) => {
                    self.state = State::Emitting(block);
                    return Ok(Event::BlockDecoded);
                }
                State::StreamHeader => self.stream_header()?,
                State::BlockHeader => self.block_header()?,
            };
        }
    }

    pub const fn is_emitting(&self) -> bool {
        matches!(self.state, State::Emitting(_))
    }

    pub fn emit(&mut self, into: &mut [u8]) -> usize {
        let State::Emitting(block) = &mut self.state else {
            return 0;
        };
        let written = block.emit(into);
        self.work.charge_decoding(DecodingWork::HandedOutByBzip2 {
            bytes: as_count(written),
        });
        written
    }

    const fn the_reference_loses_what_it_just_wrote(&self) -> bool {
        match &self.state {
            State::Emitting(block) => {
                block.a_count_was_missing
                    && block.flipped.is_none()
                    && !matches!(self.heads, BlockHeads::OneByte)
            }
            State::StreamHeader | State::BlockHeader | State::Ended(_) => false,
        }
    }

    pub const fn a_count_was_missing(&self) -> bool {
        match &self.state {
            State::Emitting(block) => block.a_count_was_missing,
            State::StreamHeader | State::BlockHeader | State::Ended(_) => false,
        }
    }

    pub fn block_emitted(&self) -> bool {
        match &self.state {
            State::Emitting(block) => block.finished(),
            State::StreamHeader | State::BlockHeader | State::Ended(_) => false,
        }
    }

    pub fn close_block(&mut self) -> bool {
        let State::Emitting(block) = &self.state else {
            return false;
        };
        if !block.crc_holds() {
            self.state = State::Ended(Event::Failed);
            return false;
        }
        if let Some(stored) = block.stored_crc {
            self.combined_crc = self.combined_crc.rotate_left(1) ^ stored;
        }
        self.state = State::BlockHeader;
        true
    }

    pub fn bytes_held(&self) -> u64 {
        let entries = match &self.state {
            State::Emitting(block) => block.vector.capacity(),
            State::StreamHeader | State::BlockHeader | State::Ended(_) => 0,
        };
        let sorted = entries.saturating_mul(std::mem::size_of::<u32>());
        as_count(sorted).saturating_add(self.bits.bytes_held())
    }

    pub fn bytes_taken(&self) -> u64 {
        self.bits.bytes_taken()
    }

    pub fn starts_another_stream(&mut self) -> Result<bool, InputError> {
        self.charge_what_was_taken()?;
        let ended_at = self.bits.bytes_taken();
        let another_starts = self.bits.more_than_zeros_follow_the_byte_begun()?;
        self.bytes_charged = self.bits.bytes_taken();
        let zeros = self.bytes_charged.saturating_sub(ended_at);
        self.work
            .charge_bytes_within_the_budget(ByteWork::Searched, zeros)?;
        if !another_starts {
            return Ok(false);
        }
        self.combined_crc = 0;
        self.state = State::StreamHeader;
        Ok(true)
    }

    fn charge_what_was_taken(&mut self) -> Result<(), InputError> {
        let taken = self.bits.bytes_taken();
        let bytes = taken.saturating_sub(self.bytes_charged);
        if bytes == 0 {
            return Ok(());
        }
        self.bytes_charged = taken;
        self.work
            .charge_decoding_within_the_budget(DecodingWork::TakenByBzip2 { bytes })
    }

    fn stream_header(&mut self) -> Result<State, InputError> {
        for wanted in STREAM_MAGIC {
            match self.byte()? {
                None => return Ok(State::Ended(Event::InputEnded)),
                Some(byte) if byte != wanted => return Ok(State::Ended(Event::Failed)),
                Some(_) => {}
            }
        }
        let Some(level) = self.byte()? else {
            return Ok(State::Ended(Event::InputEnded));
        };
        if !(SMALLEST_LEVEL..=LARGEST_LEVEL).contains(&level) {
            return Ok(State::Ended(Event::Failed));
        }
        self.largest_block =
            u32::from(level.saturating_sub(b'0')).saturating_mul(BLOCK_BYTES_PER_LEVEL);
        Ok(State::BlockHeader)
    }

    fn byte(&mut self) -> Result<Option<u8>, InputError> {
        Ok(self.bits.bits(8)?.and_then(|byte| u8::try_from(byte).ok()))
    }

    fn block_header(&mut self) -> Result<State, InputError> {
        self.last_block = BlockRead {
            starts_at_bit: self.bits.bits_taken(),
            ..BlockRead::default()
        };
        match self.heads {
            BlockHeads::Bzip2 { .. } => self.bzip2_block_header(),
            BlockHeads::Alz => self.alz_block_header(),
            BlockHeads::OneByte => match self.byte()? {
                Some(BLOCK_BYTE) => self.emitting(),
                Some(END_OF_STREAM_BYTE) => Ok(State::Ended(Event::StreamEnded)),
                Some(_) => Ok(State::Ended(Event::Failed)),
                None => Ok(State::Ended(Event::InputEnded)),
            },
        }
    }

    fn alz_block_header(&mut self) -> Result<State, InputError> {
        let mut magic = [0u8; ALZ_BLOCK_MAGIC.len()];
        for into in &mut magic {
            match self.byte()? {
                None => return Ok(State::Ended(Event::InputEnded)),
                Some(byte) => *into = byte,
            }
        }
        if magic == ALZ_END_OF_STREAM_MAGIC {
            return Ok(State::Ended(Event::StreamEnded));
        }
        if magic != ALZ_BLOCK_MAGIC {
            return Ok(State::Ended(Event::Failed));
        }
        self.emitting()
    }

    fn bzip2_block_header(&mut self) -> Result<State, InputError> {
        let Some(first) = self.byte()? else {
            return Ok(State::Ended(Event::InputEnded));
        };
        let magic = if first == END_OF_STREAM_MAGIC[0] {
            END_OF_STREAM_MAGIC
        } else if first == BLOCK_MAGIC[0] {
            BLOCK_MAGIC
        } else {
            return Ok(State::Ended(Event::Failed));
        };
        for wanted in magic.iter().skip(1) {
            match self.byte()? {
                None => return Ok(State::Ended(Event::InputEnded)),
                Some(byte) if byte != *wanted => return Ok(State::Ended(Event::Failed)),
                Some(_) => {}
            }
        }
        if magic == END_OF_STREAM_MAGIC {
            let ended = match self.bits.bits(32)? {
                None => Event::InputEnded,
                Some(stored) if stored == self.combined_crc => Event::StreamEnded,
                Some(_) => Event::Failed,
            };
            return Ok(State::Ended(ended));
        }
        self.emitting()
    }

    fn emitting(&mut self) -> Result<State, InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::Bzip2Block)?;
        Ok(match self.block()? {
            Some(Read::Value(block)) => State::Emitting(Box::new(block)),
            Some(Read::Invalid) => State::Ended(Event::Failed),
            None => State::Ended(Event::InputEnded),
        })
    }

    fn block(&mut self) -> Result<Option<Read<Block>>, InputError> {
        let stored_crc = match self.heads {
            BlockHeads::Alz | BlockHeads::OneByte => None,
            BlockHeads::Bzip2 { randomised } => {
                let Some(stored_crc) = self.bits.bits(32)? else {
                    return Ok(None);
                };
                let Some(is_randomised) = self.bits.bit()? else {
                    return Ok(None);
                };
                if is_randomised && randomised == RandomisedBlocks::Refused {
                    return Ok(Some(Read::Invalid));
                }
                self.last_block.randomised = is_randomised;
                Some(stored_crc)
            }
        };
        let Some(origin) = self.bits.bits(24)? else {
            return Ok(None);
        };
        let Some(used) = self.used_bytes()? else {
            return Ok(None);
        };
        if used.is_empty() {
            return Ok(Some(Read::Invalid));
        }
        let alphabet = used.len().saturating_add(2);
        let Some(groups) = self.bits.bits(3)? else {
            return Ok(None);
        };
        if !(FEWEST_GROUPS..=MOST_GROUPS).contains(&groups) {
            return Ok(Some(Read::Invalid));
        }
        let selectors = self.selectors(groups)?;
        let selectors = match selectors {
            Some(Read::Value(selectors)) => selectors,
            Some(Read::Invalid) => return Ok(Some(Read::Invalid)),
            None => return Ok(None),
        };
        let mut codes = CodesOfABlock::none_yet(self.reading);
        for _ in 0..groups {
            let lengths = self.code_lengths(alphabet)?;
            match lengths {
                Some(Read::Value(lengths)) => {
                    if let Read::Invalid = codes.take_in(&lengths, &self.work)? {
                        return Ok(Some(Read::Invalid));
                    }
                }
                Some(Read::Invalid) => return Ok(Some(Read::Invalid)),
                None => return Ok(None),
            }
        }
        let vector = match self.symbols_by(&used, &selectors, &codes)? {
            Some(Read::Value(vector)) => vector,
            Some(Read::Invalid) => return Ok(Some(Read::Invalid)),
            None => return Ok(None),
        };
        self.work
            .charge_decoding_within_the_budget(DecodingWork::SortedBackByBzip2 {
                bytes: as_count(vector.len()),
            })?;
        self.last_block.ends_at_bit = self.bits.bits_taken();
        let flipped = self.last_block.randomised.then(FlippedBits::from_the_start);
        Ok(Some(inverted(vector, origin).map_or(
            Read::Invalid,
            |vector| {
                Read::Value(Block::new(
                    vector,
                    origin,
                    stored_crc,
                    flipped,
                    self.reading,
                ))
            },
        )))
    }

    fn used_bytes(&mut self) -> Result<Option<Vec<u8>>, InputError> {
        let Some(ranges) = self.bits.bits(16)? else {
            return Ok(None);
        };
        let mut used = Vec::new();
        for range in 0..16u32 {
            if ranges & (0x8000 >> range) == 0 {
                continue;
            }
            let Some(within) = self.bits.bits(16)? else {
                return Ok(None);
            };
            for byte in 0..16u32 {
                if within & (0x8000 >> byte) != 0 {
                    used.push(u8::try_from(range.wrapping_mul(16).wrapping_add(byte)).unwrap_or(0));
                }
            }
        }
        Ok(Some(used))
    }

    fn selectors(&mut self, groups: u32) -> Result<Option<Read<Vec<u8>>>, InputError> {
        let Some(count) = self.bits.bits(15)? else {
            return Ok(None);
        };
        if count < 1 {
            return Ok(Some(Read::Invalid));
        }
        self.last_block.states_more_selectors_than_fit =
            usize::try_from(count).unwrap_or(usize::MAX) > MOST_SELECTORS_KEPT;
        let mut order: Vec<u8> = (0..groups)
            .map(|group| u8::try_from(group).unwrap_or(0))
            .collect();
        let mut selectors = Vec::new();
        for _ in 0..count {
            self.charge_what_was_taken()?;
            let mut moved = 0u32;
            loop {
                match self.bits.bit()? {
                    None => return Ok(None),
                    Some(false) => break,
                    Some(true) => {
                        moved = moved.saturating_add(1);
                        if moved >= groups {
                            return Ok(Some(Read::Invalid));
                        }
                    }
                }
            }
            if selectors.len() >= MOST_SELECTORS_KEPT {
                continue;
            }
            let at = usize::try_from(moved).unwrap_or(0);
            if at < order.len() {
                let group = order.remove(at);
                order.insert(0, group);
                selectors.push(group);
            }
        }
        Ok(Some(Read::Value(selectors)))
    }

    fn code_lengths(&mut self, alphabet: usize) -> Result<Option<Read<Vec<u8>>>, InputError> {
        let Some(mut current) = self.bits.bits(5)? else {
            return Ok(None);
        };
        let mut lengths = Vec::with_capacity(alphabet);
        for _ in 0..alphabet {
            loop {
                self.charge_what_was_taken()?;
                if !(SHORTEST_CODE..=LONGEST_CODE).contains(&current) {
                    return Ok(Some(Read::Invalid));
                }
                match self.bits.bit()? {
                    None => return Ok(None),
                    Some(false) => break,
                    Some(true) => match self.bits.bit()? {
                        None => return Ok(None),
                        Some(false) => current = current.saturating_add(1),
                        Some(true) => current = current.saturating_sub(1),
                    },
                }
            }
            lengths.push(u8::try_from(current).unwrap_or(0));
        }
        Ok(Some(Read::Value(lengths)))
    }

    fn symbols_by(
        &mut self,
        used: &[u8],
        selectors: &[u8],
        codes: &CodesOfABlock,
    ) -> Result<Option<Read<Vec<u32>>>, InputError> {
        match codes {
            CodesOfABlock::Canonical(codes) => self.symbols(used, selectors, codes, NotFollowed),
            CodesOfABlock::ByPlace(codes) => {
                let words = SymbolWords::starting_at(self.bits.bits_taken());
                self.symbols(used, selectors, codes, words)
            }
        }
    }

    fn symbols(
        &mut self,
        used: &[u8],
        selectors: &[u8],
        codes: &[impl SymbolCode],
        mut followed: impl SymbolsFollowed,
    ) -> Result<Option<Read<Vec<u32>>>, InputError> {
        let end_of_block = u16::try_from(used.len().saturating_add(1)).unwrap_or(u16::MAX);
        let largest = usize::try_from(self.largest_block).unwrap_or(0);
        let mut order = used.to_vec();
        let mut vector: Vec<u32> = Vec::new();
        let mut decoded = 0u32;
        let mut run = 0u32;
        let mut run_weight = 1u32;
        loop {
            if decoded.is_multiple_of(SYMBOLS_PER_GROUP) {
                self.charge_what_was_taken()?;
            }
            let group = usize::try_from(decoded / SYMBOLS_PER_GROUP).unwrap_or(usize::MAX);
            let Some(code) = selectors
                .get(group)
                .and_then(|selector| codes.get(usize::from(*selector)))
            else {
                return Ok(Some(Read::Invalid));
            };
            decoded = decoded.saturating_add(1);
            let symbol = match code.decode(|| self.bits.bit())? {
                Decoded::Symbol(symbol) => symbol,
                Decoded::InputEnded => return Ok(None),
                Decoded::NoSuchCode => return Ok(Some(Read::Invalid)),
            };
            followed.behind_a_symbol(&self.bits);
            if symbol == RUN_A || symbol == RUN_B {
                if run_weight >= LONGEST_RUN_WEIGHT {
                    return Ok(Some(Read::Invalid));
                }
                let weight = if symbol == RUN_A { 1 } else { 2 };
                run = run.saturating_add(run_weight.saturating_mul(weight));
                run_weight = run_weight.saturating_mul(2);
                continue;
            }
            if run > 0 {
                let byte = order.first().copied().unwrap_or(0);
                let run_length = usize::try_from(run).unwrap_or(usize::MAX);
                if vector.len().saturating_add(run_length) > largest {
                    return Ok(Some(Read::Invalid));
                }
                vector.resize(vector.len().saturating_add(run_length), u32::from(byte));
                run = 0;
                run_weight = 1;
            }
            if symbol == end_of_block {
                self.charge_what_was_taken()?;
                self.last_block.words_reach = followed.words_reach();
                return Ok(Some(Read::Value(vector)));
            }
            if vector.len() >= largest {
                return Ok(Some(Read::Invalid));
            }
            let at = usize::from(symbol.saturating_sub(1));
            if at >= order.len() {
                return Ok(Some(Read::Invalid));
            }
            let byte = order.remove(at);
            order.insert(0, byte);
            vector.push(u32::from(byte));
        }
    }
}

fn inverted(mut vector: Vec<u32>, origin: u32) -> Option<Vec<u32>> {
    let length = u32::try_from(vector.len()).ok()?;
    if origin >= length {
        return None;
    }
    let mut starts = [0u32; 256];
    for entry in &vector {
        let byte = usize::try_from(*entry & 0xff).unwrap_or(0);
        if let Some(count) = starts.get_mut(byte) {
            *count = count.saturating_add(1);
        }
    }
    let mut total = 0u32;
    for start in &mut starts {
        let count = *start;
        *start = total;
        total = total.saturating_add(count);
    }
    for index in 0..length {
        let at = usize::try_from(index).unwrap_or(0);
        let byte = usize::try_from(vector.get(at).copied().unwrap_or(0) & 0xff).unwrap_or(0);
        let Some(start) = starts.get_mut(byte) else {
            continue;
        };
        let target = usize::try_from(*start).unwrap_or(0);
        *start = start.saturating_add(1);
        if let Some(slot) = vector.get_mut(target) {
            *slot |= index << 8;
        }
    }
    Some(vector)
}

impl Block {
    fn new(
        vector: Vec<u32>,
        origin: u32,
        stored_crc: Option<u32>,
        flipped: Option<FlippedBits>,
        reading: BlockReading,
    ) -> Self {
        let length = u32::try_from(vector.len()).unwrap_or(0);
        let at = vector
            .get(usize::try_from(origin).unwrap_or(0))
            .map_or(0, |entry| entry >> 8);
        Self {
            vector,
            at,
            fetched: 0,
            length,
            previous: None,
            repeats: 0,
            run_byte: 0,
            run_left: 0,
            crc: u32::MAX,
            stored_crc,
            flipped,
            reading,
            a_count_was_missing: false,
        }
    }

    fn crc_holds(&self) -> bool {
        let may_lack_a_count = match self.reading {
            BlockReading::ByTheReferenceInAlz => true,
            BlockReading::OfTheFormat | BlockReading::ByTheReferenceInEgg => false,
        };
        (may_lack_a_count || !self.lacks_a_count())
            && !self.a_count_was_missing
            && self.stored_crc.is_none_or(|stored| !self.crc == stored)
    }

    const fn lacks_a_count(&self) -> bool {
        self.fetched >= self.length && self.repeats == BYTES_BEFORE_A_COUNT
    }

    fn takes_a_byte_past_its_last(&self) -> bool {
        self.reading == BlockReading::ByTheReferenceInEgg && self.lacks_a_count()
    }

    fn finished(&self) -> bool {
        self.run_left == 0 && self.fetched >= self.length && !self.takes_a_byte_past_its_last()
    }

    fn fetch(&mut self) -> u8 {
        let entry = self
            .vector
            .get(usize::try_from(self.at).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        self.at = entry >> 8;
        self.fetched = self.fetched.saturating_add(1);
        u8::try_from(entry & 0xff).unwrap_or(0)
    }

    const fn start_the_next_run(&mut self) {
        match self.reading {
            BlockReading::ByTheReferenceInAlz if self.run_left == 0 => {
                self.repeats = 1;
            }
            BlockReading::OfTheFormat
            | BlockReading::ByTheReferenceInEgg
            | BlockReading::ByTheReferenceInAlz => {
                self.repeats = 0;
                self.previous = None;
            }
        }
    }

    fn emit(&mut self, into: &mut [u8]) -> usize {
        let Some(mut flipped) = self.flipped.take() else {
            return self.emit_each(into, |byte| byte);
        };
        let written = self.emit_each(into, |byte| byte ^ flipped.next_bit());
        self.flipped = Some(flipped);
        written
    }

    fn emit_each(&mut self, into: &mut [u8], mut as_written: impl FnMut(u8) -> u8) -> usize {
        let mut written = 0usize;
        while let Some(slot) = into.get_mut(written) {
            if self.run_left > 0 {
                self.run_left = self.run_left.saturating_sub(1);
                *slot = self.run_byte;
                self.crc = crc_step(self.crc, self.run_byte);
                written = written.saturating_add(1);
                continue;
            }
            if self.fetched >= self.length {
                if !self.takes_a_byte_past_its_last() {
                    break;
                }
                self.a_count_was_missing = true;
            }
            let byte = as_written(self.fetch());
            if self.repeats == BYTES_BEFORE_A_COUNT {
                self.run_byte = self.previous.unwrap_or(0);
                self.run_left = u32::from(byte);
                self.start_the_next_run();
                continue;
            }
            if self.previous == Some(byte) {
                self.repeats = self.repeats.saturating_add(1);
            } else {
                self.previous = Some(byte);
                self.repeats = 1;
            }
            *slot = byte;
            self.crc = crc_step(self.crc, byte);
            written = written.saturating_add(1);
        }
        written
    }
}

fn as_count(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

static CRC_TABLE: LazyLock<[u32; 256]> = LazyLock::new(|| {
    std::array::from_fn(|index| {
        let byte = u32::try_from(index).unwrap_or(0);
        (0..8).fold(byte << 24, |crc, _| {
            if crc & 0x8000_0000 == 0 {
                crc << 1
            } else {
                (crc << 1) ^ CRC_POLYNOMIAL
            }
        })
    })
});

fn crc_step(crc: u32, byte: u8) -> u32 {
    let index = usize::from(u8::try_from(crc >> 24).unwrap_or(0) ^ byte);
    (crc << 8) ^ CRC_TABLE.get(index).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    const ONE_BYTE_USED: &str = "10000000000000001000000000000000";
    const TWO_GROUPS: &str = "010";

    fn whole_bytes_of(bits: &str) -> Vec<u8> {
        let (bytes, _) = bits.as_bytes().as_chunks::<8>();
        bytes
            .iter()
            .map(|byte| byte.iter().fold(0, |held, bit| held << 1 | (bit & 1)))
            .collect()
    }

    const ONE_SELECTOR: &str = "0000000000000010";
    const THREE_CODES_OF_TWO_BITS: &str = "00010000";
    const ONE_ZERO: &str = "00";
    const TWO_ZEROS: &str = "01";
    const END_OF_BLOCK: &str = "10";

    fn block_of_an_installer(run: &[&str]) -> String {
        let origin = "0".repeat(24);
        let run = run.concat();
        format!(
            "{BLOCK_BYTE:08b}{origin}{ONE_BYTE_USED}{TWO_GROUPS}{ONE_SELECTOR}\
             {THREE_CODES_OF_TWO_BITS}{THREE_CODES_OF_TWO_BITS}{run}{END_OF_BLOCK}"
        )
    }

    fn read_from_an_installer(bits: &str) -> (Vec<u8>, Decoding) {
        let padded = format!("{bits}0000000");
        let stream = Object::held(whole_bytes_of(&padded), WorkMeter::unlimited());
        let mut blocks = Bzip2::of_an_installer(stream);
        let mut output = vec![0xff; 64];
        let filled = blocks.fill(&mut output).unwrap();
        output.truncate(filled.written);
        (output, filled.decoding)
    }

    #[test]
    fn blocks_of_an_installer_start_with_one_byte_and_carry_no_checksum() {
        let three = block_of_an_installer(&[ONE_ZERO, ONE_ZERO]);
        let two = block_of_an_installer(&[TWO_ZEROS]);
        let end = format!("{END_OF_STREAM_BYTE:08b}");
        assert_eq!(
            read_from_an_installer(&format!("{three}{two}{end}")),
            (vec![0; 5], Decoding::Ended)
        );
        assert_eq!(
            read_from_an_installer(&format!("{three}{}", "0".repeat(8))),
            (vec![0; 3], Decoding::Failed)
        );
        assert_eq!(
            read_from_an_installer(&format!("{three}{two}")),
            (vec![0; 5], Decoding::CutShort)
        );
    }

    #[test]
    fn a_block_of_an_installer_whose_last_run_lacks_its_count_gives_what_it_holds() {
        let four = block_of_an_installer(&[TWO_ZEROS, ONE_ZERO]);
        assert_eq!(
            read_from_an_installer(&four),
            (vec![0; 4], Decoding::Failed)
        );
    }

    fn units_until(event: Event, after_the_groups: &str) -> u64 {
        let check_and_origin = "0".repeat(32 + 1 + 24);
        let bits = format!("{check_and_origin}{ONE_BYTE_USED}{TWO_GROUPS}{after_the_groups}");
        let mut stream: Vec<u8> =
            [STREAM_MAGIC.as_slice(), &[LARGEST_LEVEL], &BLOCK_MAGIC].concat();
        stream.extend(whole_bytes_of(&bits));
        let work = WorkMeter::unlimited();
        let mut blocks = Bzip2::new(Object::held(stream, work.clone()));
        assert_eq!(blocks.next_event().unwrap(), event);
        work.spent()
    }

    #[test]
    fn selectors_and_code_lengths_are_paid_for_as_they_are_read() {
        const BITS: usize = 32_000;
        let none = units_until(Event::InputEnded, "");
        let selectors = units_until(Event::InputEnded, &format!("{:1>15}{:0>BITS$}", "", ""));
        let one_selector = "0000000000000010";
        let lengths = units_until(
            Event::InputEnded,
            &format!("{one_selector}00101{}", "1011".repeat(BITS / 4)),
        );
        for paid in [selectors, lengths] {
            assert!(
                paid >= none + u64::try_from(BITS).unwrap(),
                "{paid} after {none}"
            );
        }
    }

    #[test]
    fn the_bytes_of_a_run_are_paid_for_before_they_are_sorted() {
        let one_selector = "0000000000000010";
        let three_codes_of_two_bits = "00010000".repeat(2);
        let run_of_17_digits = "00".repeat(17);
        let units = units_until(
            Event::BlockDecoded,
            &format!("{one_selector}{three_codes_of_two_bits}{run_of_17_digits}10000000"),
        );
        let price = WorkMeter::unlimited();
        price.charge_decoding(DecodingWork::SortedBackByBzip2 {
            bytes: (1 << 17) - 1,
        });
        assert!(units >= price.spent(), "{units}");
    }
}
