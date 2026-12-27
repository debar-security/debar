mod going_on_after_damage;
mod history;
mod lookup_table;

use std::sync::LazyLock;

use debar_matching::{DecodingWork, SetupWork, WorkMeter};

pub use crate::deflate_decoder::going_on_after_damage::{
    InflateAnswer, InflateGoingOn, WindowAsked,
};
pub use crate::deflate_decoder::history::WindowLeft;
use crate::deflate_decoder::history::{
    BeforeTheStart, History, WINDOW_BYTES_BEFORE_A_SLIDE, as_count,
};
use crate::deflate_decoder::lookup_table::{
    CodeKind, LONGEST_CODE_BITS, LoneCode, Looked, LookupTable, low_bits,
};

const END_OF_BLOCK: u16 = 256;
const FIRST_LENGTH_SYMBOL: u16 = 257;
const MOST_LITERAL_LENGTH_CODES: usize = 286;
const MOST_DISTANCE_CODES: usize = 30;
const FIXED_LITERAL_LENGTH_CODES: usize = 288;
const FIXED_DISTANCE_CODES: usize = 32;
const CODE_LENGTH_CODES: usize = 19;
const CODE_LENGTH_ORDER: [usize; CODE_LENGTH_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LENGTH_BASES: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA_BITS: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASES: [u32; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA_BITS: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const STORED_BLOCK: u32 = 0;
const FIXED_BLOCK: u32 = 1;
const DYNAMIC_BLOCK: u32 = 2;
const REPEAT_PREVIOUS: u16 = 16;
const REPEAT_ZERO_SHORT: u16 = 17;
const REPEAT_ZERO_LONG: u16 = 18;
const BYTES_OF_A_STORED_LENGTH_AND_ITS_COMPLEMENT: usize = 4;
const DEFLATE_METHOD: u8 = 8;
const LARGEST_WINDOW_BITS: u8 = 15;
const HEADER_CHECK: u16 = 31;
const PRESET_DICTIONARY_FLAG: u8 = 0x20;
const ADLER_MODULUS: u32 = 65_521;
const ADLER_BYTES_BEFORE_A_REDUCTION: usize = 5552;
const MOST_BITS_A_CODED_UNIT_READS: u32 = 48;
const BITS_KEPT_IN_THE_READER: u32 = 64;
const MOST_SYMBOLS_DECODED_BETWEEN_CHARGES: usize = 4096;

static FIXED_CODES: LazyLock<Option<Codes>> = LazyLock::new(|| {
    let mut literal_lengths = [8u8; FIXED_LITERAL_LENGTH_CODES];
    literal_lengths.get_mut(144..256)?.fill(9);
    literal_lengths.get_mut(256..280)?.fill(7);
    Codes::built(
        &literal_lengths,
        &[5u8; FIXED_DISTANCE_CODES],
        0,
        Inflation::AsZlib,
    )
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inflation {
    AsZlib,
    Lenient,
    InAnInstaller,
    GoingOnAfterDamage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredLengths {
    WithTheirComplements,
    Alone,
}

impl Inflation {
    const fn lone_code(self) -> LoneCode {
        match self {
            Self::AsZlib | Self::InAnInstaller | Self::GoingOnAfterDamage => {
                LoneCode::MustBeOneBitLong
            }
            Self::Lenient => LoneCode::MayBeAnyLength,
        }
    }

    const fn bits_that_show_no_such_code(self) -> u32 {
        match self {
            Self::AsZlib => LONGEST_CODE_BITS,
            Self::Lenient | Self::InAnInstaller | Self::GoingOnAfterDamage => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeflateStop {
    OutputFull,
    InputShort,
    StreamEnd,
    Corrupt,
    NeedsADictionary,
    WorkSpent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndOfAnInstallersData {
    RunsDry { at: u64 },
    IsRefused { at: u64, after_a_block: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeflateDecoded {
    pub used: usize,
    pub stop: DeflateStop,
}

enum Decoding {
    Symbol(u16),
    NoSuchCode,
}

struct Bits<'a> {
    held: &'a [u8],
    input: &'a [u8],
    at: usize,
    looks_ahead: bool,
    lacks_what_it_looks_at: bool,
    bytes_looked_at_again: usize,
}

impl Bits<'_> {
    fn byte(&self, index: usize) -> Option<u8> {
        match index.checked_sub(self.held.len()) {
            None => self.held.get(index).copied(),
            Some(beyond) => self.input.get(beyond).copied(),
        }
    }

    fn peeked(&self) -> (u64, u32) {
        let first = self.at / 8;
        let mut word = 0u64;
        let mut whole_bits = 0u32;
        for (place, index) in (first..first.saturating_add(3)).enumerate() {
            let Some(byte) = self.byte(index) else {
                break;
            };
            word |= u64::from(byte) << (place.saturating_mul(8) & 0x3f);
            whole_bits = whole_bits.saturating_add(8);
        }
        let skipped = u32::try_from(self.at % 8).unwrap_or(0);
        (
            word >> skipped,
            whole_bits.saturating_sub(skipped).min(LONGEST_CODE_BITS),
        )
    }

    fn bits(&mut self, count: u32) -> Option<u32> {
        let (value, available) = self.peeked();
        if available < count {
            return None;
        }
        self.at = self.at.checked_add(usize::try_from(count).ok()?)?;
        u32::try_from(low_bits(value, count)).ok()
    }

    fn skip_to_a_byte_boundary(&mut self) {
        self.at = self.at.next_multiple_of(8);
    }

    fn whole_byte(&mut self) -> Option<u8> {
        let byte = self.byte(self.at / 8)?;
        self.at = self.at.checked_add(8)?;
        Some(byte)
    }

    fn may_hold_next(&self, value: u16) -> bool {
        let at = self.at / 8;
        let [low, high] = value.to_le_bytes();
        self.byte(at).is_none_or(|byte| byte == low)
            && self
                .byte(at.saturating_add(1))
                .is_none_or(|byte| byte == high)
    }

    fn touched(&self) -> usize {
        self.at.div_ceil(8)
    }

    fn decoded(&mut self, code: &LookupTable, inflation: Inflation) -> Option<Decoding> {
        let (value, available) = self.peeked();
        if self.looks_ahead
            && available < LONGEST_CODE_BITS
            && available < code.bits_looked_at_in_an_installer(value, available)
        {
            self.lacks_what_it_looks_at = true;
            return None;
        }
        let (decoding, bits) = match code.looked_up(value) {
            Some(Looked { symbol, bits }) if bits <= available => (Decoding::Symbol(symbol), bits),
            None if available >= inflation.bits_that_show_no_such_code() => (
                Decoding::NoSuchCode,
                inflation.bits_that_show_no_such_code(),
            ),
            Some(_) | None => return None,
        };
        self.at = self.at.checked_add(usize::try_from(bits).ok()?)?;
        Some(decoding)
    }
}

enum Unit {
    HeaderRead,
    Output(Output),
    EndOfBlock,
    BlockStarted(State),
    StreamEnded,
    Corrupt,
    NeedsADictionary,
    WorkSpent,
}

#[derive(Debug, Clone, Copy)]
enum Output {
    Literal(u8),
    Copy { distance: u32, left: u16 },
    TooFarBack,
}

enum State {
    ZlibHeader,
    BlockHeader,
    StoredData { left: u16 },
    Fixed,
    Dynamic(Box<Codes>),
    Trailer,
}

enum DynamicCodes {
    Read(Codes),
    Invalid,
}

struct Codes {
    literals_and_lengths: LookupTable,
    distances: LookupTable,
    lengths_built: usize,
    inflation: Inflation,
    is_refused_in_an_installer: bool,
}

impl Codes {
    fn built(
        literal_lengths: &[u8],
        distance_lengths: &[u8],
        lengths_built: usize,
        inflation: Inflation,
    ) -> Option<Self> {
        Some(Self {
            inflation,
            literals_and_lengths: LookupTable::built(
                literal_lengths,
                CodeKind::LiteralsAndLengths,
                inflation.lone_code(),
            )?,
            distances: LookupTable::built(
                distance_lengths,
                CodeKind::Distances,
                inflation.lone_code(),
            )?,
            lengths_built,
            is_refused_in_an_installer: inflation == Inflation::InAnInstaller
                && literal_lengths.len() > usize::from(END_OF_BLOCK).saturating_add(1)
                && distance_lengths.iter().all(|length| *length == 0),
        })
    }
}

struct BitReader<'a> {
    input: &'a [u8],
    next: usize,
    bits: u64,
    count: u32,
    first_count: u32,
}

impl BitReader<'_> {
    fn refill(&mut self) {
        let word = self
            .next
            .checked_add(8)
            .and_then(|end| self.input.get(self.next..end))
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok());
        if let Some(word) = word {
            self.bits |= u64::from_le_bytes(word)
                .checked_shl(self.count)
                .unwrap_or(0);
            let bytes = (BITS_KEPT_IN_THE_READER - 1).saturating_sub(self.count) / 8;
            self.next = self
                .next
                .saturating_add(usize::try_from(bytes).unwrap_or(0));
            self.count = self.count.saturating_add(bytes.saturating_mul(8));
            return;
        }
        while self.count <= BITS_KEPT_IN_THE_READER - 8 {
            let Some(byte) = self.input.get(self.next) else {
                return;
            };
            self.bits |= u64::from(*byte).checked_shl(self.count).unwrap_or(0);
            self.next = self.next.saturating_add(1);
            self.count = self.count.saturating_add(8);
        }
    }

    fn take(&mut self, count: u32) {
        self.bits = self.bits.wrapping_shr(count);
        self.count = self.count.wrapping_sub(count);
    }

    fn taken(&self) -> usize {
        self.next
            .saturating_mul(8)
            .saturating_add(usize::try_from(self.first_count).unwrap_or(0))
            .saturating_sub(usize::try_from(self.count).unwrap_or(0))
    }
}

struct CopyInHand {
    distance: u32,
    left: u16,
    bits: u32,
}

fn copy_in_hand(
    reader: &BitReader<'_>,
    codes: &Codes,
    length: Looked,
    reachable: u64,
) -> Option<CopyInHand> {
    let at = usize::from(length.symbol.checked_sub(FIRST_LENGTH_SYMBOL)?);
    let extra_bits = *LENGTH_EXTRA_BITS.get(at)?;
    let mut bits = length.bits;
    let extra = low_bits(reader.bits.wrapping_shr(bits), extra_bits);
    let left = LENGTH_BASES
        .get(at)?
        .wrapping_add(u16::try_from(extra & 0xff).unwrap_or(0));
    bits = bits.wrapping_add(extra_bits);
    let distance = codes.distances.looked_up(reader.bits.wrapping_shr(bits))?;
    bits = bits.wrapping_add(distance.bits);
    let at = usize::from(distance.symbol);
    let extra_bits = *DISTANCE_EXTRA_BITS.get(at)?;
    let extra = low_bits(reader.bits.wrapping_shr(bits), extra_bits);
    let distance = DISTANCE_BASES
        .get(at)?
        .wrapping_add(u32::try_from(extra & 0xffff).unwrap_or(0));
    bits = bits.wrapping_add(extra_bits);
    (bits <= reader.count && u64::from(distance) <= reachable).then_some(CopyInHand {
        distance,
        left,
        bits,
    })
}

fn adler_after(adler: (u32, u32), bytes: &[u8]) -> (u32, u32) {
    let (mut low, mut high) = adler;
    for chunk in bytes.chunks(ADLER_BYTES_BEFORE_A_REDUCTION) {
        for byte in chunk {
            low = low.wrapping_add(u32::from(*byte));
            high = high.wrapping_add(low);
        }
        low %= ADLER_MODULUS;
        high %= ADLER_MODULUS;
    }
    (low, high)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrapping {
    Zlib,
    Raw,
}

pub struct DeflateDecoder {
    wrapping: Wrapping,
    inflation: Inflation,
    stored_lengths: StoredLengths,
    first_complement_at: Option<u64>,
    last_coded_block_ended_at: u64,
    held: Vec<u8>,
    bit_at: usize,
    state: State,
    last_block: bool,
    pending: Option<Output>,
    history: History,
    adler: (u32, u32),
    adler_from: usize,
    stopped: Option<DeflateStop>,
    looks_ahead: bool,
    waits_only_to_look_ahead: bool,
    end_in_an_installer: Option<EndOfAnInstallersData>,
    looked_at_again: Vec<u8>,
    work: WorkMeter,
}

impl DeflateDecoder {
    #[must_use]
    pub fn zlib(work: WorkMeter) -> Self {
        Self::wrapped(
            Wrapping::Zlib,
            State::ZlibHeader,
            History::empty(BeforeTheStart::Nothing),
            work,
        )
    }

    #[must_use]
    pub fn raw(work: WorkMeter) -> Self {
        let mut history = History::empty(BeforeTheStart::Nothing);
        history.start();
        Self::wrapped(Wrapping::Raw, State::BlockHeader, history, work)
    }

    pub fn start_the_next_raw_stream(&mut self) {
        self.wrapping = Wrapping::Raw;
        self.held.clear();
        self.bit_at = 0;
        self.state = State::BlockHeader;
        self.last_block = false;
        self.pending = None;
        self.history.start_again();
        self.looked_at_again.clear();
        self.stopped = None;
    }

    const fn wrapped(wrapping: Wrapping, state: State, history: History, work: WorkMeter) -> Self {
        Self {
            wrapping,
            inflation: Inflation::AsZlib,
            stored_lengths: StoredLengths::WithTheirComplements,
            first_complement_at: None,
            last_coded_block_ended_at: 0,
            held: Vec::new(),
            bit_at: 0,
            state,
            last_block: false,
            pending: None,
            history,
            adler: (1, 0),
            adler_from: 0,
            stopped: None,
            looks_ahead: false,
            waits_only_to_look_ahead: false,
            end_in_an_installer: None,
            looked_at_again: Vec::new(),
            work,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub const fn has_read_its_last_block(&self) -> bool {
        matches!(self.state, State::Trailer)
    }

    #[must_use]
    pub fn lenient(work: WorkMeter) -> Self {
        let mut decoder = Self {
            inflation: Inflation::Lenient,
            history: History::empty(BeforeTheStart::Zeros),
            ..Self::raw(work)
        };
        decoder.history.start();
        decoder
    }

    #[must_use]
    pub fn in_an_installer(
        stored_lengths: StoredLengths,
        window: &WindowLeft,
        work: WorkMeter,
    ) -> Self {
        Self {
            inflation: Inflation::InAnInstaller,
            stored_lengths,
            looks_ahead: true,
            ..Self::wrapped(
                Wrapping::Raw,
                State::BlockHeader,
                History::following(window),
                work,
            )
        }
    }

    fn going_on_after_damage(work: WorkMeter) -> Self {
        let mut decoder = Self {
            inflation: Inflation::GoingOnAfterDamage,
            history: History::empty(BeforeTheStart::LittleOfEarlierRuns {
                bytes: 0,
                run_began_at: 0,
            }),
            ..Self::raw(WorkMeter::unlimited())
        };
        decoder.work = work;
        decoder.history.start();
        decoder
    }

    fn charge_from_now_on(&mut self, work: &WorkMeter) {
        self.work = work.clone();
    }

    fn begin_a_run(&mut self, window_bits: u8) {
        self.history.begin_a_run(window_bits);
    }

    fn looked_at_again(&self) -> &[u8] {
        &self.looked_at_again
    }

    #[must_use]
    pub fn window_left(self) -> WindowLeft {
        self.history.left()
    }

    #[must_use]
    pub const fn first_complement_at(&self) -> Option<u64> {
        self.first_complement_at
    }

    #[must_use]
    pub const fn last_coded_block_ended_at(&self) -> u64 {
        self.last_coded_block_ended_at
    }

    #[must_use]
    pub const fn end_in_an_installer(&self) -> Option<EndOfAnInstallersData> {
        self.end_in_an_installer
    }

    pub fn goes_on_without_looking_ahead(&mut self) -> bool {
        let goes_on = std::mem::take(&mut self.waits_only_to_look_ahead);
        if goes_on {
            self.looks_ahead = false;
            self.end_in_an_installer
                .get_or_insert(EndOfAnInstallersData::RunsDry {
                    at: self.history.produced,
                });
        }
        goes_on
    }

    fn is_refused_in_an_installer(&mut self) {
        self.end_in_an_installer
            .get_or_insert(EndOfAnInstallersData::IsRefused {
                at: self.history.produced,
                after_a_block: self.last_coded_block_ended_at,
            });
    }

    #[must_use]
    pub const fn stands_in_a_stored_block(&self) -> bool {
        matches!(self.state, State::StoredData { .. })
    }

    pub fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, room: usize) -> DeflateDecoded {
        let mut used = 0usize;
        let held_before = output.len();
        self.adler_from = held_before;
        let mut stop = self.decode_into(input, &mut used, output, room);
        self.adler_caught_up(output);
        let made = DecodingWork::MadeByDeflateSymbols {
            bytes: as_count(output.len().saturating_sub(held_before)),
        };
        if self.work.charge_decoding_within_the_budget(made).is_err() {
            stop = self.stop(DeflateStop::WorkSpent);
        }
        DeflateDecoded { used, stop }
    }

    fn decode_into(
        &mut self,
        input: &[u8],
        used: &mut usize,
        output: &mut Vec<u8>,
        room: usize,
    ) -> DeflateStop {
        if let Some(stop) = self.stopped {
            return stop;
        }
        let limit = output.len().saturating_add(room);
        loop {
            if let Some(pending) = self.pending.take() {
                if self.is_too_far_back(pending) && output.len() < limit {
                    return self.stop(DeflateStop::Corrupt);
                }
                match self.emit(pending, output, limit) {
                    Some(rest) => {
                        self.pending = Some(rest);
                        return DeflateStop::OutputFull;
                    }
                    None if output.len() >= limit => {
                        return self.with_the_room_used_up(input, used, output);
                    }
                    None => {}
                }
            }
            if let State::StoredData { left } = self.state {
                if let Some(stop) = self.copy_stored(left, input, used, output, limit) {
                    return stop;
                }
                continue;
            }
            if let Some(stop) = self.coded_units_with_room(input, used, output, limit) {
                return stop;
            }
            match self.next_unit(input, used, output) {
                None => return DeflateStop::InputShort,
                Some(unit) => {
                    if let Some(stop) = self.take_unit(unit) {
                        return stop;
                    }
                }
            }
        }
    }

    fn is_too_far_back(&self, pending: Output) -> bool {
        match pending {
            Output::Literal(_) => false,
            Output::TooFarBack => true,
            Output::Copy { distance, .. } => {
                self.inflation == Inflation::GoingOnAfterDamage
                    && u64::from(distance) > self.history.reachable()
            }
        }
    }

    fn reachable_when_read(&self) -> u64 {
        if self.inflation == Inflation::GoingOnAfterDamage {
            u64::MAX
        } else {
            self.history.reachable()
        }
    }

    fn with_the_room_used_up(
        &mut self,
        input: &[u8],
        used: &mut usize,
        output: &[u8],
    ) -> DeflateStop {
        match self.inflation {
            Inflation::AsZlib | Inflation::InAnInstaller | Inflation::GoingOnAfterDamage => {
                self.look_ahead(input, used, output)
            }
            Inflation::Lenient => DeflateStop::OutputFull,
        }
    }

    fn look_ahead(&mut self, input: &[u8], used: &mut usize, output: &[u8]) -> DeflateStop {
        loop {
            match self.state {
                State::StoredData { left: 0 } => {
                    self.state = self.after_the_block();
                    continue;
                }
                State::StoredData { .. } => return DeflateStop::OutputFull,
                State::ZlibHeader
                | State::BlockHeader
                | State::Fixed
                | State::Dynamic(_)
                | State::Trailer => {}
            }
            let Some(unit) = self.next_unit(input, used, output) else {
                return DeflateStop::InputShort;
            };
            let was_output = matches!(unit, Unit::Output(_));
            if let Some(stop) = self.take_unit(unit) {
                return stop;
            }
            if was_output {
                return DeflateStop::OutputFull;
            }
        }
    }

    fn take_unit(&mut self, unit: Unit) -> Option<DeflateStop> {
        match unit {
            Unit::HeaderRead => {
                self.history.start();
                self.state = State::BlockHeader;
                None
            }
            Unit::Output(output) => {
                if self.symbols_refused(1) {
                    return Some(self.stop(DeflateStop::WorkSpent));
                }
                self.pending = Some(output);
                None
            }
            Unit::EndOfBlock => {
                self.last_coded_block_ended_at = self.history.produced;
                self.state = self.after_the_block();
                None
            }
            Unit::BlockStarted(state) => {
                if self.block_refused(&state) {
                    return Some(self.stop(DeflateStop::WorkSpent));
                }
                if matches!(&state, State::Dynamic(codes) if codes.is_refused_in_an_installer) {
                    self.is_refused_in_an_installer();
                }
                self.state = state;
                None
            }
            Unit::StreamEnded => Some(self.stop(DeflateStop::StreamEnd)),
            Unit::Corrupt => {
                self.is_refused_in_an_installer();
                Some(self.stop(DeflateStop::Corrupt))
            }
            Unit::NeedsADictionary => Some(self.stop(DeflateStop::NeedsADictionary)),
            Unit::WorkSpent => Some(self.stop(DeflateStop::WorkSpent)),
        }
    }

    const fn after_the_block(&self) -> State {
        if self.last_block {
            State::Trailer
        } else {
            State::BlockHeader
        }
    }

    fn coded_units_with_room(
        &mut self,
        input: &[u8],
        used: &mut usize,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Option<DeflateStop> {
        let codes = match &self.state {
            State::Fixed => FIXED_CODES.as_ref()?,
            State::Dynamic(codes) => &**codes,
            State::ZlibHeader | State::BlockHeader | State::StoredData { .. } | State::Trailer => {
                return None;
            }
        };
        let mut reader = self.reader_from_a_whole_unit(input, *used)?;
        let room_at_the_start = limit.saturating_sub(output.len());
        let mut room = room_at_the_start;
        let produced_before = self.history.produced;
        let mut symbols = 0usize;
        while symbols < MOST_SYMBOLS_DECODED_BETWEEN_CHARGES {
            if self.history.window.len() > WINDOW_BYTES_BEFORE_A_SLIDE {
                self.history.make_room(output);
            }
            if reader.count < MOST_BITS_A_CODED_UNIT_READS {
                reader.refill();
                if self.looks_ahead && reader.count < MOST_BITS_A_CODED_UNIT_READS {
                    break;
                }
            }
            let Some(symbol) = codes.literals_and_lengths.looked_up(reader.bits) else {
                break;
            };
            if symbol.bits > reader.count {
                break;
            }
            if let Ok(byte) = u8::try_from(symbol.symbol) {
                if room <= 1 {
                    break;
                }
                self.history.window.push(byte);
                reader.take(symbol.bits);
                room = room.wrapping_sub(1);
                symbols = symbols.wrapping_add(1);
                continue;
            }
            if symbol.symbol == END_OF_BLOCK {
                reader.take(symbol.bits);
                self.state = self.after_the_block();
                break;
            }
            let produced =
                produced_before.saturating_add(as_count(room_at_the_start.wrapping_sub(room)));
            let reachable = self.history.reachable_after(produced);
            let Some(copy) = copy_in_hand(&reader, codes, symbol, reachable) else {
                break;
            };
            if room <= usize::from(copy.left) {
                break;
            }
            self.history.copy(copy.distance, copy.left);
            reader.take(copy.bits);
            room = room.wrapping_sub(usize::from(copy.left));
            symbols = symbols.wrapping_add(1);
        }
        self.history.produced =
            produced_before.saturating_add(as_count(room_at_the_start.wrapping_sub(room)));
        if !matches!(self.state, State::Fixed | State::Dynamic(_)) {
            self.last_coded_block_ended_at = self.history.produced;
        }
        self.history.hand_out(output);
        self.units_taken_from(&reader, input, used);
        self.symbols_refused(symbols)
            .then(|| self.stop(DeflateStop::WorkSpent))
    }

    fn reader_from_a_whole_unit<'i>(&self, input: &'i [u8], used: usize) -> Option<BitReader<'i>> {
        let unread = input.get(used..)?;
        let (bits, count) = match (self.held.as_slice(), self.bit_at) {
            ([], 0) => (0, 0),
            ([partial], at @ 1..=7) => (
                u64::from(*partial).checked_shr(u32::try_from(at).ok()?)?,
                8u32.checked_sub(u32::try_from(at).ok()?)?,
            ),
            _ => return None,
        };
        let mut reader = BitReader {
            input: unread,
            next: 0,
            bits,
            count,
            first_count: count,
        };
        reader.refill();
        Some(reader)
    }

    fn units_taken_from(&mut self, reader: &BitReader<'_>, input: &[u8], used: &mut usize) {
        let at = self.bit_at.saturating_add(reader.taken());
        let touched = at.div_ceil(8);
        let from_input = touched.saturating_sub(self.held.len());
        let unread = input.get(*used..).unwrap_or_default();
        let partial = (!at.is_multiple_of(8))
            .then(|| match (at / 8).checked_sub(self.held.len()) {
                None => self.held.get(at / 8).copied(),
                Some(beyond) => unread.get(beyond).copied(),
            })
            .flatten();
        self.held.clear();
        self.held.extend(partial);
        self.bit_at = at % 8;
        *used = used.saturating_add(from_input.min(unread.len()));
    }

    fn symbols_refused(&self, symbols: usize) -> bool {
        symbols > 0
            && self
                .work
                .charge_setup_within_the_budget(SetupWork::DeflateSymbols { symbols })
                .is_err()
    }

    fn block_refused(&self, state: &State) -> bool {
        let tables_refused = match state {
            State::Dynamic(codes) => self
                .work
                .charge_setup_within_the_budget(SetupWork::DeflateLookupTables {
                    lengths: codes.lengths_built,
                })
                .is_err(),
            State::ZlibHeader
            | State::BlockHeader
            | State::StoredData { .. }
            | State::Fixed
            | State::Trailer => false,
        };
        tables_refused
            || self
                .work
                .charge_setup_within_the_budget(SetupWork::DeflateBlock)
                .is_err()
    }

    fn header_read_refused(&self, read_up_to: usize) -> bool {
        self.work
            .charge_setup_within_the_budget(SetupWork::DeflateHeaderRead {
                bits: read_up_to.saturating_sub(self.bit_at),
            })
            .is_err()
    }

    fn stop(&mut self, stop: DeflateStop) -> DeflateStop {
        self.stopped = Some(stop);
        stop
    }

    fn adler_caught_up(&mut self, output: &[u8]) {
        if self.wrapping == Wrapping::Raw {
            return;
        }
        let fresh = output.get(self.adler_from..).unwrap_or_default();
        self.adler = adler_after(self.adler, fresh);
        self.adler_from = output.len();
    }

    fn next_unit(&mut self, input: &[u8], used: &mut usize, output: &[u8]) -> Option<Unit> {
        if matches!(self.state, State::Trailer) {
            self.adler_caught_up(output);
        }
        let unread = input.get(*used..).unwrap_or_default();
        let mut bits = Bits {
            held: &self.held,
            input: unread,
            at: self.bit_at,
            looks_ahead: self.looks_ahead,
            lacks_what_it_looks_at: false,
            bytes_looked_at_again: 0,
        };
        let mut complement_follows = false;
        let unit = match &self.state {
            State::ZlibHeader => Self::zlib_header(&mut bits),
            State::BlockHeader => Self::block_header(
                &mut bits,
                &mut self.last_block,
                self.inflation,
                self.stored_lengths,
                &mut complement_follows,
            ),
            State::Fixed => match FIXED_CODES.as_ref() {
                Some(codes) => Self::coded(&mut bits, codes, self.reachable_when_read()),
                None => Some(Unit::Corrupt),
            },
            State::Dynamic(codes) => Self::coded(&mut bits, codes, self.reachable_when_read()),
            State::Trailer => match self.wrapping {
                Wrapping::Zlib => Self::trailer(&mut bits, self.adler),
                Wrapping::Raw => Some(Unit::StreamEnded),
            },
            State::StoredData { .. } => Some(Unit::Corrupt),
        };
        let touched = bits.touched();
        let bit_at = bits.at;
        self.waits_only_to_look_ahead = bits.lacks_what_it_looks_at;
        if bits.bytes_looked_at_again > 0 {
            let from = touched.saturating_sub(bits.bytes_looked_at_again);
            self.looked_at_again
                .extend((from..touched).filter_map(|at| bits.byte(at)));
        }
        if matches!(self.state, State::BlockHeader) && self.header_read_refused(bit_at) {
            return Some(Unit::WorkSpent);
        }
        let Some(unit) = unit else {
            self.hold_all(unread, used);
            return None;
        };
        if complement_follows {
            self.first_complement_at
                .get_or_insert(self.history.produced);
        }
        let from_input = touched.saturating_sub(self.held.len()).min(unread.len());
        self.held
            .extend_from_slice(unread.get(..from_input).unwrap_or_default());
        *used = used.saturating_add(from_input);
        self.bit_at = bit_at;
        self.compact();
        Some(unit)
    }

    fn hold_all(&mut self, unread: &[u8], used: &mut usize) {
        self.held.extend_from_slice(unread);
        *used = used.saturating_add(unread.len());
    }

    fn compact(&mut self) {
        let whole = self.bit_at / 8;
        if whole > 0 {
            self.held.drain(..whole.min(self.held.len()));
            self.bit_at = self.bit_at.saturating_sub(whole.saturating_mul(8));
        }
    }

    fn zlib_header(bits: &mut Bits<'_>) -> Option<Unit> {
        let method_and_window = u8::try_from(bits.bits(8)?).ok()?;
        let flags = u8::try_from(bits.bits(8)?).ok()?;
        let check = u16::from(method_and_window)
            .checked_mul(256)?
            .checked_add(u16::from(flags))?;
        let window_bits = (method_and_window >> 4).checked_add(8)?;
        if check % HEADER_CHECK != 0
            || method_and_window & 0x0f != DEFLATE_METHOD
            || window_bits > LARGEST_WINDOW_BITS
        {
            return Some(Unit::Corrupt);
        }
        if flags & PRESET_DICTIONARY_FLAG != 0 {
            for _ in 0..4 {
                bits.bits(8)?;
            }
            return Some(Unit::NeedsADictionary);
        }
        Some(Unit::HeaderRead)
    }

    fn block_header(
        bits: &mut Bits<'_>,
        last_block: &mut bool,
        inflation: Inflation,
        stored_lengths: StoredLengths,
        complement_follows: &mut bool,
    ) -> Option<Unit> {
        let last = bits.bits(1)? == 1;
        let kind = bits.bits(2)?;
        let state = match kind {
            STORED_BLOCK => {
                bits.skip_to_a_byte_boundary();
                let low = u16::from(bits.whole_byte()?);
                let high = u16::from(bits.whole_byte()?);
                let length = low | (high << 8);
                *complement_follows = bits.may_hold_next(!length);
                if stored_lengths == StoredLengths::WithTheirComplements {
                    let _complement = (bits.whole_byte()?, bits.whole_byte()?);
                    if !*complement_follows {
                        bits.bytes_looked_at_again = BYTES_OF_A_STORED_LENGTH_AND_ITS_COMPLEMENT;
                        return Some(Unit::Corrupt);
                    }
                }
                State::StoredData { left: length }
            }
            FIXED_BLOCK => State::Fixed,
            DYNAMIC_BLOCK => match Self::dynamic_codes(bits, inflation)? {
                DynamicCodes::Read(codes) => State::Dynamic(Box::new(codes)),
                DynamicCodes::Invalid => return Some(Unit::Corrupt),
            },
            _ => return Some(Unit::Corrupt),
        };
        *last_block = last;
        Some(Unit::BlockStarted(state))
    }

    fn dynamic_codes(bits: &mut Bits<'_>, inflation: Inflation) -> Option<DynamicCodes> {
        let literal_length_count = usize::try_from(bits.bits(5)?).ok()?.checked_add(257)?;
        let distance_count = usize::try_from(bits.bits(5)?).ok()?.checked_add(1)?;
        let code_length_count = usize::try_from(bits.bits(4)?).ok()?.checked_add(4)?;
        if literal_length_count > MOST_LITERAL_LENGTH_CODES || distance_count > MOST_DISTANCE_CODES
        {
            return Some(DynamicCodes::Invalid);
        }
        let mut code_length_lengths = [0u8; CODE_LENGTH_CODES];
        for at in CODE_LENGTH_ORDER.iter().take(code_length_count) {
            *code_length_lengths.get_mut(*at)? = u8::try_from(bits.bits(3)?).ok()?;
        }
        let Some(code_lengths) = LookupTable::built(
            &code_length_lengths,
            CodeKind::CodeLengths,
            inflation.lone_code(),
        ) else {
            return Some(DynamicCodes::Invalid);
        };
        let total = literal_length_count.checked_add(distance_count)?;
        let mut every_length = [0u8; MOST_LITERAL_LENGTH_CODES + MOST_DISTANCE_CODES];
        let lengths = every_length.get_mut(..total)?;
        let mut filled = 0usize;
        let goes_on_after_damage = inflation == Inflation::GoingOnAfterDamage;
        let has_no_code = goes_on_after_damage && code_length_lengths == [0; CODE_LENGTH_CODES];
        while filled < total {
            let symbol = if has_no_code {
                bits.bits(1)?;
                0
            } else {
                let Decoding::Symbol(symbol) = bits.decoded(&code_lengths, inflation)? else {
                    return Some(DynamicCodes::Invalid);
                };
                symbol
            };
            let (repeated, times) = match symbol {
                REPEAT_PREVIOUS if goes_on_after_damage && filled == 0 => {
                    let before_the_count = bits.touched();
                    bits.bits(2)?;
                    bits.bytes_looked_at_again = bits.touched().saturating_sub(before_the_count);
                    return Some(DynamicCodes::Invalid);
                }
                REPEAT_PREVIOUS => {
                    let Some(previous) = filled.checked_sub(1).and_then(|at| lengths.get(at))
                    else {
                        return Some(DynamicCodes::Invalid);
                    };
                    (*previous, bits.bits(2)?.checked_add(3)?)
                }
                REPEAT_ZERO_SHORT => (0, bits.bits(3)?.checked_add(3)?),
                REPEAT_ZERO_LONG => (0, bits.bits(7)?.checked_add(11)?),
                length => (u8::try_from(length).ok()?, 1),
            };
            let end = filled.checked_add(usize::try_from(times).ok()?)?;
            let Some(repeats) = lengths.get_mut(filled..end) else {
                return Some(DynamicCodes::Invalid);
            };
            repeats.fill(repeated);
            filled = end;
        }
        let (literal_lengths, distance_lengths) = lengths.split_at(literal_length_count);
        if matches!(inflation, Inflation::AsZlib | Inflation::GoingOnAfterDamage)
            && literal_lengths.get(usize::from(END_OF_BLOCK)).copied() == Some(0)
        {
            return Some(DynamicCodes::Invalid);
        }
        let lengths_built = CODE_LENGTH_CODES.saturating_add(total);
        Some(
            match Codes::built(literal_lengths, distance_lengths, lengths_built, inflation) {
                Some(codes) => DynamicCodes::Read(codes),
                None => DynamicCodes::Invalid,
            },
        )
    }

    fn coded(bits: &mut Bits<'_>, codes: &Codes, reachable: u64) -> Option<Unit> {
        let Decoding::Symbol(symbol) =
            bits.decoded(&codes.literals_and_lengths, codes.inflation)?
        else {
            return Some(Unit::Corrupt);
        };
        if let Ok(byte) = u8::try_from(symbol) {
            return Some(Unit::Output(Output::Literal(byte)));
        }
        if symbol == END_OF_BLOCK {
            return Some(Unit::EndOfBlock);
        }
        let Some(at) = symbol
            .checked_sub(FIRST_LENGTH_SYMBOL)
            .map(usize::from)
            .filter(|at| *at < LENGTH_BASES.len())
        else {
            return Some(Unit::Corrupt);
        };
        let extra = bits.bits(*LENGTH_EXTRA_BITS.get(at)?)?;
        let length = LENGTH_BASES
            .get(at)?
            .checked_add(u16::try_from(extra).ok()?)?;
        let Decoding::Symbol(distance_symbol) = bits.decoded(&codes.distances, codes.inflation)?
        else {
            return Some(Unit::Corrupt);
        };
        let at = usize::from(distance_symbol);
        let (Some(base), Some(extra_bits)) = (DISTANCE_BASES.get(at), DISTANCE_EXTRA_BITS.get(at))
        else {
            return Some(Unit::Corrupt);
        };
        let distance = base.checked_add(bits.bits(*extra_bits)?)?;
        if u64::from(distance) > reachable {
            return Some(Unit::Output(Output::TooFarBack));
        }
        Some(Unit::Output(Output::Copy {
            distance,
            left: length,
        }))
    }

    fn trailer(bits: &mut Bits<'_>, (low, high): (u32, u32)) -> Option<Unit> {
        bits.skip_to_a_byte_boundary();
        let mut stored = 0u32;
        for _ in 0..4 {
            stored = stored.checked_shl(8)? | u32::from(bits.whole_byte()?);
        }
        Some(if stored == (high << 16) | low {
            Unit::StreamEnded
        } else {
            Unit::Corrupt
        })
    }

    fn copy_stored(
        &mut self,
        left: u16,
        input: &[u8],
        used: &mut usize,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Option<DeflateStop> {
        let mut left = usize::from(left);
        while left > 0 {
            let room = limit.saturating_sub(output.len());
            if room == 0 {
                self.state = stored_data_left(left);
                return Some(DeflateStop::OutputFull);
            }
            let wanted = left.min(room);
            let from_held = self.held.get(self.bit_at / 8..).unwrap_or_default();
            let copied = if from_held.is_empty() {
                let unread = input.get(*used..).unwrap_or_default();
                let bytes = unread.get(..wanted.min(unread.len())).unwrap_or_default();
                if bytes.is_empty() {
                    self.state = stored_data_left(left);
                    return Some(DeflateStop::InputShort);
                }
                self.history.keep(bytes, output);
                *used = used.saturating_add(bytes.len());
                bytes.len()
            } else {
                let bytes = from_held
                    .get(..wanted.min(from_held.len()))
                    .unwrap_or_default();
                self.history.keep(bytes, output);
                self.bit_at = self.bit_at.saturating_add(bytes.len().saturating_mul(8));
                let copied = bytes.len();
                self.compact();
                copied
            };
            left = left.saturating_sub(copied);
        }
        self.state = self.after_the_block();
        if output.len() >= limit {
            return Some(self.with_the_room_used_up(input, used, output));
        }
        None
    }

    fn emit(&mut self, pending: Output, output: &mut Vec<u8>, limit: usize) -> Option<Output> {
        let room = limit.saturating_sub(output.len());
        match pending {
            Output::Literal(byte) => {
                if room == 0 {
                    return Some(pending);
                }
                self.history.keep(&[byte], output);
                None
            }
            Output::TooFarBack => Some(pending),
            Output::Copy { distance, left } => {
                let now = left.min(u16::try_from(room).unwrap_or(u16::MAX));
                if now > 0 {
                    self.history.make_room(output);
                    self.history.copy(distance, now);
                    self.history.produced = self.history.produced.saturating_add(u64::from(now));
                    self.history.hand_out(output);
                }
                let rest = left.saturating_sub(now);
                (rest > 0).then_some(Output::Copy {
                    distance,
                    left: rest,
                })
            }
        }
    }
}

fn stored_data_left(left: usize) -> State {
    State::StoredData {
        left: u16::try_from(left).unwrap_or(u16::MAX),
    }
}

#[cfg(test)]
mod streams_of_an_installer;

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use debar_matching::WorkMeter;

    const ADLER_MODULUS: u32 = 65_521;

    fn adler(bytes: &[u8]) -> [u8; 4] {
        let (low, high) = bytes.iter().fold((1u32, 0u32), |(low, high), byte| {
            let low = (low + u32::from(*byte)) % ADLER_MODULUS;
            (low, (high + low) % ADLER_MODULUS)
        });
        ((high << 16) | low).to_be_bytes()
    }

    fn stored(data: &[u8], last: bool) -> Vec<u8> {
        let length = u16::try_from(data.len()).unwrap();
        [
            vec![u8::from(last)],
            length.to_le_bytes().to_vec(),
            (!length).to_le_bytes().to_vec(),
            data.to_vec(),
        ]
        .concat()
    }

    fn decoded(pieces: &[&[u8]], room: usize) -> (Vec<u8>, DeflateStop) {
        let mut decoder = DeflateDecoder::zlib(WorkMeter::unlimited());
        let mut output = Vec::new();
        let mut held = Vec::new();
        let mut stop = DeflateStop::InputShort;
        for piece in pieces {
            held.extend_from_slice(piece);
            let left = room.saturating_sub(output.len());
            let result = decoder.decode(&held, &mut output, left);
            held.drain(..result.used);
            stop = result.stop;
        }
        (output, stop)
    }

    #[test]
    fn a_stream_with_no_wrapping_ends_with_its_last_block_and_leaves_what_follows() {
        let stream = [stored(b"first ", false), stored(b"second", true)].concat();
        let file = [stream.as_slice(), b"\x00\x00next"].concat();
        let mut decoder = DeflateDecoder::raw(WorkMeter::unlimited());
        let mut output = Vec::new();
        let end = decoder.decode(&file, &mut output, usize::MAX);
        assert_eq!(output, b"first second");
        assert_eq!(end.stop, DeflateStop::StreamEnd);
        assert_eq!(end.used, stream.len());
    }

    #[test]
    fn the_next_stream_with_no_wrapping_reaches_nothing_of_the_one_before_it() {
        let copy_first = [0b0000_0011, 0b0000_0010, 0];
        let mut decoder = DeflateDecoder::raw(WorkMeter::unlimited());
        let mut output = Vec::new();
        for last in [true, false] {
            let end = decoder.decode(&stored(b"first", last), &mut output, usize::MAX);
            assert_ne!(end.stop, DeflateStop::Corrupt);
            decoder.start_the_next_raw_stream();
            output.clear();
            let end = decoder.decode(&copy_first, &mut output, usize::MAX);
            assert_eq!(output, b"");
            assert_eq!(end.stop, DeflateStop::Corrupt);
            decoder.start_the_next_raw_stream();
        }
    }

    #[test]
    fn a_stream_with_no_wrapping_that_copies_from_before_its_start_is_corrupt() {
        let copy_first = [0b0000_0011, 0b0000_0010, 0];
        let mut decoder = DeflateDecoder::raw(WorkMeter::unlimited());
        let mut output = Vec::new();
        let end = decoder.decode(&copy_first, &mut output, usize::MAX);
        assert_eq!(output, b"");
        assert_eq!(end.stop, DeflateStop::Corrupt);
    }

    #[test]
    fn data_without_a_wrapping_ends_with_its_last_block() {
        let data = b"as it is held in an archive";
        let stream = [stored(data, false), stored(b"", true), b"next".to_vec()].concat();
        let mut decoder = DeflateDecoder::raw(WorkMeter::unlimited());
        let mut output = Vec::new();
        let result = decoder.decode(&stream, &mut output, 1_000);
        assert_eq!(result.stop, DeflateStop::StreamEnd);
        assert_eq!(output, data);
        assert_eq!(&stream[result.used..], b"next");
    }

    #[test]
    fn data_without_a_wrapping_that_is_cut_short_gives_what_it_holds() {
        let data = b"as it is held in an archive";
        let stream = stored(data, false);
        let mut decoder = DeflateDecoder::raw(WorkMeter::unlimited());
        let mut output = Vec::new();
        let result = decoder.decode(&stream[..stream.len() - 5], &mut output, 1_000);
        assert_eq!(result.stop, DeflateStop::InputShort);
        assert_eq!(output, &data[..data.len() - 5]);
    }

    #[derive(Default)]
    struct LowBitsFirst {
        bytes: Vec<u8>,
        used: u32,
    }

    impl LowBitsFirst {
        fn bit(&mut self, set: bool) {
            if self.used.is_multiple_of(8) {
                self.bytes.push(0);
            }
            *self.bytes.last_mut().unwrap() |= u8::from(set) << (self.used % 8);
            self.used += 1;
        }

        fn number(&mut self, value: u32, bits: u32) {
            for at in 0..bits {
                self.bit(value >> at & 1 == 1);
            }
        }

        fn code(&mut self, code: &str) {
            for bit in code.bytes() {
                self.bit(bit == b'1');
            }
        }
    }

    const LETTER_A: &str = "0";
    const END_OF_BLOCK: &str = "10";
    const THREE_BYTES_FROM_ONE_BACK: [&str; 2] = ["11", "00"];

    fn block_with_a_lone_distance_code_of_two_bits(codes: &[&str]) -> Vec<u8> {
        let one_bit = "10";
        let two_bits = "0";
        let zeros = "11";
        let mut out = LowBitsFirst::default();
        out.number(0b101, 3);
        out.number(1, 5);
        out.number(0, 5);
        out.number(14, 4);
        for length in [0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2] {
            out.number(length, 3);
        }
        for (run, then) in [(65, vec![one_bit]), (138, vec![]), (52, vec![two_bits; 3])] {
            out.code(zeros);
            out.number(run - 11, 7);
            for length in then {
                out.code(length);
            }
        }
        for code in codes {
            out.code(code);
        }
        out.bytes
    }

    fn leniently_decoded(stream: &[u8]) -> (Vec<u8>, DeflateStop) {
        let mut output = Vec::new();
        let mut decoder = DeflateDecoder::lenient(WorkMeter::unlimited());
        let stop = decoder.decode(stream, &mut output, 1_000).stop;
        (output, stop)
    }

    #[test]
    fn a_lone_distance_code_longer_than_one_bit_is_only_taken_leniently() {
        let [length, distance] = THREE_BYTES_FROM_ONE_BACK;
        let codes = [LETTER_A, length, distance, END_OF_BLOCK];
        let stream = block_with_a_lone_distance_code_of_two_bits(&codes);
        assert_eq!(
            leniently_decoded(&stream),
            (b"AAAA".to_vec(), DeflateStop::StreamEnd)
        );
        let mut output = Vec::new();
        let mut strict = DeflateDecoder::raw(WorkMeter::unlimited());
        let stop = strict.decode(&stream, &mut output, 1_000).stop;
        assert_eq!((output, stop), (Vec::new(), DeflateStop::Corrupt));
    }

    #[test]
    fn a_distance_from_before_the_start_gives_zeros_leniently() {
        let [length, distance] = THREE_BYTES_FROM_ONE_BACK;
        let codes = [length, distance, LETTER_A, END_OF_BLOCK];
        let stream = block_with_a_lone_distance_code_of_two_bits(&codes);
        assert_eq!(
            leniently_decoded(&stream),
            (b"\0\0\0A".to_vec(), DeflateStop::StreamEnd)
        );
    }

    fn read_in_an_installer(stream: &[u8]) -> (DeflateDecoder, Vec<u8>, DeflateStop) {
        let mut decoder = DeflateDecoder::in_an_installer(
            StoredLengths::Alone,
            &WindowLeft::default(),
            WorkMeter::unlimited(),
        );
        let mut output = Vec::new();
        let mut result = decoder.decode(stream, &mut output, 1_000);
        while result.stop == DeflateStop::InputShort && decoder.goes_on_without_looking_ahead() {
            result = decoder.decode(&[], &mut output, 1_000);
        }
        (decoder, output, result.stop)
    }

    fn fixed_block(letters: usize) -> LowBitsFirst {
        let mut out = LowBitsFirst::default();
        out.number(0b011, 3);
        for _ in 0..letters {
            out.code("10010001");
        }
        out
    }

    #[test]
    fn a_short_code_at_the_end_of_an_installers_data_is_read_and_told_of() {
        let mut stream = fixed_block(1);
        for _ in 0..5 {
            stream.code("110010000");
        }
        stream.code("0000000");
        let expected = b"a\x90\x90\x90\x90\x90";
        let (decoder, output, stop) = read_in_an_installer(&stream.bytes);
        assert_eq!(
            (output.as_slice(), stop),
            (&expected[..], DeflateStop::StreamEnd)
        );
        let runs_dry_at = |at| Some(EndOfAnInstallersData::RunsDry { at });
        assert_eq!(decoder.end_in_an_installer(), runs_dry_at(6));
        stream.number(0, 8);
        let (decoder, output, stop) = read_in_an_installer(&stream.bytes);
        assert_eq!(
            (output.as_slice(), stop),
            (&expected[..], DeflateStop::StreamEnd)
        );
        assert_eq!(decoder.end_in_an_installer(), None);
    }

    #[test]
    fn damage_in_an_installers_data_is_told_of_with_the_block_before_it() {
        let mut stream = fixed_block(3);
        stream.code("0000000");
        stream.number(0b110, 3);
        stream.bytes[0] &= !1;
        stream.number(0, 16);
        let (decoder, output, stop) = read_in_an_installer(&stream.bytes);
        assert_eq!(
            (output.as_slice(), stop),
            (&b"aaa"[..], DeflateStop::Corrupt)
        );
        let refused =
            |at, after_a_block| Some(EndOfAnInstallersData::IsRefused { at, after_a_block });
        assert_eq!(decoder.end_in_an_installer(), refused(3, 3));
        let mut stream = fixed_block(3);
        stream.code("11000110");
        stream.number(0, 16);
        let (decoder, output, stop) = read_in_an_installer(&stream.bytes);
        assert_eq!(
            (output.as_slice(), stop),
            (&b"aaa"[..], DeflateStop::Corrupt)
        );
        assert_eq!(decoder.end_in_an_installer(), refused(3, 0));
    }

    #[test]
    fn a_block_with_codes_for_lengths_and_none_for_distances_is_refused_in_an_installer() {
        let mut stream = LowBitsFirst::default();
        stream.number(0b101, 3);
        stream.number(1, 5);
        stream.number(0, 5);
        stream.number(14, 4);
        for length in [0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2] {
            stream.number(length, 3);
        }
        let [none, one_bit, two_bits, zeros] = ["00", "01", "10", "11"];
        for (run, then) in [
            (65, vec![one_bit]),
            (138, vec![]),
            (52, vec![two_bits, two_bits, none]),
        ] {
            stream.code(zeros);
            stream.number(run - 11, 7);
            for length in then {
                stream.code(length);
            }
        }
        for code in [LETTER_A, LETTER_A, END_OF_BLOCK] {
            stream.code(code);
        }
        stream.number(0, 16);
        let (decoder, output, stop) = read_in_an_installer(&stream.bytes);
        assert_eq!(
            (output.as_slice(), stop),
            (&b"AA"[..], DeflateStop::StreamEnd)
        );
        assert_eq!(
            decoder.end_in_an_installer(),
            Some(EndOfAnInstallersData::IsRefused {
                at: 0,
                after_a_block: 0
            })
        );
    }

    fn units_spent_decoding(stream: &[u8], piece: usize) -> (u64, DeflateStop) {
        let work = WorkMeter::unlimited();
        let mut decoder = DeflateDecoder::zlib(work.clone());
        let mut output = Vec::new();
        let mut stop = DeflateStop::InputShort;
        for chunk in stream.chunks(piece) {
            let mut held = chunk;
            loop {
                let result = decoder.decode(held, &mut output, usize::MAX);
                held = &held[result.used..];
                stop = result.stop;
                if stop != DeflateStop::OutputFull {
                    break;
                }
            }
        }
        (work.spent(), stop)
    }

    #[test]
    fn a_block_header_read_again_after_its_input_ran_short_pays_again() {
        let text: Vec<u8> = (0..40u32)
            .flat_map(|line| format!("line {line} of {}\n", line * 7919 % 1013).into_bytes())
            .collect();
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut encoder, &text).unwrap();
        let stream = encoder.finish().unwrap();

        let (whole, whole_stop) = units_spent_decoding(&stream, stream.len());
        let (byte_at_a_time, piecewise_stop) = units_spent_decoding(&stream, 1);

        assert_eq!(whole_stop, DeflateStop::StreamEnd);
        assert_eq!(piecewise_stop, DeflateStop::StreamEnd);
        assert!(
            byte_at_a_time > whole * 2,
            "{byte_at_a_time} units fed a byte at a time against {whole} fed whole"
        );
    }

    #[test]
    fn an_empty_stored_block_after_a_full_room_ends_the_stream_however_the_input_is_fed() {
        let data = b"exactly the room";
        let body = stored(data, false);
        let ending = [stored(b"", true), adler(data).to_vec()].concat();
        let stream = [vec![0x78, 0x01], body.clone(), ending.clone()].concat();
        let prefix = [vec![0x78, 0x01], body].concat();

        let whole = decoded(&[&stream], data.len());
        let split = decoded(&[&prefix, &ending], data.len());
        assert_eq!(whole, (data.to_vec(), DeflateStop::StreamEnd));
        assert_eq!(split, whole);
    }

    #[test]
    fn a_copy_from_before_the_start_is_corrupt_only_once_there_is_room_for_it() {
        let packed = [0x78, 0x9c, 0x4b, 0x04, 0xa2, 0x00];
        let mut decoder = DeflateDecoder::zlib(WorkMeter::unlimited());
        let mut output = Vec::new();
        let first = decoder.decode(&packed, &mut output, 1);
        assert_eq!(
            (output.as_slice(), first.stop),
            (b"a".as_slice(), DeflateStop::OutputFull)
        );
        let waiting = packed.get(first.used..).unwrap_or_default();
        let next = decoder.decode(waiting, &mut output, 1);
        assert_eq!(
            (output.as_slice(), next.stop),
            (b"a".as_slice(), DeflateStop::Corrupt)
        );
    }

    #[test]
    fn empty_fixed_blocks_decode_to_nothing_and_the_stream_still_ends() {
        let mut stream = vec![0x78, 0x01];
        stream.extend_from_slice(&[0x02, 0x0c, 0x00]);
        stream.extend_from_slice(&adler(b""));
        assert_eq!(
            decoded(&[&stream], 64),
            (Vec::new(), DeflateStop::StreamEnd)
        );
    }
}
