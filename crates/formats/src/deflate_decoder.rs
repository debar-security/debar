use std::sync::LazyLock;

use debar_matching::{SetupWork, WorkMeter};

const LONGEST_CODE: usize = 15;
const END_OF_BLOCK: u16 = 256;
const FIRST_LENGTH_SYMBOL: u16 = 257;
const LAST_LENGTH_SYMBOL: u16 = 285;
const DISTANCE_SYMBOLS_USED: u16 = 30;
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
const DEFLATE_METHOD: u8 = 8;
const LARGEST_WINDOW_BITS: u8 = 15;
const HEADER_CHECK: u16 = 31;
const PRESET_DICTIONARY_FLAG: u8 = 0x20;
const ADLER_MODULUS: u32 = 65_521;
const HISTORY_BYTES: usize = 1 << LARGEST_WINDOW_BITS;

static FIXED_CODES: LazyLock<Option<Codes>> = LazyLock::new(|| {
    Some(Codes {
        literals_and_lengths: Code::fixed_literals_and_lengths()?,
        distances: Code::fixed_distances()?,
        lengths_built: 0,
    })
});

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
pub struct DeflateDecoded {
    pub used: usize,
    pub stop: DeflateStop,
}

struct Code {
    counts: [u16; LONGEST_CODE + 1],
    symbols: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeKind {
    CodeLengths,
    LiteralsAndLengths,
    Distances,
}

impl Code {
    fn built(lengths: &[u8], kind: CodeKind) -> Option<Self> {
        let mut counts = [0u16; LONGEST_CODE + 1];
        for length in lengths {
            let count = counts.get_mut(usize::from(*length))?;
            *count = count.checked_add(1)?;
        }
        counts[0] = 0;
        let longest = counts.iter().rposition(|count| *count > 0).unwrap_or(0);
        let mut left = 1i32;
        for count in counts.iter().skip(1) {
            left = left.checked_mul(2)?.checked_sub(i32::from(*count))?;
            if left < 0 {
                return None;
            }
        }
        let incomplete = left > 0 && longest > 0;
        if incomplete && (kind == CodeKind::CodeLengths || longest != 1) {
            return None;
        }
        let mut coded: Vec<(u8, u16)> = lengths
            .iter()
            .enumerate()
            .filter(|(_, length)| **length > 0)
            .map(|(symbol, length)| Some((*length, u16::try_from(symbol).ok()?)))
            .collect::<Option<_>>()?;
        coded.sort_by_key(|(length, _)| *length);
        let symbols = coded.into_iter().map(|(_, symbol)| symbol).collect();
        Some(Self { counts, symbols })
    }

    fn fixed_literals_and_lengths() -> Option<Self> {
        let mut lengths = [8u8; FIXED_LITERAL_LENGTH_CODES];
        lengths.get_mut(144..256)?.fill(9);
        lengths.get_mut(256..280)?.fill(7);
        Self::built(&lengths, CodeKind::LiteralsAndLengths)
    }

    fn fixed_distances() -> Option<Self> {
        Self::built(&[5u8; FIXED_DISTANCE_CODES], CodeKind::Distances)
    }
}

enum Decoding {
    Symbol(u16),
    NoSuchCode,
}

struct Bits<'a> {
    held: &'a [u8],
    input: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn byte(&self, index: usize) -> Option<u8> {
        match index.checked_sub(self.held.len()) {
            None => self.held.get(index).copied(),
            Some(beyond) => self.input.get(beyond).copied(),
        }
    }

    fn bit(&mut self) -> Option<u32> {
        let byte = self.byte(self.at / 8)?;
        let bit = (byte >> (self.at % 8)) & 1;
        self.at = self.at.checked_add(1)?;
        Some(u32::from(bit))
    }

    fn bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for place in 0..count {
            value |= self.bit()?.checked_shl(place)?;
        }
        Some(value)
    }

    fn skip_to_a_byte_boundary(&mut self) {
        self.at = self.at.next_multiple_of(8);
    }

    fn whole_byte(&mut self) -> Option<u8> {
        let byte = self.byte(self.at / 8)?;
        self.at = self.at.checked_add(8)?;
        Some(byte)
    }

    fn touched(&self) -> usize {
        self.at.div_ceil(8)
    }

    fn decoded(&mut self, code: &Code) -> Option<Decoding> {
        let mut value = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for count in code.counts.iter().skip(1) {
            value |= i32::try_from(self.bit()?).ok()?;
            let count = i32::from(*count);
            if value.checked_sub(first)? < count {
                let at = usize::try_from(index.checked_add(value)?.checked_sub(first)?).ok()?;
                return code.symbols.get(at).map(|symbol| Decoding::Symbol(*symbol));
            }
            index = index.checked_add(count)?;
            first = first.checked_add(count)?.checked_shl(1)?;
            value = value.checked_shl(1)?;
        }
        Some(Decoding::NoSuchCode)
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
    literals_and_lengths: Code,
    distances: Code,
    lengths_built: usize,
}

pub struct DeflateDecoder {
    held: Vec<u8>,
    bit_at: usize,
    state: State,
    last_block: bool,
    pending: Option<Output>,
    history: Vec<u8>,
    history_next: usize,
    produced: u64,
    adler: (u32, u32),
    stopped: Option<DeflateStop>,
    work: WorkMeter,
}

impl DeflateDecoder {
    #[must_use]
    pub fn zlib(work: WorkMeter) -> Self {
        Self {
            held: Vec::new(),
            bit_at: 0,
            state: State::ZlibHeader,
            last_block: false,
            pending: None,
            history: Vec::new(),
            history_next: 0,
            produced: 0,
            adler: (1, 0),
            stopped: None,
            work,
        }
    }

    pub fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, room: usize) -> DeflateDecoded {
        let mut used = 0usize;
        let stop = self.decode_into(input, &mut used, output, room);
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
                match self.emit(pending, output, limit) {
                    Some(rest) => {
                        self.pending = Some(rest);
                        return DeflateStop::OutputFull;
                    }
                    None if output.len() >= limit => {
                        return self.look_ahead(input, used);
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
            match self.next_unit(input, used) {
                None => return DeflateStop::InputShort,
                Some(unit) => {
                    if let Some(stop) = self.take_unit(unit) {
                        return stop;
                    }
                }
            }
        }
    }

    fn look_ahead(&mut self, input: &[u8], used: &mut usize) -> DeflateStop {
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
            let Some(unit) = self.next_unit(input, used) else {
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
                self.history = vec![0; HISTORY_BYTES];
                self.state = State::BlockHeader;
                None
            }
            Unit::Output(output) => {
                self.pending = Some(output);
                None
            }
            Unit::EndOfBlock => {
                self.state = self.after_the_block();
                None
            }
            Unit::BlockStarted(state) => {
                if self.block_refused(&state) {
                    return Some(self.stop(DeflateStop::WorkSpent));
                }
                self.state = state;
                None
            }
            Unit::StreamEnded => Some(self.stop(DeflateStop::StreamEnd)),
            Unit::Corrupt => Some(self.stop(DeflateStop::Corrupt)),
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

    fn reachable(&self) -> u64 {
        self.produced
            .min(u64::try_from(HISTORY_BYTES).unwrap_or(u64::MAX))
    }

    fn block_refused(&self, state: &State) -> bool {
        let tables_refused = match state {
            State::Dynamic(codes) => self
                .work
                .charge_setup_within_the_budget(SetupWork::SortedCodeTable {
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

    fn next_unit(&mut self, input: &[u8], used: &mut usize) -> Option<Unit> {
        let unread = input.get(*used..).unwrap_or_default();
        let mut bits = Bits {
            held: &self.held,
            input: unread,
            at: self.bit_at,
        };
        let unit = match &self.state {
            State::ZlibHeader => Self::zlib_header(&mut bits),
            State::BlockHeader => Self::block_header(&mut bits, &mut self.last_block),
            State::Fixed => match FIXED_CODES.as_ref() {
                Some(codes) => Self::coded(&mut bits, codes, self.reachable()),
                None => Some(Unit::Corrupt),
            },
            State::Dynamic(codes) => Self::coded(&mut bits, codes, self.reachable()),
            State::Trailer => Self::trailer(&mut bits, self.adler),
            State::StoredData { .. } => Some(Unit::Corrupt),
        };
        let touched = bits.touched();
        let bit_at = bits.at;
        if matches!(self.state, State::BlockHeader) && self.header_read_refused(bit_at) {
            return Some(Unit::WorkSpent);
        }
        let Some(unit) = unit else {
            self.hold_all(unread, used);
            return None;
        };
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
            bits.bits(32)?;
            return Some(Unit::NeedsADictionary);
        }
        Some(Unit::HeaderRead)
    }

    fn block_header(bits: &mut Bits<'_>, last_block: &mut bool) -> Option<Unit> {
        let last = bits.bit()? == 1;
        let kind = bits.bits(2)?;
        let state = match kind {
            STORED_BLOCK => {
                bits.skip_to_a_byte_boundary();
                let low = u16::from(bits.whole_byte()?);
                let high = u16::from(bits.whole_byte()?);
                let complement_low = u16::from(bits.whole_byte()?);
                let complement_high = u16::from(bits.whole_byte()?);
                let length = low | (high << 8);
                let complement = complement_low | (complement_high << 8);
                if length != !complement {
                    return Some(Unit::Corrupt);
                }
                State::StoredData { left: length }
            }
            FIXED_BLOCK => State::Fixed,
            DYNAMIC_BLOCK => match Self::dynamic_codes(bits)? {
                DynamicCodes::Read(codes) => State::Dynamic(Box::new(codes)),
                DynamicCodes::Invalid => return Some(Unit::Corrupt),
            },
            _ => return Some(Unit::Corrupt),
        };
        *last_block = last;
        Some(Unit::BlockStarted(state))
    }

    fn dynamic_codes(bits: &mut Bits<'_>) -> Option<DynamicCodes> {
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
        let Some(code_lengths) = Code::built(&code_length_lengths, CodeKind::CodeLengths) else {
            return Some(DynamicCodes::Invalid);
        };
        let total = literal_length_count.checked_add(distance_count)?;
        let mut lengths: Vec<u8> = Vec::with_capacity(total);
        while lengths.len() < total {
            let Decoding::Symbol(symbol) = bits.decoded(&code_lengths)? else {
                return Some(DynamicCodes::Invalid);
            };
            let (repeated, times) = match symbol {
                REPEAT_PREVIOUS => {
                    let Some(previous) = lengths.last().copied() else {
                        return Some(DynamicCodes::Invalid);
                    };
                    (previous, bits.bits(2)?.checked_add(3)?)
                }
                REPEAT_ZERO_SHORT => (0, bits.bits(3)?.checked_add(3)?),
                REPEAT_ZERO_LONG => (0, bits.bits(7)?.checked_add(11)?),
                length => (u8::try_from(length).ok()?, 1),
            };
            let times = usize::try_from(times).ok()?;
            if lengths.len().checked_add(times)? > total {
                return Some(DynamicCodes::Invalid);
            }
            lengths.extend(std::iter::repeat_n(repeated, times));
        }
        let (literal_lengths, distance_lengths) = lengths.split_at(literal_length_count);
        if literal_lengths.get(usize::from(END_OF_BLOCK)).copied() == Some(0) {
            return Some(DynamicCodes::Invalid);
        }
        let literals_and_lengths = Code::built(literal_lengths, CodeKind::LiteralsAndLengths);
        let distances = Code::built(distance_lengths, CodeKind::Distances);
        Some(match literals_and_lengths.zip(distances) {
            Some((literals_and_lengths, distances)) => DynamicCodes::Read(Codes {
                literals_and_lengths,
                distances,
                lengths_built: CODE_LENGTH_CODES.saturating_add(total),
            }),
            None => DynamicCodes::Invalid,
        })
    }

    fn coded(bits: &mut Bits<'_>, codes: &Codes, reachable: u64) -> Option<Unit> {
        let Decoding::Symbol(symbol) = bits.decoded(&codes.literals_and_lengths)? else {
            return Some(Unit::Corrupt);
        };
        if symbol < END_OF_BLOCK {
            return Some(Unit::Output(Output::Literal(u8::try_from(symbol).ok()?)));
        }
        if symbol == END_OF_BLOCK {
            return Some(Unit::EndOfBlock);
        }
        if symbol > LAST_LENGTH_SYMBOL {
            return Some(Unit::Corrupt);
        }
        let at = usize::from(symbol.checked_sub(FIRST_LENGTH_SYMBOL)?);
        let extra = bits.bits(*LENGTH_EXTRA_BITS.get(at)?)?;
        let length = LENGTH_BASES
            .get(at)?
            .checked_add(u16::try_from(extra).ok()?)?;
        let Decoding::Symbol(distance_symbol) = bits.decoded(&codes.distances)? else {
            return Some(Unit::Corrupt);
        };
        if distance_symbol >= DISTANCE_SYMBOLS_USED {
            return Some(Unit::Corrupt);
        }
        let at = usize::from(distance_symbol);
        let extra = bits.bits(*DISTANCE_EXTRA_BITS.get(at)?)?;
        let distance = DISTANCE_BASES.get(at)?.checked_add(extra)?;
        if u64::from(distance) > reachable {
            return Some(Unit::Corrupt);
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
        let mut left = left;
        while left > 0 {
            if output.len() >= limit {
                self.state = State::StoredData { left };
                return Some(DeflateStop::OutputFull);
            }
            let byte = if let Some(byte) = self.held.get(self.bit_at / 8).copied() {
                self.bit_at = self.bit_at.saturating_add(8);
                self.compact();
                byte
            } else if let Some(byte) = input.get(*used).copied() {
                *used = used.saturating_add(1);
                byte
            } else {
                self.state = State::StoredData { left };
                return Some(DeflateStop::InputShort);
            };
            self.keep(byte, output);
            left = left.saturating_sub(1);
        }
        self.state = self.after_the_block();
        if output.len() >= limit {
            return Some(self.look_ahead(input, used));
        }
        None
    }

    fn emit(&mut self, pending: Output, output: &mut Vec<u8>, limit: usize) -> Option<Output> {
        match pending {
            Output::Literal(byte) => {
                if output.len() >= limit {
                    return Some(pending);
                }
                self.keep(byte, output);
                None
            }
            Output::Copy { distance, mut left } => {
                while left > 0 {
                    if output.len() >= limit {
                        return Some(Output::Copy { distance, left });
                    }
                    let byte = self.back(distance).unwrap_or(0);
                    self.keep(byte, output);
                    left = left.saturating_sub(1);
                }
                None
            }
        }
    }

    fn back(&self, distance: u32) -> Option<u8> {
        let size = self.history.len();
        let distance = usize::try_from(distance).ok()?;
        let at = self
            .history_next
            .checked_add(size)?
            .checked_sub(distance)?
            .checked_rem(size)?;
        self.history.get(at).copied()
    }

    fn keep(&mut self, byte: u8, output: &mut Vec<u8>) {
        if let Some(slot) = self.history.get_mut(self.history_next) {
            *slot = byte;
        }
        self.history_next = self
            .history_next
            .saturating_add(1)
            .checked_rem(self.history.len())
            .unwrap_or(0);
        self.produced = self.produced.saturating_add(1);
        let (low, high) = self.adler;
        let low = low.saturating_add(u32::from(byte)) % ADLER_MODULUS;
        let high = high.saturating_add(low) % ADLER_MODULUS;
        self.adler = (low, high);
        output.push(byte);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::{DeflateDecoder, DeflateStop};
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
        let text: Vec<u8> = (0..4000u32)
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
