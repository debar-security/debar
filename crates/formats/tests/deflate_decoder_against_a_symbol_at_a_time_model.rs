#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::io::Write as _;

use debar_formats::{DeflateDecoder, DeflateStop};
use debar_matching::WorkMeter;
use flate2::Compression;
use flate2::write::ZlibEncoder;

const CODE_LENGTH_ORDER: [usize; 19] = [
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
const WINDOW: usize = 32 * 1024;
const CASES: u64 = 400;

struct Code {
    counts: [i32; 16],
    symbols: Vec<u16>,
}

impl Code {
    fn built(lengths: &[u8], code_lengths: bool) -> Option<Self> {
        let mut counts = [0i32; 16];
        for length in lengths {
            counts[usize::from(*length)] += 1;
        }
        counts[0] = 0;
        let longest = counts.iter().rposition(|count| *count > 0).unwrap_or(0);
        let mut left = 1i32;
        for count in &counts[1..] {
            left = left * 2 - count;
            if left < 0 {
                return None;
            }
        }
        if left > 0 && longest > 0 && (code_lengths || longest != 1) {
            return None;
        }
        let mut coded: Vec<(u8, u16)> = (0..lengths.len())
            .filter(|symbol| lengths[*symbol] > 0)
            .map(|symbol| (lengths[symbol], symbol as u16))
            .collect();
        coded.sort_by_key(|(length, _)| *length);
        Some(Self {
            counts,
            symbols: coded.into_iter().map(|(_, symbol)| symbol).collect(),
        })
    }

    fn fixed() -> (Self, Self) {
        let mut lengths = [8u8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        (
            Self::built(&lengths, false).unwrap(),
            Self::built(&[5; 32], false).unwrap(),
        )
    }
}

struct Bits<'a> {
    held: &'a [u8],
    input: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn byte(&self, index: usize) -> Option<u8> {
        if index < self.held.len() {
            Some(self.held[index])
        } else {
            self.input.get(index - self.held.len()).copied()
        }
    }

    fn bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0;
        for place in 0..count {
            let bit = (self.byte(self.at / 8)? >> (self.at % 8)) & 1;
            self.at += 1;
            value |= u32::from(bit) << place;
        }
        Some(value)
    }

    fn whole_byte(&mut self) -> Option<u8> {
        let byte = self.byte(self.at / 8)?;
        self.at += 8;
        Some(byte)
    }

    fn decoded(&mut self, code: &Code) -> Option<Result<u16, NoSuchCode>> {
        let (mut value, mut first, mut index) = (0i32, 0i32, 0i32);
        for count in &code.counts[1..] {
            value |= i32::try_from(self.bits(1)?).unwrap();
            if value - first < *count {
                let at = usize::try_from(index + value - first).unwrap();
                return Some(code.symbols.get(at).copied().ok_or(NoSuchCode));
            }
            index += count;
            first = (first + count) << 1;
            value <<= 1;
        }
        Some(Err(NoSuchCode))
    }
}

struct NoSuchCode;

struct Invalid;

enum State {
    ZlibHeader,
    BlockHeader,
    Stored(u16),
    Coded(Box<(Code, Code)>),
    Trailer,
}

enum Unit {
    HeaderRead,
    Literal(u8),
    Copy(u32, u16),
    EndOfBlock,
    Started(State),
    Stop(DeflateStop),
}

enum Pending {
    Literal(u8),
    Copy(u32, u16),
}

struct SymbolAtATime {
    held: Vec<u8>,
    bit_at: usize,
    state: State,
    last: bool,
    pending: Option<Pending>,
    history: Vec<u8>,
    produced: usize,
    adler: (u32, u32),
    stopped: Option<DeflateStop>,
}

impl SymbolAtATime {
    fn new() -> Self {
        Self {
            held: Vec::new(),
            bit_at: 0,
            state: State::ZlibHeader,
            last: false,
            pending: None,
            history: Vec::new(),
            produced: 0,
            adler: (1, 0),
            stopped: None,
        }
    }

    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, room: usize) -> (usize, DeflateStop) {
        let mut used = 0;
        let stop = self.decode_into(input, &mut used, output, room);
        (used, stop)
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
        let limit = output.len() + room;
        loop {
            if let Some(pending) = self.pending.take() {
                if let Some(rest) = self.emit(pending, output, limit) {
                    self.pending = Some(rest);
                    return DeflateStop::OutputFull;
                }
                if output.len() >= limit {
                    return self.look_ahead(input, used);
                }
            }
            if let State::Stored(left) = self.state {
                if let Some(stop) = self.copy_stored(left, input, used, output, limit) {
                    return stop;
                }
                continue;
            }
            match self.next_unit(input, used) {
                None => return DeflateStop::InputShort,
                Some(unit) => {
                    if let Some(stop) = self.take(unit) {
                        return stop;
                    }
                }
            }
        }
    }

    fn look_ahead(&mut self, input: &[u8], used: &mut usize) -> DeflateStop {
        loop {
            match self.state {
                State::Stored(0) => {
                    self.state = self.after_the_block();
                    continue;
                }
                State::Stored(_) => return DeflateStop::OutputFull,
                _ => {}
            }
            let Some(unit) = self.next_unit(input, used) else {
                return DeflateStop::InputShort;
            };
            let was_output = matches!(unit, Unit::Literal(_) | Unit::Copy(..));
            if let Some(stop) = self.take(unit) {
                return stop;
            }
            if was_output {
                return DeflateStop::OutputFull;
            }
        }
    }

    fn take(&mut self, unit: Unit) -> Option<DeflateStop> {
        match unit {
            Unit::HeaderRead => {
                self.history = vec![0; WINDOW];
                self.state = State::BlockHeader;
            }
            Unit::Literal(byte) => self.pending = Some(Pending::Literal(byte)),
            Unit::Copy(distance, length) => self.pending = Some(Pending::Copy(distance, length)),
            Unit::EndOfBlock => self.state = self.after_the_block(),
            Unit::Started(state) => self.state = state,
            Unit::Stop(stop) => {
                self.stopped = Some(stop);
                return Some(stop);
            }
        }
        None
    }

    const fn after_the_block(&self) -> State {
        if self.last {
            State::Trailer
        } else {
            State::BlockHeader
        }
    }

    fn next_unit(&mut self, input: &[u8], used: &mut usize) -> Option<Unit> {
        let unread = &input[*used..];
        let mut bits = Bits {
            held: &self.held,
            input: unread,
            at: self.bit_at,
        };
        let reachable = self.produced.min(WINDOW);
        let unit = match &self.state {
            State::ZlibHeader => zlib_header(&mut bits),
            State::BlockHeader => block_header(&mut bits, &mut self.last),
            State::Coded(codes) => coded(&mut bits, codes, reachable),
            State::Trailer => trailer(&mut bits, self.adler),
            State::Stored(_) => Some(Unit::Stop(DeflateStop::Corrupt)),
        };
        let (touched, at) = (bits.at.div_ceil(8), bits.at);
        let Some(unit) = unit else {
            self.held.extend_from_slice(unread);
            *used += unread.len();
            return None;
        };
        let from_input = touched.saturating_sub(self.held.len()).min(unread.len());
        self.held.extend_from_slice(&unread[..from_input]);
        *used += from_input;
        self.bit_at = at;
        let whole = (self.bit_at / 8).min(self.held.len());
        self.held.drain(..whole);
        self.bit_at -= whole * 8;
        Some(unit)
    }

    fn copy_stored(
        &mut self,
        mut left: u16,
        input: &[u8],
        used: &mut usize,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Option<DeflateStop> {
        while left > 0 {
            if output.len() >= limit {
                self.state = State::Stored(left);
                return Some(DeflateStop::OutputFull);
            }
            let byte = if let Some(byte) = self.held.get(self.bit_at / 8).copied() {
                self.bit_at += 8;
                let whole = self.bit_at / 8;
                self.held.drain(..whole);
                self.bit_at -= whole * 8;
                byte
            } else if let Some(byte) = input.get(*used).copied() {
                *used += 1;
                byte
            } else {
                self.state = State::Stored(left);
                return Some(DeflateStop::InputShort);
            };
            self.keep(byte, output);
            left -= 1;
        }
        self.state = self.after_the_block();
        if output.len() >= limit {
            return Some(self.look_ahead(input, used));
        }
        None
    }

    fn emit(&mut self, pending: Pending, output: &mut Vec<u8>, limit: usize) -> Option<Pending> {
        match pending {
            Pending::Literal(byte) => {
                if output.len() >= limit {
                    return Some(pending);
                }
                self.keep(byte, output);
                None
            }
            Pending::Copy(distance, mut left) => {
                while left > 0 {
                    if output.len() >= limit {
                        return Some(Pending::Copy(distance, left));
                    }
                    let at = (self.produced + WINDOW - distance as usize) % WINDOW;
                    self.keep(self.history[at], output);
                    left -= 1;
                }
                None
            }
        }
    }

    fn keep(&mut self, byte: u8, output: &mut Vec<u8>) {
        self.history[self.produced % WINDOW] = byte;
        self.produced += 1;
        let low = (self.adler.0 + u32::from(byte)) % 65_521;
        self.adler = (low, (self.adler.1 + low) % 65_521);
        output.push(byte);
    }
}

fn zlib_header(bits: &mut Bits<'_>) -> Option<Unit> {
    let method = bits.bits(8)? as u16;
    let flags = bits.bits(8)? as u16;
    if !(method * 256 + flags).is_multiple_of(31) || method & 0x0f != 8 || (method >> 4) + 8 > 15 {
        return Some(Unit::Stop(DeflateStop::Corrupt));
    }
    if flags & 0x20 != 0 {
        bits.bits(32)?;
        return Some(Unit::Stop(DeflateStop::NeedsADictionary));
    }
    Some(Unit::HeaderRead)
}

fn block_header(bits: &mut Bits<'_>, last_block: &mut bool) -> Option<Unit> {
    let last = bits.bits(1)? == 1;
    let state = match bits.bits(2)? {
        0 => {
            bits.at = bits.at.next_multiple_of(8);
            let mut four = [0u16; 4];
            for byte in &mut four {
                *byte = u16::from(bits.whole_byte()?);
            }
            let length = four[0] | (four[1] << 8);
            if length != !(four[2] | (four[3] << 8)) {
                return Some(Unit::Stop(DeflateStop::Corrupt));
            }
            State::Stored(length)
        }
        1 => State::Coded(Box::new(Code::fixed())),
        2 => match dynamic_codes(bits)? {
            Ok(codes) => State::Coded(Box::new(codes)),
            Err(Invalid) => return Some(Unit::Stop(DeflateStop::Corrupt)),
        },
        _ => return Some(Unit::Stop(DeflateStop::Corrupt)),
    };
    *last_block = last;
    Some(Unit::Started(state))
}

fn dynamic_codes(bits: &mut Bits<'_>) -> Option<Result<(Code, Code), Invalid>> {
    let literals = bits.bits(5)? as usize + 257;
    let distances = bits.bits(5)? as usize + 1;
    let code_lengths = bits.bits(4)? as usize + 4;
    if literals > 286 || distances > 30 {
        return Some(Err(Invalid));
    }
    let mut code_length_lengths = [0u8; 19];
    for at in &CODE_LENGTH_ORDER[..code_lengths] {
        code_length_lengths[*at] = bits.bits(3)? as u8;
    }
    let Some(code_length_code) = Code::built(&code_length_lengths, true) else {
        return Some(Err(Invalid));
    };
    let total = literals + distances;
    let mut lengths: Vec<u8> = Vec::new();
    while lengths.len() < total {
        let Ok(symbol) = bits.decoded(&code_length_code)? else {
            return Some(Err(Invalid));
        };
        let (repeated, times) = match symbol {
            16 => {
                let Some(previous) = lengths.last().copied() else {
                    return Some(Err(Invalid));
                };
                (previous, bits.bits(2)? + 3)
            }
            17 => (0, bits.bits(3)? + 3),
            18 => (0, bits.bits(7)? + 11),
            length => (length as u8, 1),
        };
        if lengths.len() + times as usize > total {
            return Some(Err(Invalid));
        }
        lengths.extend(std::iter::repeat_n(repeated, times as usize));
    }
    if lengths[256] == 0 {
        return Some(Err(Invalid));
    }
    let literal_code = Code::built(&lengths[..literals], false);
    let distance_code = Code::built(&lengths[literals..], false);
    Some(literal_code.zip(distance_code).ok_or(Invalid))
}

fn coded(
    bits: &mut Bits<'_>,
    (literals, distances): &(Code, Code),
    reachable: usize,
) -> Option<Unit> {
    let Ok(symbol) = bits.decoded(literals)? else {
        return Some(Unit::Stop(DeflateStop::Corrupt));
    };
    if symbol < 256 {
        return Some(Unit::Literal(symbol as u8));
    }
    if symbol == 256 {
        return Some(Unit::EndOfBlock);
    }
    if symbol > 285 {
        return Some(Unit::Stop(DeflateStop::Corrupt));
    }
    let at = usize::from(symbol - 257);
    let length = LENGTH_BASES[at] + bits.bits(LENGTH_EXTRA_BITS[at])? as u16;
    let Ok(distance_symbol) = bits.decoded(distances)? else {
        return Some(Unit::Stop(DeflateStop::Corrupt));
    };
    if distance_symbol >= 30 {
        return Some(Unit::Stop(DeflateStop::Corrupt));
    }
    let at = usize::from(distance_symbol);
    let distance = DISTANCE_BASES[at] + bits.bits(DISTANCE_EXTRA_BITS[at])?;
    if distance as usize > reachable {
        return Some(Unit::Stop(DeflateStop::Corrupt));
    }
    Some(Unit::Copy(distance, length))
}

fn trailer(bits: &mut Bits<'_>, (low, high): (u32, u32)) -> Option<Unit> {
    bits.at = bits.at.next_multiple_of(8);
    let mut stored = 0u32;
    for _ in 0..4 {
        stored = (stored << 8) | u32::from(bits.whole_byte()?);
    }
    Some(Unit::Stop(if stored == (high << 16) | low {
        DeflateStop::StreamEnd
    } else {
        DeflateStop::Corrupt
    }))
}

struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> usize {
        (self.next() % bound.max(1)) as usize
    }
}

fn body(sequence: &mut Sequence) -> Vec<u8> {
    let length = sequence.below(90_000);
    let mut body = Vec::with_capacity(length);
    while body.len() < length {
        match sequence.below(4) {
            0 => body.push(sequence.below(256) as u8),
            1 => {
                let byte = sequence.below(256) as u8;
                let run = sequence.below(600);
                body.extend(std::iter::repeat_n(byte, run));
            }
            2 if !body.is_empty() => {
                let back = sequence.below(body.len().min(40_000) as u64);
                let start = body.len() - 1 - back;
                for at in 0..sequence.below(300) {
                    body.push(body[start + at % (back + 1)]);
                }
            }
            _ => body.extend_from_slice(format!("word {} ", sequence.below(1000)).as_bytes()),
        }
    }
    body.truncate(length);
    body
}

struct BitWriter {
    bytes: Vec<u8>,
    at: usize,
}

impl BitWriter {
    fn put(&mut self, value: u32, count: u32) {
        for place in 0..count {
            if self.at.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let last = self.bytes.len() - 1;
            self.bytes[last] |= (((value >> place) & 1) as u8) << (self.at % 8);
            self.at += 1;
        }
    }

    fn put_code(&mut self, code: u32, length: u32) {
        for place in (0..length).rev() {
            self.put((code >> place) & 1, 1);
        }
    }
}

fn canonical(lengths: &[u8]) -> Vec<(u32, u32)> {
    let mut counts = [0u32; 16];
    for length in lengths {
        counts[usize::from(*length)] += 1;
    }
    counts[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0;
    for bits in 1..16 {
        code = (code + counts[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|length| {
            let length = usize::from(*length);
            let code = next[length];
            next[length] += 1;
            (code, length as u32)
        })
        .collect()
}

fn long_code_stream(sequence: &mut Sequence) -> Vec<u8> {
    let mut literal_lengths = vec![15u8; 256];
    literal_lengths.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    let distance_lengths = [1u8];
    let literal_codes = canonical(&literal_lengths);
    let mut writer = BitWriter {
        bytes: vec![0x78, 0x01],
        at: 16,
    };
    let mut body = Vec::new();
    let blocks = 1 + sequence.below(3);
    for block in 0..blocks {
        writer.put(u32::from(block + 1 == blocks), 1);
        writer.put(2, 2);
        writer.put(6, 5);
        writer.put(0, 5);
        writer.put(15, 4);
        let mut code_length_lengths = [0u8; 19];
        code_length_lengths[..16].fill(4);
        for at in CODE_LENGTH_ORDER {
            writer.put(u32::from(code_length_lengths[at]), 3);
        }
        let code_length_codes = canonical(&code_length_lengths);
        for length in literal_lengths.iter().chain(&distance_lengths) {
            let (code, bits) = code_length_codes[usize::from(*length)];
            writer.put_code(code, bits);
        }
        for _ in 0..sequence.below(20_000) {
            let symbol = if body.len() >= 2 && sequence.below(4) == 0 {
                257 + sequence.below(6)
            } else {
                sequence.below(256)
            };
            let (code, bits) = literal_codes[symbol];
            writer.put_code(code, bits);
            if symbol > 256 {
                writer.put_code(0, 1);
                let length = symbol - 254;
                for _ in 0..length {
                    body.push(body[body.len() - 1]);
                }
            } else {
                body.push(symbol as u8);
            }
        }
        let (code, bits) = literal_codes[256];
        writer.put_code(code, bits);
    }
    let mut stream = writer.bytes;
    stream.extend_from_slice(&adler(&body).to_be_bytes());
    stream
}

fn adler(bytes: &[u8]) -> u32 {
    let (low, high) = bytes.iter().fold((1u32, 0u32), |(low, high), byte| {
        let low = (low + u32::from(*byte)) % 65_521;
        (low, (high + low) % 65_521)
    });
    (high << 16) | low
}

fn flate2_stream(sequence: &mut Sequence) -> Vec<u8> {
    let body = body(sequence);
    let level = sequence.below(10) as u32;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(level));
    let mut written = 0;
    while written < body.len() {
        let next = (written + sequence.below(30_000) + 1).min(body.len());
        encoder.write_all(&body[written..next]).unwrap();
        if sequence.below(3) == 0 {
            encoder.flush().unwrap();
        }
        written = next;
    }
    encoder.finish().unwrap()
}

fn whole_cut_or_corrupted(sequence: &mut Sequence, mut stream: Vec<u8>) -> Vec<u8> {
    match sequence.below(4) {
        1 => stream.truncate(sequence.below(stream.len() as u64)),
        2 if !stream.is_empty() => {
            for _ in 0..=sequence.below(4) {
                let at = sequence.below(stream.len() as u64);
                stream[at] ^= 1 << sequence.below(8);
            }
        }
        3 if stream.len() > 2 => {
            let at = 2 + sequence.below(stream.len() as u64 - 2);
            stream[at..].iter_mut().for_each(|byte| *byte = !*byte);
        }
        _ => {}
    }
    stream
}

#[derive(Debug, PartialEq, Eq)]
struct Call {
    used: usize,
    stop: DeflateStop,
    output: Vec<u8>,
}

fn calls(
    stream: &[u8],
    pieces: &[usize],
    rooms: &[usize],
    mut decode: impl FnMut(&[u8], &mut Vec<u8>, usize) -> (usize, DeflateStop),
) -> Vec<Call> {
    let mut calls = Vec::new();
    let mut held = Vec::new();
    let mut fed = 0;
    for call in 0.. {
        if fed < stream.len() {
            let end = (fed + pieces[call % pieces.len()]).min(stream.len());
            held.extend_from_slice(&stream[fed..end]);
            fed = end;
        }
        let mut output = vec![0xa5; call % 3];
        let before = output.len();
        let (used, stop) = decode(&held, &mut output, rooms[call % rooms.len()]);
        held.drain(..used);
        calls.push(Call {
            used,
            stop,
            output: output.split_off(before),
        });
        let more_input = fed < stream.len();
        match stop {
            DeflateStop::OutputFull => {}
            DeflateStop::InputShort if more_input => {}
            _ => return calls,
        }
    }
    calls
}

#[test]
fn the_decoder_uses_input_and_gives_output_call_by_call_as_a_symbol_at_a_time_decoder_does() {
    let mut sequence = Sequence(0x6630_0a11_d3c0_de55);
    for case in 0..CASES {
        let stream = if case % 3 == 0 {
            long_code_stream(&mut sequence)
        } else {
            flate2_stream(&mut sequence)
        };
        let stream = whole_cut_or_corrupted(&mut sequence, stream);
        let pieces = [1 + sequence.below(9000), 1 + sequence.below(40)];
        let pieces = &pieces[..=sequence.below(2)];
        let rooms = [1 + sequence.below(9000), 1 + sequence.below(300), 8192];
        let rooms = &rooms[..=sequence.below(3)];

        let mut decoder = DeflateDecoder::zlib(WorkMeter::unlimited());
        let ours = calls(&stream, pieces, rooms, |input, output, room| {
            let step = decoder.decode(input, output, room);
            (step.used, step.stop)
        });
        let mut model = SymbolAtATime::new();
        let modelled = calls(&stream, pieces, rooms, |input, output, room| {
            model.decode(input, output, room)
        });

        let first_difference = ours
            .iter()
            .zip(&modelled)
            .position(|(ours, modelled)| ours != modelled);
        assert!(
            ours.len() == modelled.len() && first_difference.is_none(),
            "case {case} ({} bytes, pieces {pieces:?}, rooms {rooms:?}): {} calls against {}, first differing call {first_difference:?}",
            stream.len(),
            ours.len(),
            modelled.len()
        );
    }
}
