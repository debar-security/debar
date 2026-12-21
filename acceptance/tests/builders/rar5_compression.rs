#![allow(dead_code)]

const MAIN_SYMBOLS: usize = 306;
const DISTANCE_SYMBOLS: usize = 64;
const EXTENDED_DISTANCE_SYMBOLS: usize = 80;
const LOW_DISTANCE_SYMBOLS: usize = 16;
const LENGTH_SYMBOLS: usize = 44;
const LENGTH_CODE_SYMBOLS: usize = 20;
const FILTER_SYMBOL: usize = 256;
const REPEAT_LAST_SYMBOL: usize = 257;
const OLD_DISTANCE_SYMBOL: usize = 258;
const FIRST_LENGTH_SYMBOL: usize = 262;
const LAST_BLOCK: u8 = 0x40;
const TABLES_PRESENT: u8 = 0x80;
const HEADER_CHECK_SEED: u8 = 0x5a;
const ESCAPE_LENGTH: u8 = 15;
const SHORTEST_MATCH: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterKind {
    Delta { channels: u8 },
    E8,
    E8E9,
    Arm,
    Unknown(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Match {
        length: usize,
        distance: u64,
    },
    RepeatLast,
    RepeatOld {
        index: usize,
        length: usize,
    },
    Filter {
        start: u32,
        length: u32,
        kind: FilterKind,
    },
}

#[derive(Debug, Clone)]
pub struct Lengths {
    pub all: Vec<u8>,
    pub distance_symbols: usize,
}

impl Lengths {
    #[must_use]
    pub fn complete() -> Self {
        Self::with_distances(std::iter::repeat_n(6, DISTANCE_SYMBOLS).collect())
    }

    #[must_use]
    pub fn extended() -> Self {
        let mut distances: Vec<u8> = std::iter::repeat_n(6, 48).collect();
        distances.extend(std::iter::repeat_n(7, EXTENDED_DISTANCE_SYMBOLS - 48));
        Self::with_distances(distances)
    }

    fn with_distances(distances: Vec<u8>) -> Self {
        let mut all = Vec::new();
        all.extend(std::iter::repeat_n(8, 206));
        all.extend(std::iter::repeat_n(9, 100));
        let distance_symbols = distances.len();
        all.extend(distances);
        all.extend(std::iter::repeat_n(4, LOW_DISTANCE_SYMBOLS));
        all.extend(std::iter::repeat_n(5, 20));
        all.extend(std::iter::repeat_n(6, 24));
        Self {
            all,
            distance_symbols,
        }
    }

    fn main(&self) -> &[u8] {
        &self.all[..MAIN_SYMBOLS]
    }

    fn distance(&self) -> &[u8] {
        &self.all[MAIN_SYMBOLS..MAIN_SYMBOLS + self.distance_symbols]
    }

    fn low_distance(&self) -> &[u8] {
        let at = MAIN_SYMBOLS + self.distance_symbols;
        &self.all[at..at + LOW_DISTANCE_SYMBOLS]
    }

    fn length(&self) -> &[u8] {
        &self.all[MAIN_SYMBOLS + self.distance_symbols + LOW_DISTANCE_SYMBOLS..]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthsWritten {
    OneByOne,
    WithRuns,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub tokens: Vec<Token>,
    pub tables: Option<(Lengths, LengthsWritten)>,
    pub last: bool,
}

impl Block {
    #[must_use]
    pub fn of(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            tables: Some((Lengths::complete(), LengthsWritten::OneByOne)),
            last: true,
        }
    }

    #[must_use]
    pub fn with_extended_distances(self) -> Self {
        let tables = self
            .tables
            .map(|(_, written)| (Lengths::extended(), written));
        Self { tables, ..self }
    }

    #[must_use]
    pub fn reusing_the_tables(self) -> Self {
        Self {
            tables: None,
            ..self
        }
    }

    #[must_use]
    pub fn with_lengths_written(self, written: LengthsWritten) -> Self {
        let tables = self.tables.map(|(lengths, _)| (lengths, written));
        Self { tables, ..self }
    }

    #[must_use]
    pub fn not_last(self) -> Self {
        Self {
            last: false,
            ..self
        }
    }
}

#[must_use]
pub fn compressed(contents: &[u8]) -> Vec<u8> {
    compressed_blocks(&[Block::of(tokens_for(contents))])
}

#[must_use]
pub fn compressed_with_extended_distances(contents: &[u8]) -> Vec<u8> {
    compressed_blocks(&[Block::of(tokens_for(contents)).with_extended_distances()])
}

#[must_use]
pub fn compressed_blocks_failing_the_header_check_of(blocks: &[Block], index: usize) -> Vec<u8> {
    let mut packed = compressed_blocks(blocks);
    let header_at = compressed_blocks(&blocks[..index]).len();
    packed[header_at + 1] ^= 0xff;
    packed
}

#[must_use]
pub fn with_one_valid_bit_fewer(mut packed: Vec<u8>) -> Vec<u8> {
    let flags = packed[0];
    let size_bytes = usize::from((flags >> 3) & 3) + 1;
    let size = packed[2..2 + size_bytes]
        .iter()
        .rev()
        .fold(0usize, |size, byte| (size << 8) | usize::from(*byte));
    let valid_bits = (size - 1) * 8 + usize::from(flags & 7);
    let new_size = valid_bits.div_ceil(8);
    let new_flags = (flags & !7) | u8::try_from(valid_bits - (new_size - 1) * 8 - 1).unwrap();
    packed[0] = new_flags;
    for (index, slot) in packed[2..2 + size_bytes].iter_mut().enumerate() {
        *slot = u8::try_from((new_size >> (8 * index)) & 0xff).unwrap();
    }
    packed[1] = packed[2..2 + size_bytes]
        .iter()
        .fold(HEADER_CHECK_SEED ^ new_flags, |check, byte| check ^ byte);
    packed
}

const LARGEST_BLOCK_BODY: usize = 0xff_ffff;

#[must_use]
pub fn compressed_blocks(blocks: &[Block]) -> Vec<u8> {
    let mut stream = Vec::new();
    let mut tables: Option<Lengths> = None;
    let mut old = [0u64; 4];
    for block in blocks {
        if let Some((lengths, _)) = &block.tables {
            tables = Some(lengths.clone());
        }
        let lengths = tables.clone().unwrap_or_else(Lengths::complete);
        stream.extend(block_bytes(block, &lengths, &mut old));
    }
    stream
}

fn block_bytes(block: &Block, lengths: &Lengths, old: &mut [u64; 4]) -> Vec<u8> {
    let mut bits = Bits::default();
    if let Some((lengths, written)) = &block.tables {
        write_tables(&mut bits, lengths, *written);
    }
    let codes = Codes::of(lengths);
    for token in &block.tokens {
        write_token(&mut bits, &codes, *token, old);
    }
    let (body, last_byte_bits) = bits.finished();
    assert!(
        body.len() <= LARGEST_BLOCK_BODY,
        "a block body of {} bytes does not fit three size bytes",
        body.len()
    );
    let size = u32::try_from(body.len()).unwrap();
    let size_bytes: Vec<u8> = if size < 0x100 {
        vec![u8::try_from(size).unwrap()]
    } else if size < 0x1_0000 {
        size.to_le_bytes()[..2].to_vec()
    } else {
        size.to_le_bytes()[..3].to_vec()
    };
    let mut flags = u8::try_from(last_byte_bits - 1).unwrap()
        | (u8::try_from(size_bytes.len() - 1).unwrap() << 3);
    if block.last {
        flags |= LAST_BLOCK;
    }
    if block.tables.is_some() {
        flags |= TABLES_PRESENT;
    }
    let check = size_bytes
        .iter()
        .fold(HEADER_CHECK_SEED ^ flags, |check, byte| check ^ byte);
    let mut bytes = vec![flags, check];
    bytes.extend(size_bytes);
    bytes.extend(body);
    bytes
}

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used_in_last: u32,
}

impl Bits {
    fn put(&mut self, value: u64, count: u32) {
        for shift in (0..count).rev() {
            let bit = u8::try_from((value >> shift) & 1).unwrap();
            if self.used_in_last == 0 || self.used_in_last == 8 {
                self.bytes.push(0);
                self.used_in_last = 0;
            }
            let last = self.bytes.last_mut().unwrap();
            *last |= bit << (7 - self.used_in_last);
            self.used_in_last += 1;
        }
    }

    fn finished(self) -> (Vec<u8>, u32) {
        if self.bytes.is_empty() {
            return (Vec::new(), 1);
        }
        (self.bytes, self.used_in_last)
    }
}

struct Code {
    codes: Vec<(u32, u32)>,
}

impl Code {
    fn canonical(lengths: &[u8]) -> Self {
        let mut codes = vec![(0, 0); lengths.len()];
        let mut code = 0u32;
        for length in 1..=15u8 {
            for (symbol, symbol_length) in lengths.iter().enumerate() {
                if *symbol_length == length {
                    codes[symbol] = (code, u32::from(length));
                    code += 1;
                }
            }
            code <<= 1;
        }
        Self { codes }
    }

    fn write(&self, bits: &mut Bits, symbol: usize) {
        let (code, length) = self.codes[symbol];
        assert!(length > 0, "symbol {symbol} has no code");
        bits.put(u64::from(code), length);
    }
}

struct Codes {
    main: Code,
    distance: Code,
    low_distance: Code,
    length: Code,
}

impl Codes {
    fn of(lengths: &Lengths) -> Self {
        Self {
            main: Code::canonical(lengths.main()),
            distance: Code::canonical(lengths.distance()),
            low_distance: Code::canonical(lengths.low_distance()),
            length: Code::canonical(lengths.length()),
        }
    }
}

const LENGTH_CODE_LENGTHS: [u8; LENGTH_CODE_SYMBOLS] =
    [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5];

fn write_tables(bits: &mut Bits, lengths: &Lengths, written: LengthsWritten) {
    for length in LENGTH_CODE_LENGTHS {
        bits.put(u64::from(length), 4);
        if length == ESCAPE_LENGTH {
            bits.put(0, 4);
        }
    }
    let code = Code::canonical(&LENGTH_CODE_LENGTHS);
    let all = &lengths.all;
    let mut at = 0;
    while at < all.len() {
        let length = all[at];
        let run = all[at..].iter().take_while(|next| **next == length).count();
        match written {
            LengthsWritten::WithRuns if length == 0 && run >= 11 => {
                let taken = run.min(138);
                code.write(bits, 19);
                bits.put(u64::try_from(taken - 11).unwrap(), 7);
                at += taken;
            }
            LengthsWritten::WithRuns if length == 0 && run >= 3 => {
                let taken = run.min(10);
                code.write(bits, 18);
                bits.put(u64::try_from(taken - 3).unwrap(), 3);
                at += taken;
            }
            LengthsWritten::WithRuns if at > 0 && all[at - 1] == length && run >= 11 => {
                let taken = run.min(138);
                code.write(bits, 17);
                bits.put(u64::try_from(taken - 11).unwrap(), 7);
                at += taken;
            }
            LengthsWritten::WithRuns if at > 0 && all[at - 1] == length && run >= 3 => {
                let taken = run.min(10);
                code.write(bits, 16);
                bits.put(u64::try_from(taken - 3).unwrap(), 3);
                at += taken;
            }
            _ => {
                code.write(bits, usize::from(length));
                at += 1;
            }
        }
    }
}

fn length_slot(length: usize) -> (usize, u32, u64) {
    let value = length - SHORTEST_MATCH;
    if value < 8 {
        return (value, 0, 0);
    }
    let extra_bits = value.ilog2() - 2;
    let slot = usize::try_from(extra_bits + 1).unwrap() * 4 + ((value >> extra_bits) & 3);
    (
        slot,
        extra_bits,
        u64::try_from(value & ((1 << extra_bits) - 1)).unwrap(),
    )
}

fn write_length(bits: &mut Bits, code: &Code, main_offset: usize, length: usize) {
    let (slot, extra_bits, extra) = length_slot(length);
    code.write(bits, main_offset + slot);
    bits.put(extra, extra_bits);
}

fn length_bonus(distance: u64) -> usize {
    usize::from(distance > 0x100) + usize::from(distance > 0x2000) + usize::from(distance > 0x40000)
}

fn write_token(bits: &mut Bits, codes: &Codes, token: Token, old: &mut [u64; 4]) {
    match token {
        Token::Literal(byte) => codes.main.write(bits, usize::from(byte)),
        Token::Match { length, distance } => {
            let encoded = length - length_bonus(distance);
            assert!(
                encoded >= SHORTEST_MATCH,
                "match too short for its distance"
            );
            write_length(bits, &codes.main, FIRST_LENGTH_SYMBOL, encoded);
            write_distance(bits, codes, distance);
            old.rotate_right(1);
            old[0] = distance;
        }
        Token::RepeatLast => codes.main.write(bits, REPEAT_LAST_SYMBOL),
        Token::RepeatOld { index, length } => {
            codes.main.write(bits, OLD_DISTANCE_SYMBOL + index);
            let (slot, extra_bits, extra) = length_slot(length);
            codes.length.write(bits, slot);
            bits.put(extra, extra_bits);
            let distance = old[index];
            old.copy_within(0..index, 1);
            old[0] = distance;
        }
        Token::Filter {
            start,
            length,
            kind,
        } => {
            codes.main.write(bits, FILTER_SYMBOL);
            write_filter_number(bits, start);
            write_filter_number(bits, length);
            let (kind_code, channels) = match kind {
                FilterKind::Delta { channels } => (0, Some(channels)),
                FilterKind::E8 => (1, None),
                FilterKind::E8E9 => (2, None),
                FilterKind::Arm => (3, None),
                FilterKind::Unknown(kind) => (kind, None),
            };
            bits.put(u64::from(kind_code), 3);
            if let Some(channels) = channels {
                bits.put(u64::from(channels - 1), 5);
            }
        }
    }
}

fn write_filter_number(bits: &mut Bits, value: u32) {
    let bytes = value.to_le_bytes();
    let count = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(1, |last| last + 1);
    bits.put(u64::try_from(count - 1).unwrap(), 2);
    for byte in &bytes[..count] {
        bits.put(u64::from(*byte), 8);
    }
}

fn write_distance(bits: &mut Bits, codes: &Codes, distance: u64) {
    let value = distance - 1;
    if value < 4 {
        codes.distance.write(bits, usize::try_from(value).unwrap());
        return;
    }
    let extra_bits = value.ilog2() - 1;
    let slot = usize::try_from(extra_bits + 1).unwrap() * 2
        + usize::try_from((value >> extra_bits) & 1).unwrap();
    codes.distance.write(bits, slot);
    let extra = value & ((1 << extra_bits) - 1);
    if extra_bits >= 4 {
        bits.put(extra >> 4, extra_bits - 4);
        codes
            .low_distance
            .write(bits, usize::try_from(extra & 15).unwrap());
    } else {
        bits.put(extra, extra_bits);
    }
}

#[must_use]
pub fn tokens_for(contents: &[u8]) -> Vec<Token> {
    const WINDOW: usize = 1 << 16;
    const LONGEST: usize = 0x101;
    let mut tokens = Vec::new();
    let mut last_seen = std::collections::BTreeMap::<[u8; 3], usize>::new();
    let mut at = 0;
    while at < contents.len() {
        let key = contents.get(at..at + 3).map(|key| [key[0], key[1], key[2]]);
        let candidate = key.and_then(|key| last_seen.get(&key).copied());
        if let Some(key) = key {
            last_seen.insert(key, at);
        }
        let found = candidate.filter(|from| at - from <= WINDOW).map(|from| {
            let length = contents[at..]
                .iter()
                .zip(&contents[from..])
                .take(LONGEST)
                .take_while(|(next, earlier)| next == earlier)
                .count();
            (length, u64::try_from(at - from).unwrap())
        });
        match found {
            Some((length, distance)) if length >= 3 + length_bonus(distance) => {
                tokens.push(Token::Match { length, distance });
                for skipped in at + 1..at + length {
                    if let Some(key) = contents.get(skipped..skipped + 3) {
                        last_seen.insert([key[0], key[1], key[2]], skipped);
                    }
                }
                at += length;
            }
            _ => {
                tokens.push(Token::Literal(contents[at]));
                at += 1;
            }
        }
    }
    tokens
}

#[must_use]
pub fn literals(contents: &[u8]) -> Vec<Token> {
    contents.iter().map(|byte| Token::Literal(*byte)).collect()
}
