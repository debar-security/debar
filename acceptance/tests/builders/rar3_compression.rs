#![allow(dead_code)]

const MAIN_SYMBOLS: usize = 299;
const DISTANCE_SYMBOLS: usize = 60;
const LOW_DISTANCE_SYMBOLS: usize = 17;
const LENGTH_SYMBOLS: usize = 28;
const LENGTH_CODE_SYMBOLS: usize = 20;
const ALL_LENGTHS: usize = MAIN_SYMBOLS + DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS + LENGTH_SYMBOLS;
const END_OF_BLOCK_SYMBOL: usize = 256;
const FILTER_SYMBOL: usize = 257;
const REPEAT_LAST_SYMBOL: usize = 258;
const OLD_DISTANCE_SYMBOL: usize = 259;
const SHORT_DISTANCE_SYMBOL: usize = 263;
const FIRST_LENGTH_SYMBOL: usize = 271;
const ESCAPE_LENGTH: u8 = 15;
const LENGTH_BASES: [usize; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LENGTH_EXTRA_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const SHORT_DISTANCE_BASES: [u64; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORT_DISTANCE_EXTRA_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];
const DISTANCE_SLOTS_OF_EACH_WIDTH: [usize; 19] =
    [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Match { length: usize, distance: u64 },
    ShortMatch { distance: u64 },
    RepeatLast,
    RepeatOld { index: usize, length: usize },
    Filter(FilterRecord),
    EndOfFile { new_tables: bool },
    NewTablesNext,
    LowDistanceRepeatedNext,
}

const LOW_DISTANCE_REPEATED: usize = 16;
const LOW_DISTANCE_REPEATS: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LowDistanceCode {
    Written,
    Repeated,
    Skipped,
}

#[derive(Debug, Clone)]
pub struct Lengths {
    pub all: Vec<u8>,
}

impl Lengths {
    #[must_use]
    pub fn complete() -> Self {
        let mut all = Vec::with_capacity(ALL_LENGTHS);
        all.extend(std::iter::repeat_n(8, 213));
        all.extend(std::iter::repeat_n(9, 86));
        all.extend(std::iter::repeat_n(5, 4));
        all.extend(std::iter::repeat_n(6, 56));
        all.extend(std::iter::repeat_n(4, 15));
        all.extend(std::iter::repeat_n(5, 2));
        all.extend(std::iter::repeat_n(4, 4));
        all.extend(std::iter::repeat_n(5, 24));
        assert_eq!(all.len(), ALL_LENGTHS);
        Self { all }
    }

    fn main(&self) -> &[u8] {
        &self.all[..MAIN_SYMBOLS]
    }

    fn distance(&self) -> &[u8] {
        &self.all[MAIN_SYMBOLS..MAIN_SYMBOLS + DISTANCE_SYMBOLS]
    }

    fn low_distance(&self) -> &[u8] {
        let at = MAIN_SYMBOLS + DISTANCE_SYMBOLS;
        &self.all[at..at + LOW_DISTANCE_SYMBOLS]
    }

    fn length(&self) -> &[u8] {
        &self.all[MAIN_SYMBOLS + DISTANCE_SYMBOLS + LOW_DISTANCE_SYMBOLS..]
    }
}

#[derive(Debug, Clone)]
pub struct Block {
    pub tokens: Vec<Token>,
    pub lengths: Lengths,
    pub keeps_the_old_lengths: bool,
    pub ends_with_new_tables: bool,
}

impl Block {
    #[must_use]
    pub fn of(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            lengths: Lengths::complete(),
            keeps_the_old_lengths: false,
            ends_with_new_tables: false,
        }
    }

    #[must_use]
    pub fn keeping_the_old_lengths(self) -> Self {
        Self {
            keeps_the_old_lengths: true,
            ..self
        }
    }

    #[must_use]
    pub fn followed_by_new_tables(self) -> Self {
        Self {
            ends_with_new_tables: true,
            ..self
        }
    }
}

#[derive(Default)]
pub struct Stream {
    bits: Bits,
    old_lengths: Option<Vec<u8>>,
    codes: Option<Codes>,
    old_distances: [u64; 4],
    last_low_distance: u64,
    low_distance_repeated_next: bool,
    low_distance_repeats: usize,
}

impl Stream {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn block(&mut self, block: &Block) -> &mut Self {
        self.bits.align();
        self.bits.put(0, 1);
        self.bits.put(u64::from(block.keeps_the_old_lengths), 1);
        let old = match (&self.old_lengths, block.keeps_the_old_lengths) {
            (Some(old), true) => old.clone(),
            _ => vec![0; ALL_LENGTHS],
        };
        write_lengths(&mut self.bits, &block.lengths.all, &old);
        self.old_lengths = Some(block.lengths.all.clone());
        self.codes = Some(Codes::of(&block.lengths));
        self.low_distance_state_reset();
        for token in &block.tokens {
            self.token(token);
        }
        if block.ends_with_new_tables {
            let codes = self.codes.take().unwrap();
            codes.main.write(&mut self.bits, END_OF_BLOCK_SYMBOL);
            self.bits.put(1, 1);
            self.codes = Some(codes);
        }
        self
    }

    pub fn tokens(&mut self, tokens: &[Token]) -> &mut Self {
        for token in tokens {
            self.token(token);
        }
        self
    }

    pub fn failed_lz_table_header_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.low_distance_state_reset();
        self.table_header_bytes(bytes)
    }

    fn low_distance_state_reset(&mut self) {
        self.last_low_distance = 0;
        self.low_distance_repeated_next = false;
        self.low_distance_repeats = 0;
    }

    pub fn table_header_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.bits.align();
        for byte in bytes {
            self.bits.put(u64::from(*byte), 8);
        }
        self
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.bits.bytes.clone()
    }

    pub fn take_bytes(&mut self) -> Vec<u8> {
        self.bits.align();
        std::mem::take(&mut self.bits.bytes)
    }

    fn token(&mut self, token: &Token) {
        let codes = self.codes.take().unwrap();
        let bits = &mut self.bits;
        match token {
            Token::Literal(byte) => codes.main.write(bits, usize::from(*byte)),
            Token::Match { length, distance } => {
                let encoded = length - 3 - match_length_bonus(*distance);
                let slot = length_slot(encoded);
                codes.main.write(bits, FIRST_LENGTH_SYMBOL + slot);
                bits.put(
                    u64::try_from(encoded - LENGTH_BASES[slot]).unwrap(),
                    LENGTH_EXTRA_BITS[slot],
                );
                let code = if self.low_distance_repeats > 0 {
                    LowDistanceCode::Skipped
                } else if self.low_distance_repeated_next {
                    LowDistanceCode::Repeated
                } else {
                    LowDistanceCode::Written
                };
                if let Some(low) = write_distance(bits, &codes, *distance, code) {
                    match code {
                        LowDistanceCode::Written => self.last_low_distance = low,
                        LowDistanceCode::Repeated => {
                            assert_eq!(low, self.last_low_distance);
                            self.low_distance_repeated_next = false;
                            self.low_distance_repeats = LOW_DISTANCE_REPEATS;
                        }
                        LowDistanceCode::Skipped => {
                            assert_eq!(low, self.last_low_distance);
                            self.low_distance_repeats -= 1;
                        }
                    }
                }
                self.old_distances.rotate_right(1);
                self.old_distances[0] = *distance;
            }
            Token::ShortMatch { distance } => {
                let value = distance - 1;
                let slot = SHORT_DISTANCE_BASES
                    .iter()
                    .rposition(|base| *base <= value)
                    .unwrap();
                codes.main.write(bits, SHORT_DISTANCE_SYMBOL + slot);
                bits.put(
                    value - SHORT_DISTANCE_BASES[slot],
                    SHORT_DISTANCE_EXTRA_BITS[slot],
                );
                self.old_distances.rotate_right(1);
                self.old_distances[0] = *distance;
            }
            Token::RepeatLast => codes.main.write(bits, REPEAT_LAST_SYMBOL),
            Token::RepeatOld { index, length } => {
                let distance = self.old_distances[*index];
                codes.main.write(bits, OLD_DISTANCE_SYMBOL + index);
                let encoded = length - 2;
                let slot = length_slot(encoded);
                codes.length.write(bits, slot);
                bits.put(
                    u64::try_from(encoded - LENGTH_BASES[slot]).unwrap(),
                    LENGTH_EXTRA_BITS[slot],
                );
                self.old_distances.copy_within(0..*index, 1);
                self.old_distances[0] = distance;
            }
            Token::Filter(record) => {
                codes.main.write(bits, FILTER_SYMBOL);
                for byte in record.bytes() {
                    bits.put(u64::from(byte), 8);
                }
            }
            Token::NewTablesNext => {
                codes.main.write(bits, END_OF_BLOCK_SYMBOL);
                bits.put(1, 1);
            }
            Token::LowDistanceRepeatedNext => self.low_distance_repeated_next = true,
            Token::EndOfFile { new_tables } => {
                codes.main.write(bits, END_OF_BLOCK_SYMBOL);
                bits.put(0, 1);
                bits.put(u64::from(*new_tables), 1);
            }
        }
        self.codes = Some(codes);
    }
}

#[must_use]
pub fn compressed(contents: &[u8]) -> Vec<u8> {
    let mut tokens = tokens_for(contents);
    tokens.push(Token::EndOfFile { new_tables: false });
    let mut stream = Stream::new();
    stream.block(&Block::of(tokens));
    stream.take_bytes()
}

#[must_use]
pub fn compressed_blocks(blocks: &[Block]) -> Vec<u8> {
    let mut stream = Stream::new();
    for block in blocks {
        stream.block(block);
    }
    stream.take_bytes()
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

    fn align(&mut self) {
        self.used_in_last = 0;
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

fn write_lengths(bits: &mut Bits, lengths: &[u8], old: &[u8]) {
    for length in LENGTH_CODE_LENGTHS {
        bits.put(u64::from(length), 4);
        if length == ESCAPE_LENGTH {
            bits.put(0, 4);
        }
    }
    let code = Code::canonical(&LENGTH_CODE_LENGTHS);
    for (length, old) in lengths.iter().zip(old) {
        code.write(bits, usize::from(length.wrapping_sub(*old) & 0x0f));
    }
}

fn length_slot(encoded: usize) -> usize {
    LENGTH_BASES
        .iter()
        .rposition(|base| *base <= encoded)
        .unwrap()
}

fn match_length_bonus(distance: u64) -> usize {
    usize::from(distance >= 0x2000) + usize::from(distance >= 0x40000)
}

fn distance_slots() -> Vec<(u64, u32)> {
    let mut slots = Vec::new();
    let mut base = 0u64;
    for (width, count) in DISTANCE_SLOTS_OF_EACH_WIDTH.iter().enumerate() {
        for _ in 0..*count {
            let width = u32::try_from(width).unwrap();
            slots.push((base, width));
            base += 1 << width;
        }
    }
    slots
}

fn write_distance(
    bits: &mut Bits,
    codes: &Codes,
    distance: u64,
    low: LowDistanceCode,
) -> Option<u64> {
    let value = distance - 1;
    let slots = distance_slots();
    let slot = slots.iter().rposition(|(base, _)| *base <= value).unwrap();
    let (base, extra_bits) = slots[slot];
    codes.distance.write(bits, slot);
    let extra = value - base;
    if slot > 9 {
        if extra_bits > 4 {
            bits.put(extra >> 4, extra_bits - 4);
        }
        match low {
            LowDistanceCode::Written => codes
                .low_distance
                .write(bits, usize::try_from(extra & 15).unwrap()),
            LowDistanceCode::Repeated => codes.low_distance.write(bits, LOW_DISTANCE_REPEATED),
            LowDistanceCode::Skipped => {}
        }
        Some(extra & 15)
    } else {
        bits.put(extra, extra_bits);
        None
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
            Some((length, distance)) if length >= 3 + match_length_bonus(distance) => {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardFilter {
    X86Calls,
    X86CallsAndJumps,
    Itanium,
    Delta,
    Picture,
    Audio,
}

impl StandardFilter {
    const fn length_and_crc(self) -> (usize, u32) {
        match self {
            Self::X86Calls => (53, 0xad57_6887),
            Self::X86CallsAndJumps => (57, 0x3cd7_e57e),
            Self::Itanium => (120, 0x3769_893f),
            Self::Delta => (29, 0x0e06_077d),
            Self::Picture => (149, 0x1c2c_5dc8),
            Self::Audio => (216, 0xbc85_e701),
        }
    }

    #[must_use]
    pub fn program(self) -> Vec<u8> {
        let (length, crc) = self.length_and_crc();
        program_of(length, crc)
    }
}

#[must_use]
pub fn program_of(length: usize, wanted_crc: u32) -> Vec<u8> {
    let mut seed = u64::try_from(length).unwrap() * 0x9e37_79b9;
    loop {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let body: Vec<u8> = (0..length - 5)
            .map(|index| u8::try_from((seed >> (index % 56)) & 0xff).unwrap())
            .collect();
        for first in 0..=255u8 {
            let mut code = vec![first];
            code.extend(&body);
            let forged = crc_forged(&code, wanted_crc);
            code.extend(forged);
            if code[1..].iter().fold(0, |sum, byte| sum ^ byte) == first {
                return code;
            }
        }
    }
}

fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (index, entry) in table.iter_mut().enumerate() {
        let mut value = u32::try_from(index).unwrap();
        for _ in 0..8 {
            value = if value & 1 == 1 {
                (value >> 1) ^ 0xedb8_8320
            } else {
                value >> 1
            };
        }
        *entry = value;
    }
    table
}

fn crc_forged(prefix: &[u8], wanted: u32) -> [u8; 4] {
    let table = crc_table();
    let mut state = !prefix.iter().fold(!0u32, |state, byte| {
        (state >> 8) ^ table[usize::from(u8::try_from(state & 0xff).unwrap() ^ byte)]
    });
    state = !state;
    let mut want = !wanted;
    let mut indexes = [0usize; 4];
    for slot in indexes.iter_mut().rev() {
        let index = table
            .iter()
            .position(|entry| entry >> 24 == want >> 24)
            .unwrap();
        *slot = index;
        want = (want ^ table[index]) << 8;
    }
    let mut forged = [0u8; 4];
    for (byte, index) in forged.iter_mut().zip(indexes) {
        *byte = u8::try_from((state ^ u32::try_from(index).unwrap()) & 0xff).unwrap();
        state = (state >> 8) ^ table[usize::from(u8::try_from(state & 0xff).unwrap() ^ *byte)];
    }
    forged
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilterRecord {
    pub number: Option<u32>,
    pub start: u32,
    pub length: Option<u32>,
    pub registers: Vec<(usize, u32)>,
    pub program: Option<Vec<u8>>,
}

impl FilterRecord {
    #[must_use]
    pub fn new_program(program: Vec<u8>, start: u32, length: u32) -> Self {
        Self {
            number: None,
            start,
            length: Some(length),
            registers: Vec::new(),
            program: Some(program),
        }
    }

    #[must_use]
    pub fn with_registers(self, registers: &[(usize, u32)]) -> Self {
        Self {
            registers: registers.to_vec(),
            ..self
        }
    }

    #[must_use]
    pub fn numbered(self, number: u32) -> Self {
        Self {
            number: Some(number),
            ..self
        }
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut flags = 0u8;
        let mut body = Bits::default();
        if let Some(number) = self.number {
            flags |= 0x80;
            put_number(&mut body, number);
        }
        put_number(&mut body, self.start);
        if let Some(length) = self.length {
            flags |= 0x20;
            put_number(&mut body, length);
        }
        if !self.registers.is_empty() {
            flags |= 0x10;
            let mask = self
                .registers
                .iter()
                .fold(0u64, |mask, (register, _)| mask | 1 << register);
            body.put(mask, 7);
            let mut registers = self.registers.clone();
            registers.sort_unstable();
            for (_, value) in registers {
                put_number(&mut body, value);
            }
        }
        if let Some(program) = &self.program {
            put_number(&mut body, u32::try_from(program.len()).unwrap());
            for byte in program {
                body.put(u64::from(*byte), 8);
            }
        }
        let body = body.bytes;
        let mut record = Vec::new();
        match body.len() {
            length @ 1..=6 => record.push(flags | u8::try_from(length - 1).unwrap()),
            length @ 7..=262 => {
                record.push(flags | 6);
                record.push(u8::try_from(length - 7).unwrap());
            }
            length => {
                record.push(flags | 7);
                record.extend(u16::try_from(length).unwrap().to_be_bytes());
            }
        }
        record.extend(body);
        record
    }
}

fn put_number(bits: &mut Bits, value: u32) {
    if value < 16 {
        bits.put(0, 2);
        bits.put(u64::from(value), 4);
    } else if value < 256 {
        bits.put(1, 2);
        bits.put(u64::from(value), 8);
    } else if value < 0x1_0000 {
        bits.put(2, 2);
        bits.put(u64::from(value), 16);
    } else {
        bits.put(3, 2);
        bits.put(u64::from(value), 32);
    }
}
