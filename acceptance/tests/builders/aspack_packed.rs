use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

pub const MARKER: &[u8] = b"DEBARASPACKMARKER";
const STORED_MARKER: &[u8] = b"DEBARASPACKSTORE!";
const IMAGE_BASE: u32 = 0x40_0000;
const ENTRY_BYTES: [u8; 8] = [0x60, 0xe8, 0x03, 0x00, 0x00, 0x00, 0xe9, 0xeb];
const VERSION_MARKER: [u8; 6] = [0x68, 0x00, 0x00, 0x00, 0x00, 0xc3];
const CODED_LENGTHS: usize = 757;
const TOKEN_SYMBOLS: usize = 721;
const LONGEST_CODE: u32 = 15;
const UNSIZED: u32 = 0xffff_fef2;

pub const SAMPLE_TABLE: [u8; 0x72] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0c, 0x0e, 0x10, 0x14, 0x18, 0x1c,
    0x20, 0x28, 0x30, 0x38, 0x40, 0x50, 0x60, 0x70, 0x80, 0xa0, 0xc0, 0xe0, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02, 0x03, 0x03, 0x03, 0x03,
    0x04, 0x04, 0x04, 0x04, 0x05, 0x05, 0x05, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x02,
    0x03, 0x03, 0x04, 0x04, 0x05, 0x05, 0x06, 0x06, 0x07, 0x07, 0x08, 0x08, 0x09, 0x09, 0x0a, 0x0a,
    0x0b, 0x0b, 0x0c, 0x0c, 0x0d, 0x0d, 0x0e, 0x0e, 0x0f, 0x0f, 0x10, 0x10, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12,
    0x12, 0x12,
];

pub struct PythonRandom {
    state: [u32; 624],
    index: usize,
}

impl PythonRandom {
    pub fn new(seed: u32) -> Self {
        let mut random = Self {
            state: [0; 624],
            index: 624,
        };
        random.state[0] = 19_650_218;
        for at in 1..624 {
            let before = random.state[at - 1];
            random.state[at] = 1_812_433_253u32
                .wrapping_mul(before ^ (before >> 30))
                .wrapping_add(at as u32);
        }
        let mut at = 1usize;
        for _ in 0..624 {
            let before = random.state[at - 1];
            random.state[at] = (random.state[at]
                ^ (before ^ (before >> 30)).wrapping_mul(1_664_525))
            .wrapping_add(seed);
            at += 1;
            if at >= 624 {
                random.state[0] = random.state[623];
                at = 1;
            }
        }
        for _ in 0..623 {
            let before = random.state[at - 1];
            random.state[at] = (random.state[at]
                ^ (before ^ (before >> 30)).wrapping_mul(1_566_083_941))
            .wrapping_sub(at as u32);
            at += 1;
            if at >= 624 {
                random.state[0] = random.state[623];
                at = 1;
            }
        }
        random.state[0] = 0x8000_0000;
        random
    }

    fn next_word(&mut self) -> u32 {
        if self.index >= 624 {
            for at in 0..624 {
                let joined =
                    (self.state[at] & 0x8000_0000) | (self.state[(at + 1) % 624] & 0x7fff_ffff);
                let mut next = self.state[(at + 397) % 624] ^ (joined >> 1);
                if joined & 1 == 1 {
                    next ^= 0x9908_b0df;
                }
                self.state[at] = next;
            }
            self.index = 0;
        }
        let mut value = self.state[self.index];
        self.index += 1;
        value ^= value >> 11;
        value ^= (value << 7) & 0x9d2c_5680;
        value ^= (value << 15) & 0xefc6_0000;
        value ^ (value >> 18)
    }

    fn below(&mut self, bound: u32) -> u32 {
        let bits = 32 - bound.leading_zeros();
        loop {
            let value = self.next_word() >> (32 - bits);
            if value < bound {
                return value;
            }
        }
    }

    pub fn range(&mut self, start: u32, stop: u32) -> u32 {
        start + self.below(stop - start)
    }

    fn choice<'w>(&mut self, words: &[&'w [u8]]) -> &'w [u8] {
        words[self.below(words.len() as u32) as usize]
    }
}

fn random_bytes(count: usize, seed: u32) -> Vec<u8> {
    let mut random = PythonRandom::new(seed);
    (0..count).map(|_| random.range(0, 256) as u8).collect()
}

fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

fn round_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn canonical(lengths: &[u32]) -> HashMap<usize, (u32, u32)> {
    let mut codes = HashMap::new();
    let mut code = 0u32;
    for length in 1..=LONGEST_CODE {
        for (symbol, &found) in lengths.iter().enumerate() {
            if found == length {
                codes.insert(symbol, (code, length));
                code += 1;
            }
        }
        code <<= 1;
    }
    codes
}

fn flat(used: &[usize], symbols: usize) -> Vec<u32> {
    let count = used.len();
    let bits = (count - 1).bit_width().max(1);
    let short = (1usize << bits) - count;
    let mut sorted = used.to_vec();
    sorted.sort_unstable();
    let mut lengths = vec![0; symbols];
    for (index, symbol) in sorted.into_iter().enumerate() {
        lengths[symbol] = if index < short { bits - 1 } else { bits };
    }
    lengths
}

fn huffman(frequencies: &BTreeMap<usize, u64>, symbols: usize) -> Vec<u32> {
    let mut frequencies = frequencies.clone();
    let mut used: Vec<usize> = (0..symbols)
        .filter(|symbol| frequencies.get(symbol).is_some_and(|count| *count > 0))
        .collect();
    let mut next = 0;
    while used.len() < 2 {
        if !used.contains(&next) {
            used.push(next);
            frequencies.insert(next, 1);
        }
        next += 1;
    }
    let mut heap = BinaryHeap::new();
    let mut members: HashMap<usize, Vec<usize>> = HashMap::new();
    for &symbol in &used {
        heap.push(Reverse((frequencies[&symbol], symbol)));
        members.insert(symbol, vec![symbol]);
    }
    let mut depth: HashMap<usize, u32> = used.iter().map(|symbol| (*symbol, 0)).collect();
    let mut tie = symbols;
    while heap.len() > 1 {
        let Reverse((first, first_id)) = heap.pop().unwrap();
        let Reverse((second, second_id)) = heap.pop().unwrap();
        let mut joined = members.remove(&first_id).unwrap();
        joined.extend(members.remove(&second_id).unwrap());
        for symbol in &joined {
            *depth.get_mut(symbol).unwrap() += 1;
        }
        heap.push(Reverse((first + second, tie)));
        members.insert(tie, joined);
        tie += 1;
    }
    if depth.values().copied().max().unwrap() > LONGEST_CODE {
        return flat(&used, symbols);
    }
    let mut lengths = vec![0; symbols];
    for (symbol, found) in depth {
        lengths[symbol] = found;
    }
    lengths
}

#[derive(Default)]
struct Bits {
    bits: Vec<u8>,
}

impl Bits {
    fn put(&mut self, value: u64, count: u32) {
        for shift in (0..count).rev() {
            self.bits.push(((value >> shift) & 1) as u8);
        }
    }

    fn code(&mut self, codes: &HashMap<usize, (u32, u32)>, symbol: usize) {
        let (code, length) = codes[&symbol];
        self.put(u64::from(code), length);
    }

    fn bytes(&self) -> Vec<u8> {
        self.bits
            .chunks(8)
            .map(|chunk| {
                (0..8).fold(0u8, |byte, at| {
                    (byte << 1) | chunk.get(at).copied().unwrap_or(0)
                })
            })
            .collect()
    }
}

fn extra_bits(bits: &mut Bits, count: u32, value: u32) {
    let shift = 24u32.wrapping_sub(count) & 31;
    let width = 24u32.saturating_sub(shift);
    assert!(u64::from(value) < (1u64 << width), "{count} {value}");
    bits.put(u64::from(value), width);
    if count > width {
        bits.put(0, count - width);
    }
}

fn capacity(count: u8) -> u32 {
    let shift = 24u32.wrapping_sub(u32::from(count)) & 31;
    if shift < 24 { 1 << (24 - shift) } else { 1 }
}

fn distance_bases(table: &[u8]) -> Vec<u32> {
    let mut bases = Vec::new();
    let mut base = 0u32;
    for slot in 0..58 {
        bases.push(base);
        base = base.wrapping_add(1u32.wrapping_shl(u32::from(table[0x38 + slot])));
    }
    bases
}

fn length_symbols(values: &[u32], previous: &[u32], runs: bool) -> Vec<(usize, u32, u64)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < CODED_LENGTHS {
        let value = values[at];
        if runs && value == 0 {
            let mut run = 0;
            while at + run < CODED_LENGTHS && values[at + run] == 0 && run < 138 {
                run += 1;
            }
            if run >= 11 {
                out.push((18, 7, (run - 11) as u64));
                at += run;
                continue;
            }
            if run >= 3 {
                out.push((17, 3, (run.min(10) - 3) as u64));
                at += run.min(10);
                continue;
            }
        }
        if runs && at > 0 && value == values[at - 1] {
            let mut run = 0;
            while at + run < CODED_LENGTHS && values[at + run] == value && run < 6 {
                run += 1;
            }
            if run >= 3 {
                out.push((16, 2, (run - 3) as u64));
                at += run;
                continue;
            }
        }
        out.push((((value.wrapping_sub(previous[at])) & 15) as usize, 0, 0));
        at += 1;
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Match { distance: u32, length: u32 },
    Rebuild { keep: bool },
}

enum Rest {
    LongLength(usize),
    Bits(u8, u32),
    LowBits(usize),
}

#[derive(Clone, Copy)]
pub enum CodeLengths {
    Coded,
    Flat,
}

#[derive(Clone)]
pub struct Encoder {
    table: Vec<u8>,
    bases: Vec<u32>,
    low_bits_coded: bool,
    history: bool,
    runs: bool,
    code_lengths: CodeLengths,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::with_table(&SAMPLE_TABLE)
    }
}

impl Encoder {
    pub fn with_table(table: &[u8]) -> Self {
        Self {
            table: table.to_vec(),
            bases: distance_bases(table),
            low_bits_coded: true,
            history: true,
            runs: true,
            code_lengths: CodeLengths::Coded,
        }
    }

    fn slot_for(&self, code: u32) -> usize {
        (0..58)
            .rev()
            .find(|&slot| {
                self.bases[slot] <= code
                    && code - self.bases[slot] < capacity(self.table[0x38 + slot])
            })
            .unwrap()
    }

    fn long_length(&self, length: u32) -> usize {
        let mut best: Option<usize> = None;
        for code in 0..28 {
            let base = u32::from(self.table[code]);
            if base <= length - 9
                && length - 9 - base < capacity(self.table[0x1c + code])
                && best.is_none_or(|found| base > u32::from(self.table[found]))
            {
                best = Some(code);
            }
        }
        best.unwrap()
    }

    fn symbols(&self, tokens: &[Token], history: &mut [u32; 3]) -> Vec<(usize, Vec<Rest>)> {
        let mut out = Vec::new();
        for token in tokens {
            let (distance, length) = match *token {
                Token::Literal(byte) => {
                    out.push((usize::from(byte), Vec::new()));
                    continue;
                }
                Token::Rebuild { .. } => continue,
                Token::Match { distance, length } => (distance, length),
            };
            let value = distance - 1;
            let code = if self.history && value == history[0] {
                0
            } else if self.history && value == history[1] {
                history[1] = history[0];
                history[0] = value;
                1
            } else if self.history && value == history[2] {
                history[2] = history[0];
                history[0] = value;
                2
            } else {
                *history = [value, history[0], history[1]];
                value + 3
            };
            let slot = self.slot_for(code);
            let mut rest = Vec::new();
            if length - 2 >= 7 {
                let long = self.long_length(length);
                rest.push(Rest::LongLength(long));
                rest.push(Rest::Bits(
                    self.table[0x1c + long],
                    length - 9 - u32::from(self.table[long]),
                ));
            }
            let extra = code - self.bases[slot];
            let count = self.table[0x38 + slot];
            if !self.low_bits_coded || count < 3 {
                rest.push(Rest::Bits(count, extra));
            } else {
                rest.push(Rest::Bits(count - 3, extra >> 3));
                rest.push(Rest::LowBits((extra & 7) as usize));
            }
            out.push((256 + 8 * slot + (length - 2).min(7) as usize, rest));
        }
        out
    }

    pub fn encode(&self, tokens: &[Token], first_keep: bool) -> Vec<u8> {
        let mut segments: Vec<Vec<Token>> = vec![Vec::new()];
        let mut keeps = vec![first_keep];
        for token in tokens {
            if let Token::Rebuild { keep } = token {
                segments.push(Vec::new());
                keeps.push(*keep);
            } else {
                segments.last_mut().unwrap().push(*token);
            }
        }
        let mut history = [0u32; 3];
        let mut bits = Bits::default();
        let mut previous = vec![0u32; CODED_LENGTHS];
        for (index, segment) in segments.iter().enumerate() {
            let symbols = self.symbols(segment, &mut history);
            let mut tokens_seen = BTreeMap::new();
            let (long_seen, low_seen) = rest_frequencies(&symbols);
            for (symbol, _) in &symbols {
                *tokens_seen.entry(*symbol).or_insert(0) += 1;
            }
            let more = index + 1 < segments.len();
            if more {
                *tokens_seen.entry(720).or_insert(0) += 1;
            }
            let token_lengths = huffman(&tokens_seen, TOKEN_SYMBOLS);
            let long_lengths = huffman(&long_seen, 28);
            let low_lengths = if self.low_bits_coded {
                let lengths = huffman(&low_seen, 8);
                if lengths.iter().all(|length| *length == 3) {
                    vec![1, 2, 3, 4, 5, 6, 7, 7]
                } else {
                    lengths
                }
            } else {
                vec![3; 8]
            };
            previous = self.header(
                &mut bits,
                [&token_lengths, &long_lengths, &low_lengths],
                &previous,
                keeps[index],
            );
            let codes = [
                canonical(&token_lengths),
                canonical(&long_lengths),
                canonical(&low_lengths),
            ];
            write_symbols(&mut bits, &codes, &symbols);
            if more {
                bits.code(&codes[0], 720);
            }
        }
        bits.bytes()
    }

    fn header(
        &self,
        bits: &mut Bits,
        tables: [&[u32]; 3],
        previous: &[u32],
        keep: bool,
    ) -> Vec<u32> {
        let values: Vec<u32> = tables.concat();
        assert_eq!(values.len(), CODED_LENGTHS);
        let zeros = vec![0u32; CODED_LENGTHS];
        let base = if keep { previous } else { &zeros };
        let symbols = length_symbols(&values, base, self.runs);
        let mut seen = BTreeMap::new();
        for (symbol, _, _) in &symbols {
            *seen.entry(*symbol).or_insert(0) += 1;
        }
        let code_lengths = match self.code_lengths {
            CodeLengths::Flat => flat(&(0..19).collect::<Vec<_>>(), 19),
            CodeLengths::Coded => huffman(&seen, 19),
        };
        bits.put(u64::from(keep), 1);
        for length in &code_lengths {
            bits.put(u64::from(*length), 4);
        }
        let codes = canonical(&code_lengths);
        for (symbol, count, value) in symbols {
            bits.code(&codes, symbol);
            if count > 0 {
                bits.put(value, count);
            }
        }
        values
    }
}

fn rest_frequencies(
    symbols: &[(usize, Vec<Rest>)],
) -> (BTreeMap<usize, u64>, BTreeMap<usize, u64>) {
    let mut long_seen = BTreeMap::new();
    let mut low_seen = BTreeMap::new();
    for (_, rest) in symbols {
        for part in rest {
            match part {
                Rest::LongLength(code) => *long_seen.entry(*code).or_insert(0) += 1,
                Rest::LowBits(code) => *low_seen.entry(*code).or_insert(0) += 1,
                Rest::Bits(..) => {}
            }
        }
    }
    (long_seen, low_seen)
}

fn write_symbols(
    bits: &mut Bits,
    codes: &[HashMap<usize, (u32, u32)>; 3],
    symbols: &[(usize, Vec<Rest>)],
) {
    for (symbol, rest) in symbols {
        bits.code(&codes[0], *symbol);
        for part in rest {
            match part {
                Rest::LongLength(code) => bits.code(&codes[1], *code),
                Rest::LowBits(code) => bits.code(&codes[2], *code),
                Rest::Bits(count, value) => extra_bits(bits, u32::from(*count), *value),
            }
        }
    }
}

pub fn greedy(plain: &[u8], encoder: &Encoder) -> Vec<Token> {
    let longest = (0..28)
        .map(|code| 9 + u32::from(encoder.table[code]) + capacity(encoder.table[0x1c + code]) - 1)
        .max()
        .unwrap() as usize;
    let far = (encoder.bases[57] + capacity(encoder.table[0x38 + 57]) - 1 - 2) as usize;
    let count = plain.len();
    let mut seen: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let note = |seen: &mut HashMap<[u8; 3], Vec<usize>>, at: usize| {
        if at + 3 <= count {
            seen.entry(plain[at..at + 3].try_into().unwrap())
                .or_default()
                .push(at);
        }
    };
    let length_at = |at: usize, distance: usize| {
        let mut found = 0;
        while at + found < count
            && found < longest
            && plain[at + found] == plain[at + found - distance]
        {
            found += 1;
        }
        found
    };
    let mut tokens = vec![Token::Literal(plain[0])];
    let mut history = [0usize; 3];
    let mut at = 1;
    note(&mut seen, 0);
    while at < count {
        let mut best = (0usize, 0usize);
        for value in history {
            let distance = value + 1;
            if distance <= at {
                let found = length_at(at, distance);
                if found > best.0 {
                    best = (found, distance);
                }
            }
        }
        let earlier = <[u8; 3]>::try_from(&plain[at..(at + 3).min(count)])
            .ok()
            .and_then(|key| seen.get(&key).cloned())
            .unwrap_or_default();
        for &before in earlier.iter().rev().take(32) {
            let distance = at - before;
            if distance > far {
                break;
            }
            let found = length_at(at, distance);
            if found > best.0 + 1 {
                best = (found, distance);
            }
        }
        let (found, distance) = best;
        if found >= 3 || (found >= 2 && history.contains(&(distance - 1))) {
            tokens.push(Token::Match {
                distance: distance as u32,
                length: found as u32,
            });
            let value = distance - 1;
            if let Some(index) = history.iter().position(|old| *old == value) {
                history[index] = history[0];
                history[0] = value;
            } else {
                history = [value, history[0], history[1]];
            }
            for step in at..at + found {
                note(&mut seen, step);
            }
            at += found;
        } else {
            tokens.push(Token::Literal(plain[at]));
            note(&mut seen, at);
            at += 1;
        }
    }
    tokens
}

pub fn fixed_up(plain: &[u8], marker: u8) -> Vec<u8> {
    let mut out = plain.to_vec();
    let mut at = 0usize;
    while at + 6 < out.len() {
        if (out[at] == 0xe8 || out[at] == 0xe9) && out[at + 1] == marker {
            let target = u32::from(out[at + 2])
                | (u32::from(out[at + 3]) << 8)
                | (u32::from(out[at + 4]) << 16);
            put(&mut out, at + 1, &word(target.wrapping_sub(at as u32)));
            at += 4;
        }
        at += 1;
    }
    out
}

#[derive(Clone)]
pub struct Section {
    name: Vec<u8>,
    address: u32,
    room: u32,
    data: Option<Vec<u8>>,
    raw_at: Option<usize>,
    raw_size: Option<u32>,
}

pub fn section(name: &[u8], address: u32, room: u32, data: Option<Vec<u8>>) -> Section {
    Section {
        name: name.to_vec(),
        address,
        room,
        data,
        raw_at: None,
        raw_size: None,
    }
}

#[derive(Clone)]
pub struct Layout {
    pub headers: usize,
    pub file_alignment: usize,
    pub section_alignment: u32,
    pub trim: Option<usize>,
    pub tail: Vec<u8>,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            headers: 0x400,
            file_alignment: 0x200,
            section_alignment: 0x1000,
            trim: None,
            tail: Vec::new(),
        }
    }
}

fn pe_header(
    length: usize,
    table: &[(Vec<u8>, u32, u32, u32, u32)],
    entry: u32,
    layout: &Layout,
) -> Vec<u8> {
    let mut header = vec![0u8; length];
    put(&mut header, 0, b"MZ");
    put(&mut header, 0x3c, &word(0x80));
    put(&mut header, 0x80, b"PE\0\0");
    put(&mut header, 0x84, &0x14cu16.to_le_bytes());
    put(&mut header, 0x86, &(table.len() as u16).to_le_bytes());
    put(&mut header, 0x94, &0xe0u16.to_le_bytes());
    put(&mut header, 0x96, &0x10fu16.to_le_bytes());
    let optional = 0x98;
    put(&mut header, optional, &0x10bu16.to_le_bytes());
    put(&mut header, optional + 16, &word(entry));
    put(&mut header, optional + 28, &word(IMAGE_BASE));
    put(&mut header, optional + 32, &word(layout.section_alignment));
    put(
        &mut header,
        optional + 36,
        &word(layout.file_alignment as u32),
    );
    put(&mut header, optional + 40, &4u16.to_le_bytes());
    put(&mut header, optional + 48, &4u16.to_le_bytes());
    let image = table.iter().map(|entry| entry.1 + entry.2).max().unwrap();
    let alignment = layout.section_alignment as usize;
    put(
        &mut header,
        optional + 56,
        &word(round_up(image as usize, alignment) as u32),
    );
    put(&mut header, optional + 60, &word(layout.headers as u32));
    put(&mut header, optional + 68, &2u16.to_le_bytes());
    for (index, value) in [0x10000u32, 0x1000, 0x10000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put(&mut header, optional + 72 + 4 * index, &word(value));
    }
    put(&mut header, optional + 92, &word(16));
    let table_at = optional + 0xe0;
    assert!(table_at + 40 * table.len() <= layout.headers);
    for (index, (name, address, room, raw_at, raw_size)) in table.iter().enumerate() {
        let at = table_at + 40 * index;
        put(&mut header, at, name);
        for (step, value) in [*room, *address, *raw_size, *raw_at]
            .into_iter()
            .enumerate()
        {
            put(&mut header, at + 8 + 4 * step, &word(value));
        }
        put(&mut header, at + 36, &word(0xe000_0060));
    }
    header
}

pub fn laid_out(sections: &[Section], entry: u32, layout: &Layout) -> Vec<u8> {
    let mut at = layout.headers;
    let mut table = Vec::new();
    let mut placed = Vec::new();
    for section in sections {
        let Some(data) = &section.data else {
            table.push((
                section.name.clone(),
                section.address,
                section.room,
                section.raw_at.unwrap_or(0) as u32,
                section.raw_size.unwrap_or(0),
            ));
            continue;
        };
        let raw_at = section.raw_at.unwrap_or(at);
        let raw_size = section
            .raw_size
            .unwrap_or(round_up(data.len(), layout.file_alignment) as u32);
        table.push((
            section.name.clone(),
            section.address,
            section.room,
            raw_at as u32,
            raw_size,
        ));
        placed.push((raw_at, data));
        at = at.max(round_up(raw_at + data.len(), layout.file_alignment));
    }
    let mut file = pe_header(at, &table, entry, layout);
    for (raw_at, data) in placed {
        if raw_at + data.len() > file.len() {
            file.resize(raw_at + data.len(), 0);
        }
        put(&mut file, raw_at, data);
    }
    file.extend_from_slice(&layout.tail);
    if let Some(trim) = layout.trim {
        file.truncate(trim);
    }
    file
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Version {
    TwoTwelve,
    BeforeTwoFortyTwo,
    TwoFortyTwo,
}

impl Version {
    const fn offsets(self) -> [usize; 5] {
        match self {
            Self::TwoTwelve => [0x3b9, 0x57c, 0x6d6, 0x148, 0x39b],
            Self::BeforeTwoFortyTwo => [0x41f, 0x5d8, 0x732, 0x13a, 0x401],
            Self::TwoFortyTwo => [0x42b, 0x5e4, 0x73e, 0x148, 0x40d],
        }
    }
}

#[derive(Clone)]
pub struct Stub {
    pub version: Version,
    pub descriptors: Vec<(u32, u32, u32)>,
    pub original_entry_point: u32,
    pub call_marker: u8,
    pub table: Vec<u8>,
    pub at: usize,
    pub length: usize,
    pub entry: [u8; 8],
    pub marked: bool,
}

impl Default for Stub {
    fn default() -> Self {
        Self {
            version: Version::TwoTwelve,
            descriptors: Vec::new(),
            original_entry_point: 0x1010,
            call_marker: 0,
            table: SAMPLE_TABLE.to_vec(),
            at: 0,
            length: 0x800,
            entry: ENTRY_BYTES,
            marked: true,
        }
    }
}

impl Stub {
    pub fn bytes(&self) -> Vec<u8> {
        let [
            marker_at,
            blocks_at,
            table_at,
            call_marker_at,
            entry_point_at,
        ] = self.version.offsets();
        let at = self.at;
        let mut stub = vec![0u8; self.length];
        stub[at] = 0x90;
        put(&mut stub, at + 1, &self.entry);
        if self.marked {
            put(&mut stub, at + 1 + marker_at, &VERSION_MARKER);
        }
        let mut blocks = Vec::new();
        let wide = self.version != Version::TwoTwelve;
        for (address, size, third) in self.descriptors.iter().chain([&(0, 0, 0)]) {
            blocks.extend_from_slice(&word(*address));
            blocks.extend_from_slice(&word(*size));
            if wide {
                blocks.extend_from_slice(&word(*third));
            }
        }
        assert!(blocks_at + blocks.len() <= table_at);
        put(&mut stub, at + blocks_at, &blocks);
        put(&mut stub, at + table_at, &self.table);
        stub[at + call_marker_at] = self.call_marker;
        put(
            &mut stub,
            at + entry_point_at,
            &word(self.original_entry_point),
        );
        stub
    }
}

pub fn descriptors(blocks: &[(u32, u32)]) -> Vec<(u32, u32, u32)> {
    blocks
        .iter()
        .map(|(address, size)| (*address, *size, 0))
        .collect()
}

#[derive(Clone)]
pub struct Packed {
    pub originals: Vec<Section>,
    pub stub: Stub,
    pub packer_address: u32,
    pub with_adata: bool,
    pub extra: Vec<Section>,
    pub layout: Layout,
}

impl Packed {
    pub fn of(originals: Vec<Section>, blocks: &[(u32, u32)]) -> Self {
        Self {
            originals,
            stub: Stub {
                descriptors: descriptors(blocks),
                ..Stub::default()
            },
            packer_address: 0x5000,
            with_adata: true,
            extra: Vec::new(),
            layout: Layout::default(),
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut sections = self.originals.clone();
        sections.push(section(
            b".aspack",
            self.packer_address,
            0x1000,
            Some(self.stub.bytes()),
        ));
        if self.with_adata {
            sections.push(section(
                b".adata",
                self.packer_address + 0x1000,
                0x1000,
                None,
            ));
        }
        sections.extend(self.extra.iter().cloned());
        laid_out(
            &sections,
            self.packer_address + self.stub.at as u32 + 1,
            &self.layout,
        )
    }
}

fn plain_text(count: usize, seed: u32) -> Vec<u8> {
    let mut random = PythonRandom::new(seed);
    let words: [&[u8]; 11] = [
        b"push", b"ebp", b"mov", b"eax", b"call", b"ret", b"ASPack", b"case", b"block", b"the",
        b"quick",
    ];
    let mut out = MARKER.to_vec();
    out.extend_from_slice(
        &b" ASPack case: the quick brown fox jumps over the lazy dog. ".repeat(2),
    );
    while out.len() < count {
        match random.range(0, 6) {
            0 => {
                out.push(if random.range(0, 2) == 1 { 0xe8 } else { 0xe9 });
                out.push(0);
                let seed = random.range(0, 1 << 30);
                out.extend(random_bytes(3, seed));
            }
            1 => {
                let chosen = random.range(1, 6);
                let picked: Vec<&[u8]> = (0..chosen).map(|_| random.choice(&words)).collect();
                out.extend(picked.join(&b' '));
                out.push(b'\n');
            }
            2 => {
                let length = random.range(1, 12) as usize;
                let seed = random.range(0, 1 << 30);
                out.extend(random_bytes(length, seed));
            }
            3 => {
                let byte = random.range(0, 256) as u8;
                let times = random.range(3, 40) as usize;
                out.extend(std::iter::repeat_n(byte, times));
            }
            _ => {
                let back = random.range(1, out.len().min(900) as u32) as usize;
                let take = random.range(3, 60) as usize;
                let start = out.len() - back;
                let piece: Vec<u8> = out[start..].iter().take(take).copied().collect();
                out.extend(piece);
            }
        }
    }
    out.truncate(count - MARKER.len() - 1);
    out.extend_from_slice(MARKER);
    out.push(b'.');
    out
}

pub fn plain() -> Vec<u8> {
    plain_text(0x1000, 1)
}

fn stored() -> Vec<u8> {
    let plain = plain();
    let mut stored = Vec::new();
    let mut at = 0;
    while at < plain.len() {
        if plain[at..].starts_with(MARKER) {
            stored.extend_from_slice(STORED_MARKER);
            at += MARKER.len();
        } else {
            stored.push(plain[at]);
            at += 1;
        }
    }
    stored
}

pub fn stream(plain: &[u8]) -> Vec<u8> {
    let encoder = Encoder::default();
    encoder.encode(&greedy(plain, &encoder), false)
}

fn decoded(tokens: &[Token]) -> Vec<u8> {
    let mut out = Vec::new();
    for token in tokens {
        match *token {
            Token::Literal(byte) => out.push(byte),
            Token::Match { distance, length } => {
                for _ in 0..length {
                    out.push(out[out.len() - distance as usize]);
                }
            }
            Token::Rebuild { .. } => {}
        }
    }
    out
}

fn text_block() -> Section {
    section(b".text", 0x1000, 0x1000, Some(stream(&plain())))
}

fn one_block() -> Vec<(u32, u32)> {
    vec![(0x1000, plain().len() as u32)]
}

fn standard(change: impl FnOnce(&mut Packed)) -> Vec<u8> {
    let mut packed = Packed::of(vec![text_block()], &one_block());
    change(&mut packed);
    packed.bytes()
}

fn with_tokens(tokens: &[Token], encoder: &Encoder, blocks: &[(u32, u32)]) -> Vec<u8> {
    Packed::of(
        vec![section(
            b".text",
            0x1000,
            0x1000,
            Some(encoder.encode(tokens, false)),
        )],
        blocks,
    )
    .bytes()
}

fn with_stream(stream: Vec<u8>, blocks: &[(u32, u32)]) -> Vec<u8> {
    Packed::of(
        vec![section(b".text", 0x1000, 0x1000, Some(stream))],
        blocks,
    )
    .bytes()
}

fn fix_up_edges() -> Vec<u8> {
    let mut edge = plain()[..0x200].to_vec();
    let count = edge.len();
    put(&mut edge, 0x20, &[0xe8, 0x00, 0xe8, 0x00, 0x11, 0x22, 0x33]);
    put(&mut edge, 0x40, &[0xe9, 0x07, 0x11, 0x22, 0x33]);
    put(&mut edge, count - 7, &[0xe8, 0x00, 0xaa, 0xbb, 0xcc]);
    edge[count - 6] = 0xe8;
    edge
}

fn history_plain() -> Vec<u8> {
    let repeated = [b"ABCDEFGHIJ".repeat(3), b"0123456789".repeat(3)]
        .concat()
        .repeat(2);
    let mut plain = [b"xy".to_vec(), repeated].concat();
    for distance in [30, 60, 30, 7, 60, 7, 30] {
        if distance <= plain.len() {
            let start = plain.len() - distance;
            let piece: Vec<u8> = plain[start..].iter().take(5).copied().collect();
            plain.extend(piece);
        }
    }
    plain.extend(b"Z".repeat(300));
    plain.extend((0..=255u8).chain(0..=255u8));
    plain.extend(b"Z".repeat(264));
    plain
}

fn long_tokens() -> Vec<Token> {
    let matched = |distance, length| Token::Match { distance, length };
    vec![
        Token::Literal(0x41),
        matched(1, 264),
        matched(1, 9),
        matched(1, 16),
        matched(1, 17),
        Token::Literal(0x42),
        matched(2, 200),
        matched(300, 264),
    ]
}

fn wrap_stream(plain: &[u8]) -> Vec<u8> {
    let encoder = Encoder::default();
    let tokens = greedy(plain, &encoder);
    let symbols = encoder.symbols(&tokens, &mut [0; 3]);
    let mut used: Vec<usize> = symbols.iter().map(|(symbol, _)| *symbol).collect();
    used.sort_unstable();
    used.dedup();
    let (lone, rest) = (used[0], used[1..].to_vec());
    let mut token_lengths = vec![0u32; TOKEN_SYMBOLS];
    token_lengths[lone] = 1;
    let spare: Vec<usize> = (lone + 1..TOKEN_SYMBOLS)
        .filter(|symbol| !used.contains(symbol))
        .take(512)
        .collect();
    assert_eq!(spare.len(), 512);
    for symbol in spare {
        token_lengths[symbol] = 1;
    }
    let below = flat(&rest, TOKEN_SYMBOLS);
    for &symbol in &rest {
        token_lengths[symbol] = below[symbol] + 1;
    }
    let (long_seen, low_seen) = rest_frequencies(&symbols);
    let long_lengths = huffman(&long_seen, 28);
    let mut low_lengths = huffman(&low_seen, 8);
    if low_lengths.iter().all(|length| *length == 3) {
        low_lengths = vec![1, 2, 3, 4, 5, 6, 7, 7];
    }
    let mut bits = Bits::default();
    encoder.header(
        &mut bits,
        [&token_lengths, &long_lengths, &low_lengths],
        &[0; CODED_LENGTHS],
        false,
    );
    let mut decoded_lengths = vec![0u32; TOKEN_SYMBOLS];
    decoded_lengths[lone] = 1;
    for &symbol in &rest {
        decoded_lengths[symbol] = token_lengths[symbol];
    }
    let codes = [
        canonical(&decoded_lengths),
        canonical(&long_lengths),
        canonical(&low_lengths),
    ];
    write_symbols(&mut bits, &codes, &symbols);
    bits.bytes()
}

fn past_the_block() -> Vec<u8> {
    let mut random = PythonRandom::new(7);
    let body: Vec<u8> = (0..0xc00).map(|_| random.range(1, 256) as u8).collect();
    let (count, mut data) = (16..1200)
        .find_map(|zeros| {
            let mut plain = body.clone();
            plain.resize(body.len() + zeros, 0);
            let tokens: Vec<Token> = plain.iter().map(|byte| Token::Literal(*byte)).collect();
            let stream = Encoder::default().encode(&tokens, false);
            let count = plain.len();
            (stream.len() > count + 8 && stream[count..].iter().all(|byte| *byte == 0))
                .then(|| (count, stream[..count].to_vec()))
        })
        .unwrap();
    data.resize(0x2000, 0xff);
    Packed::of(
        vec![section(b".text", 0x1000, 0x2000, Some(data))],
        &[(0x1000, count as u32)],
    )
    .bytes()
}

fn original_entry_point_from_a_block() -> Vec<u8> {
    let (low, high) = (0x340usize, 0x3b8usize);
    let mut stub = Stub {
        descriptors: descriptors(&[(0x5000 + low as u32, (high - low) as u32)]),
        ..Stub::default()
    }
    .bytes();
    let mut plain = stub[low..high].to_vec();
    put(&mut plain, 0x39b - low, &word(0x2468));
    let mut encoded = stream(&plain);
    assert!(encoded.len() <= high - low);
    encoded.resize(high - low, 0);
    put(&mut stub, low, &encoded);
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, Some(stored())),
            section(b".aspack", 0x5000, 0x1000, Some(stub)),
            section(b".adata", 0x6000, 0x1000, None),
        ],
        0x5001,
        &Layout::default(),
    )
}

fn call_marker_rewritten_by_a_fix_up() -> Vec<u8> {
    let (low, high) = (0x100usize, 0x200usize);
    let mut stub = Stub {
        descriptors: descriptors(&[(0x5000 + low as u32, (high - low) as u32)]),
        ..Stub::default()
    }
    .bytes();
    let mut plain = stub[low..high].to_vec();
    for (at, call) in [
        (0x120, [0xe8, 0x00, 0x11, 0x22, 0x33]),
        (0x147, [0xe8, 0x00, 0xf2, 0x00, 0x00]),
        (0x160, [0xe8, 0xab, 0x01, 0x02, 0x03]),
        (0x170, [0xe8, 0x00, 0x04, 0x05, 0x06]),
    ] {
        put(&mut plain, at - low, &call);
    }
    let mut encoded = stream(&plain);
    assert!(encoded.len() <= high - low);
    encoded.resize(high - low, 0);
    put(&mut stub, low, &encoded);
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, Some(stored())),
            section(b".aspack", 0x5000, 0x1000, Some(stub)),
        ],
        0x5001,
        &Layout::default(),
    )
}

fn one_block_stub() -> Vec<u8> {
    Stub {
        descriptors: descriptors(&one_block()),
        ..Stub::default()
    }
    .bytes()
}

fn every_section_kept() -> Vec<u8> {
    laid_out(
        &[
            text_block(),
            section(b".aspack", 0x5000, 0x1000, Some(one_block_stub())),
            section(b".adata", 0x6000, 0x1000, Some(b"adata".repeat(10))),
        ],
        0x5001,
        &Layout::default(),
    )
}

pub fn many_sections(count: usize) -> Vec<u8> {
    let mut sections = vec![
        text_block(),
        section(b".aspack", 0x2000, 0x1000, Some(one_block_stub())),
    ];
    for index in 0..count - 2 {
        sections.push(section(
            format!(".e{index}").as_bytes(),
            0x3000 + 0x1000 * index as u32,
            0x1000,
            None,
        ));
    }
    laid_out(
        &sections,
        0x2001,
        &Layout {
            headers: round_up(0x178 + 40 * count, 0x200),
            ..Layout::default()
        },
    )
}

fn loaded_from_the_header() -> Vec<u8> {
    let mut packed = Packed::of(vec![text_block()], &one_block());
    packed.extra.push(Section {
        raw_at: Some(0),
        raw_size: Some(0x200),
        ..section(b".hdr", 0x8000, 0x1000, None)
    });
    packed.bytes()
}

fn rounded_raw_size() -> Vec<u8> {
    let mut data = b"D".repeat(0x100);
    data.extend(b"beyond the raw size ".repeat(12));
    laid_out(
        &[
            text_block(),
            Section {
                raw_size: Some(0x100),
                ..section(b".data", 0x3000, 0x1000, Some(data))
            },
            section(b".aspack", 0x5000, 0x1000, Some(one_block_stub())),
            section(b".adata", 0x6000, 0x1000, None),
        ],
        0x5001,
        &Layout::default(),
    )
}

fn both_version_markers() -> Vec<u8> {
    let mut stub = Stub {
        version: Version::BeforeTwoFortyTwo,
        descriptors: descriptors(&one_block()),
        ..Stub::default()
    }
    .bytes();
    put(&mut stub, 1 + 0x3b9, &VERSION_MARKER);
    let mut table = word(0x1000).to_vec();
    table.extend(word(plain().len() as u32));
    table.extend([0; 8]);
    put(&mut stub, 0x57c, &table);
    put(&mut stub, 0x6d6, &SAMPLE_TABLE);
    laid_out(
        &[
            text_block(),
            section(b".aspack", 0x5000, 0x1000, Some(stub)),
            section(b".adata", 0x6000, 0x1000, None),
        ],
        0x5001,
        &Layout::default(),
    )
}

pub fn behind_an_empty_section(sizes_refused_by_upx: bool) -> Vec<u8> {
    let mut text = stream(&plain());
    if sizes_refused_by_upx {
        text.resize(0x2000, 0);
    }
    let room = if sizes_refused_by_upx { 0x1000 } else { 0x2000 };
    laid_out(
        &[
            section(b".bss", 0x1000, 0x1000, None),
            section(b".text", 0x2000, room, Some(text)),
            section(
                b".aspack",
                0x5000,
                0x1000,
                Some(
                    Stub {
                        descriptors: descriptors(&[(0x2000, plain().len() as u32)]),
                        ..Stub::default()
                    }
                    .bytes(),
                ),
            ),
            section(b".adata", 0x6000, 0x1000, None),
        ],
        0x5001,
        &Layout::default(),
    )
}

fn table_outside_the_image() -> Vec<u8> {
    let stub = one_block_stub();
    laid_out(
        &[
            text_block(),
            section(b".aspack", 0x2000, 0x400, Some(stub[..0x400].to_vec())),
        ],
        0x2001,
        &Layout {
            section_alignment: 0x200,
            tail: stub[0x400..].to_vec(),
            ..Layout::default()
        },
    )
}

fn input_running_out() -> Vec<u8> {
    let mut table = SAMPLE_TABLE.to_vec();
    table[0x38 + 4] = 255;
    let encoder = Encoder {
        low_bits_coded: false,
        ..Encoder::with_table(&table)
    };
    let mut token_lengths = vec![0u32; TOKEN_SYMBOLS];
    token_lengths[256 + 8 * 4] = 1;
    token_lengths[0x41] = 2;
    token_lengths[0x42] = 2;
    let mut bits = Bits::default();
    encoder.header(
        &mut bits,
        [&token_lengths, &flat(&[0, 1], 28), &[3; 8]],
        &[0; CODED_LENGTHS],
        false,
    );
    let codes = canonical(&token_lengths);
    assert_eq!(codes[&(256 + 8 * 4)], (0, 1));
    bits.code(&codes, 0x41);
    bits.code(&codes, 0x42);
    let mut packed = Packed::of(
        vec![section(b".text", 0x1000, 0x1000, Some(bits.bytes()))],
        &[(0x1000, 0x400)],
    );
    packed.stub.table = table;
    packed.bytes()
}

fn incomplete_code() -> Vec<u8> {
    let mut token_lengths = vec![9u32; 456];
    token_lengths.resize(TOKEN_SYMBOLS, 0);
    let mut bits = Bits::default();
    Encoder::default().header(
        &mut bits,
        [
            &token_lengths,
            &flat(&[0, 1], 28),
            &[1, 2, 3, 4, 5, 6, 7, 7],
        ],
        &[0; CODED_LENGTHS],
        false,
    );
    let mut stream = bits.bytes();
    stream.extend([0; 64]);
    stream
}

fn with_table(table: &[u8], encoder: &Encoder, tokens: &[Token], length: usize) -> Vec<u8> {
    let mut packed = Packed::of(
        vec![section(
            b".text",
            0x1000,
            0x1000,
            Some(encoder.encode(tokens, false)),
        )],
        &[(0x1000, length as u32)],
    );
    packed.stub.table = table.to_vec();
    packed.bytes()
}

fn shifted_distance_base() -> Vec<u8> {
    let mut table = SAMPLE_TABLE.to_vec();
    table[0x38 + 20] = 33;
    let encoder = Encoder::with_table(&table);
    let past_slot_twenty = encoder.bases[21] - 2 + 5;
    let in_slot_twenty = encoder.bases[20] - 2 + 1;
    let mut tokens = greedy(&plain()[..0x800], &encoder);
    tokens.push(Token::Match {
        distance: past_slot_twenty,
        length: 12,
    });
    tokens.push(Token::Match {
        distance: in_slot_twenty,
        length: 9,
    });
    with_table(&table, &encoder, &tokens, 0x800 + 12 + 9)
}

fn wide_extra_bits() -> Vec<u8> {
    let mut table = SAMPLE_TABLE.to_vec();
    table[0x38 + 8] = 40;
    table[0x1c + 27] = 40;
    table[27] = 0;
    let encoder = Encoder {
        low_bits_coded: false,
        ..Encoder::with_table(&table)
    };
    let mut tokens = greedy(&plain()[..0x400], &encoder);
    tokens.push(Token::Match {
        distance: encoder.bases[8] + 200 - 2,
        length: 9 + 150,
    });
    with_table(&table, &encoder, &tokens, 0x400 + 9 + 150)
}

fn rebuilt_past_a_gibibyte() -> Vec<u8> {
    let mut sections = vec![
        section(b".text", 0x1000, 0x1000, Some(stored())),
        section(b".aspack", 0x2000, 0x1000, Some(Stub::default().bytes())),
        section(b".adata", 0x3000, 0x1000, None),
    ];
    for index in 0..11 {
        sections.push(section(
            format!(".big{index}").as_bytes(),
            0x4000,
            0x600_0000,
            None,
        ));
    }
    laid_out(&sections, 0x2001, &Layout::default())
}

fn table_read_past_the_image() -> Vec<u8> {
    let stub = one_block_stub();
    laid_out(
        &[
            text_block(),
            section(b".aspack", 0x2000, 0x700, Some(stub[..0x700].to_vec())),
        ],
        0x2001,
        &Layout {
            section_alignment: 0x100,
            file_alignment: 0x100,
            tail: stub[0x700..].to_vec(),
            ..Layout::default()
        },
    )
}

pub fn entry_offset(file: &[u8]) -> usize {
    let read = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let entry = read(0x98 + 16);
    let count = usize::from(u16::from_le_bytes([file[0x86], file[0x87]]));
    (0..count)
        .map(|index| 0x178 + 40 * index)
        .find_map(|at| {
            let (room, address, raw_at) = (read(at + 8), read(at + 12), read(at + 20));
            (address <= entry && entry < address + room)
                .then(|| (raw_at + entry - address) as usize)
        })
        .unwrap()
}

pub fn successes() -> Vec<(&'static str, Vec<u8>)> {
    let plain = plain();
    let encoder = Encoder::default();
    let second = plain_text(0x800, 2);
    let third = plain_text(0x1000, 3);
    let edge = fix_up_edges();
    let tokens = greedy(&plain, &encoder);
    let split = tokens.len() / 3;
    let rebuilding = [
        &tokens[..split],
        &[Token::Rebuild { keep: true }],
        &tokens[split..2 * split],
        &[Token::Rebuild { keep: false }],
        &tokens[2 * split..],
    ]
    .concat();
    let history = history_plain();
    let long = decoded(&long_tokens());
    let mut wrap_plain = MARKER.to_vec();
    wrap_plain.extend_from_slice(b" wrap ");
    wrap_plain.extend((48..58u8).collect::<Vec<_>>().repeat(20));
    wrap_plain.extend_from_slice(MARKER);
    let skipped = |version| {
        standard(|packed| {
            packed.stub.version = version;
            packed
                .stub
                .descriptors
                .extend([(0x3000, UNSIZED, 0), (0x3000, UNSIZED, 0)]);
        })
    };
    vec![
        ("s-212", standard(|_| {})),
        (
            "s-other",
            standard(|packed| packed.stub.version = Version::BeforeTwoFortyTwo),
        ),
        (
            "s-242",
            standard(|packed| packed.stub.version = Version::TwoFortyTwo),
        ),
        (
            "s-multi",
            Packed::of(
                vec![
                    text_block(),
                    section(b".rdata", 0x2000, 0x1000, Some(stream(&second))),
                    section(b".data", 0x3000, 0x1000, Some(stream(&third))),
                ],
                &[
                    (0x1000, plain.len() as u32),
                    (0x2000, second.len() as u32),
                    (0x3000, third.len() as u32),
                ],
            )
            .bytes(),
        ),
        (
            "s-fixup-edges",
            with_stream(stream(&edge), &[(0x1000, edge.len() as u32)]),
        ),
        ("s-fixup-marker", {
            let mut packed = Packed::of(
                vec![section(b".text", 0x1000, 0x1000, Some(stream(&edge)))],
                &[(0x1000, edge.len() as u32)],
            );
            packed.stub.call_marker = 0x07;
            packed.bytes()
        }),
        (
            "s-rebuild-codes",
            with_tokens(&rebuilding, &encoder, &one_block()),
        ),
        (
            "s-dict-off",
            with_tokens(
                &greedy(
                    &plain,
                    &Encoder {
                        low_bits_coded: false,
                        ..Encoder::default()
                    },
                ),
                &Encoder {
                    low_bits_coded: false,
                    ..Encoder::default()
                },
                &one_block(),
            ),
        ),
        (
            "s-no-history",
            with_tokens(
                &greedy(
                    &plain,
                    &Encoder {
                        history: false,
                        ..Encoder::default()
                    },
                ),
                &Encoder {
                    history: false,
                    ..Encoder::default()
                },
                &one_block(),
            ),
        ),
        (
            "s-history",
            with_stream(stream(&history), &[(0x1000, history.len() as u32)]),
        ),
        (
            "s-long",
            with_tokens(&long_tokens(), &encoder, &[(0x1000, long.len() as u32)]),
        ),
        (
            "s-length-wrap",
            with_stream(
                wrap_stream(&wrap_plain),
                &[(0x1000, wrap_plain.len() as u32)],
            ),
        ),
        (
            "s-no-blocks",
            Packed::of(vec![section(b".text", 0x1000, 0x1000, Some(stored()))], &[]).bytes(),
        ),
        ("s-skip-desc-other", skipped(Version::BeforeTwoFortyTwo)),
        ("s-skip-desc-242", skipped(Version::TwoFortyTwo)),
        (
            "s-third-dword",
            standard(|packed| {
                packed.stub.version = Version::BeforeTwoFortyTwo;
                packed.stub.descriptors = vec![(0x1000, plain.len() as u32, 0xdead_beef)];
            }),
        ),
        ("s-past-block", past_the_block()),
        ("s-oep-from-block", original_entry_point_from_a_block()),
        (
            "s-fixup-marker-rewritten",
            call_marker_rewritten_by_a_fix_up(),
        ),
        ("s-keep-all", every_section_kept()),
        (
            "s-two-sections",
            standard(|packed| packed.with_adata = false),
        ),
        (
            "s-ep-inside",
            standard(|packed| {
                packed.stub.at = 0x10;
                packed.stub.length = 0x810;
            }),
        ),
        ("s-ghost", {
            let mut packed = Packed::of(
                vec![section(b".text", 0x3000, 0x1000, Some(stream(&plain)))],
                &[(0x3000, plain.len() as u32)],
            );
            packed.packer_address = 0x6000;
            packed.bytes()
        }),
        ("s-96", many_sections(96)),
        ("s-97-raw-image", many_sections(97)),
        ("s-loaded-from-header", loaded_from_the_header()),
        ("s-raw-rounded", rounded_raw_size()),
        ("s-version-order", both_version_markers()),
        ("s-upx-first", behind_an_empty_section(false)),
    ]
}

pub fn failures() -> Vec<(&'static str, Vec<u8>)> {
    let plain = plain();
    let encoder = Encoder::default();
    let tokens = greedy(&plain, &encoder);
    let mut far = tokens.clone();
    let first_match = far
        .iter()
        .position(|token| matches!(token, Token::Match { .. }))
        .unwrap();
    if let Token::Match { length, .. } = far[first_match] {
        far[first_match] = Token::Match {
            distance: 0x2000,
            length,
        };
    }
    let mut overlong = tokens[..tokens.len() - 1].to_vec();
    overlong.push(Token::Match {
        distance: 1,
        length: 40,
    });
    let digits: Vec<Token> = b"12345678"
        .iter()
        .map(|byte| Token::Literal(*byte))
        .collect();
    let flat_lengths = Encoder {
        runs: false,
        code_lengths: CodeLengths::Flat,
        ..Encoder::default()
    };
    vec![
        (
            "f-first-size-zero",
            standard(|packed| packed.stub.descriptors = descriptors(&[(0x1000, 0)])),
        ),
        (
            "f-block-outside",
            standard(|packed| packed.stub.descriptors = descriptors(&[(0x1000, 0x7000)])),
        ),
        (
            "f-second-block",
            Packed::of(
                vec![
                    text_block(),
                    section(b".data", 0x3000, 0x1000, Some(stored())),
                ],
                &[(0x1000, plain.len() as u32), (0x3000, plain.len() as u32)],
            )
            .bytes(),
        ),
        (
            "f-skip-first",
            standard(|packed| {
                packed.stub.version = Version::BeforeTwoFortyTwo;
                packed.stub.descriptors =
                    descriptors(&[(0x1000, UNSIZED), (0x1000, plain.len() as u32)]);
            }),
        ),
        (
            "f-212-skip",
            standard(|packed| packed.stub.descriptors.push((0x3000, UNSIZED, 0))),
        ),
        ("f-table-outside", table_outside_the_image()),
        ("f-distance", with_tokens(&far, &encoder, &one_block())),
        ("f-overlong", with_tokens(&overlong, &encoder, &one_block())),
        ("f-incomplete", with_stream(incomplete_code(), &one_block())),
        (
            "f-header-past-block",
            with_tokens(&digits, &flat_lengths, &[(0x1000, 8)]),
        ),
        ("f-input-end", input_running_out()),
    ]
}

pub fn not_taken() -> Vec<(&'static str, Vec<u8>)> {
    let whole = standard(|_| {});
    let entry = entry_offset(&whole);
    vec![
        ("n-entry", standard(|packed| packed.stub.entry[7] = 0xea)),
        (
            "n-no-version",
            standard(|packed| packed.stub.marked = false),
        ),
        ("n-switch-off", whole.clone()),
        ("n-short", whole[..entry + 0x748].to_vec()),
        ("s-short-pass", whole[..entry + 0x749].to_vec()),
        (
            "n-damaged",
            standard(|packed| {
                packed
                    .extra
                    .push(section(b".over", 0x7000, 0x1000, Some(vec![0; 0x1200])));
            }),
        ),
        ("e-upx-mismatch", behind_an_empty_section(true)),
    ]
}

pub fn every_case() -> Vec<(&'static str, Vec<u8>)> {
    let mut cases = successes();
    cases.extend(failures());
    cases.extend(not_taken());
    let limits = standard(|_| {});
    for name in [
        "z-filesize-refuse",
        "z-scansize-refuse",
        "z-filesize-pass",
        "z-scansize-pass",
    ] {
        cases.push((name, limits.clone()));
    }
    cases.push(("p-shift-init", shifted_distance_base()));
    cases.push(("p-shift-wide", wide_extra_bits()));
    cases.push(("s-rebuild-over-1g", rebuilt_past_a_gibibyte()));
    cases.push(("x-stuff-overread", table_read_past_the_image()));
    cases
}

fn long_table() -> Vec<u8> {
    let mut table = SAMPLE_TABLE.to_vec();
    table[27] = 0;
    table[0x1c + 27] = 24;
    table
}

fn run_of(first: u8, size: u32) -> Vec<Token> {
    let longest = 9 + (1u32 << 24) - 1;
    let mut tokens = vec![Token::Literal(first)];
    let mut left = size - 1;
    while left > 0 {
        let mut length = left.min(longest);
        if length < 2 {
            if let Some(Token::Match { length: last, .. }) = tokens.last_mut() {
                *last -= 2;
            }
            length = 3;
        }
        tokens.push(Token::Match {
            distance: 1,
            length,
        });
        left -= length;
    }
    tokens
}

pub fn one_long_block(size: u32) -> Vec<u8> {
    let table = long_table();
    let encoder = Encoder::with_table(&table);
    let room = round_up(size as usize, 0x1000) as u32;
    let mut packed = Packed::of(
        vec![section(
            b".text",
            0x1000,
            room,
            Some(encoder.encode(&run_of(0x41, size), false)),
        )],
        &[(0x1000, size)],
    );
    packed.stub.table = table;
    packed.packer_address = 0x1000 + room;
    packed.bytes()
}

pub fn blocks_over_the_same_bytes(size: u32, count: usize) -> Vec<u8> {
    let table = long_table();
    let encoder = Encoder::with_table(&table);
    let mut streams = vec![encoder.encode(&run_of(0x41, size), false)];
    for _ in 1..count {
        let inner = &streams[0];
        let mut tokens: Vec<Token> = inner.iter().map(|byte| Token::Literal(*byte)).collect();
        tokens.push(Token::Literal(0));
        tokens.extend(run_of(0, size - inner.len() as u32).into_iter().skip(1));
        streams.insert(0, encoder.encode(&tokens, false));
    }
    let second = streams.get(1).cloned().unwrap_or_default();
    let after_calls: Vec<u8> = second
        .windows(2)
        .filter(|pair| pair[0] == 0xe8 || pair[0] == 0xe9)
        .map(|pair| pair[1])
        .collect();
    let marker = (1..=255u8)
        .find(|byte| !after_calls.contains(byte))
        .unwrap();
    let room = round_up(size as usize, 0x1000) as u32;
    let mut packed = Packed::of(
        vec![section(b".text", 0x1000, room, Some(streams[0].clone()))],
        &vec![(0x1000, size); count],
    );
    packed.stub.table = table;
    packed.stub.call_marker = marker;
    packed.packer_address = 0x1000 + room;
    packed.bytes()
}

pub fn image_past_a_gibibyte() -> Vec<u8> {
    let mut packed = Packed::of(vec![text_block()], &one_block());
    packed
        .extra
        .push(section(b".big", 0x7000, 0x4000_0000, None));
    packed.bytes()
}
