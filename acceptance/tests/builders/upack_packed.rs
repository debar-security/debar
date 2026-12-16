use std::collections::{BTreeMap, HashMap};

const IMAGE_BASE: u32 = 0x0040_0000;
const NEW_HEADER_AT: usize = 0x80;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Model {
    IsMatch(u32),
    IsRep(u32),
    Literal(u32, u32),
    Choice,
    Choice2,
    Low(u32),
    Mid(u32),
    High(u32),
    Slot(u32, u32),
    Special(u32, u32),
    Align(u32),
}

struct RangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
    probabilities: HashMap<Model, u32>,
}

impl RangeEncoder {
    fn new() -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
            probabilities: HashMap::new(),
        }
    }

    fn shift_low(&mut self) {
        if self.low < 0xff00_0000 || self.low >= 1 << 32 {
            let carry = u8::try_from(self.low >> 32).unwrap();
            let mut pending = self.cache;
            loop {
                self.out.push(pending.wrapping_add(carry));
                pending = 0xff;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = u8::try_from((self.low >> 24) & 0xff).unwrap();
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00ff_ffff) << 8;
    }

    fn normalise(&mut self) {
        while self.range < 1 << 24 {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn bit(&mut self, model: Model, set: bool) {
        let probability = self.probabilities.entry(model).or_insert(0x400);
        let bound = (self.range >> 11) * *probability;
        if set {
            self.low += u64::from(bound);
            self.range -= bound;
            *probability -= *probability >> 5;
        } else {
            self.range = bound;
            *probability += (0x800 - *probability) >> 5;
        }
        self.normalise();
    }

    fn direct(&mut self, value: u32, count: u32) {
        for at in (0..count).rev() {
            self.range >>= 1;
            if (value >> at) & 1 == 1 {
                self.low += u64::from(self.range);
            }
            self.normalise();
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

#[derive(Clone, Copy)]
pub enum Token {
    Literal(u8),
    Match { distance: usize, length: usize },
}

struct Encoder {
    shift: u32,
    coder: RangeEncoder,
    state: u32,
    repeats: [usize; 4],
    out: Vec<u8>,
}

impl Encoder {
    fn tree(&mut self, model: impl Fn(u32) -> Model, value: u32, bits: u32) {
        let mut node = 1;
        for at in (0..bits).rev() {
            let bit = (value >> at) & 1;
            self.coder.bit(model(node), bit == 1);
            node = node * 2 + bit;
        }
    }

    fn reverse_tree(&mut self, model: impl Fn(u32) -> Model, value: u32, bits: u32) {
        let mut node = 1;
        for at in 0..bits {
            let bit = (value >> at) & 1;
            self.coder.bit(model(node), bit == 1);
            node = node * 2 + bit;
        }
    }

    fn length(&mut self, length: usize) {
        let value = u32::try_from(length - 2).unwrap();
        if value < 8 {
            self.coder.bit(Model::Choice, false);
            self.tree(Model::Low, value, 3);
        } else if value < 16 {
            self.coder.bit(Model::Choice, true);
            self.coder.bit(Model::Choice2, false);
            self.tree(Model::Mid, value - 8, 3);
        } else {
            self.coder.bit(Model::Choice, true);
            self.coder.bit(Model::Choice2, true);
            self.tree(Model::High, value - 16, 8);
        }
    }

    fn literal(&mut self, byte: u8) {
        let context = u32::from(self.out.last().copied().unwrap_or(0)) >> self.shift;
        self.coder.bit(Model::IsMatch(self.state), false);
        if self.state >= 7 {
            let matched = self.out[self.out.len() - self.repeats[0]];
            let mut node = 1;
            for at in (0..8).rev() {
                let bit = u32::from((byte >> at) & 1);
                let match_bit = u32::from((matched >> at) & 1);
                self.coder.bit(
                    Model::Literal(context, 0x100 + match_bit * 0x100 + node),
                    bit == 1,
                );
                node = node * 2 + bit;
                if match_bit != bit {
                    for rest in (0..at).rev() {
                        let bit = u32::from((byte >> rest) & 1);
                        self.coder.bit(Model::Literal(context, node), bit == 1);
                        node = node * 2 + bit;
                    }
                    break;
                }
            }
        } else {
            self.tree(|node| Model::Literal(context, node), u32::from(byte), 8);
        }
        self.state = match self.state {
            0..4 => 0,
            4..10 => self.state - 3,
            _ => self.state - 6,
        };
        self.out.push(byte);
    }

    fn matched(&mut self, distance: usize, length: usize) {
        self.coder.bit(Model::IsMatch(self.state), true);
        self.coder.bit(Model::IsRep(self.state), false);
        self.length(length);
        let coded = u32::try_from(distance - 1).unwrap();
        let slot = if coded < 4 {
            coded
        } else {
            let bits = 32 - coded.leading_zeros();
            2 * (bits - 1) + ((coded >> (bits - 2)) & 1)
        };
        let length_state = u32::try_from((length - 2).min(3)).unwrap();
        self.tree(|node| Model::Slot(length_state, node), slot, 6);
        if slot >= 4 {
            let bits = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << bits;
            let rest = coded - base;
            if slot < 14 {
                self.reverse_tree(|node| Model::Special(base, node), rest, bits);
            } else {
                self.coder.direct(rest >> 4, bits - 4);
                self.reverse_tree(Model::Align, rest & 15, 4);
            }
        }
        self.repeats = [distance, self.repeats[0], self.repeats[1], self.repeats[2]];
        self.state = if self.state < 7 { 7 } else { 10 };
        for _ in 0..length {
            let byte = if distance <= self.out.len() {
                self.out[self.out.len() - distance]
            } else {
                0
            };
            self.out.push(byte);
        }
    }
}

pub struct Encoded {
    pub stream: Vec<u8>,
    pub decoded: Vec<u8>,
}

#[must_use]
pub fn encoded(tokens: &[Token], literal_context_bits: u32) -> Encoded {
    let mut encoder = Encoder {
        shift: 8 - literal_context_bits,
        coder: RangeEncoder::new(),
        state: 0,
        repeats: [1; 4],
        out: Vec::new(),
    };
    for token in tokens {
        match *token {
            Token::Literal(byte) => encoder.literal(byte),
            Token::Match { distance, length } => encoder.matched(distance, length),
        }
    }
    let decoded = encoder.out;
    let stream = encoder.coder.finish();
    assert_eq!(stream[0], 0);
    Encoded {
        stream: stream[1..].to_vec(),
        decoded,
    }
}

#[must_use]
pub fn literals(bytes: &[u8]) -> Vec<Token> {
    bytes.iter().map(|byte| Token::Literal(*byte)).collect()
}

#[must_use]
pub fn greedy_tokens(data: &[u8]) -> Vec<Token> {
    const WINDOW: usize = 0x1000;
    const LONGEST: usize = 273;
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let mut best = (0, 0);
        for start in at.saturating_sub(WINDOW)..at {
            let mut length = 0;
            while at + length < data.len()
                && length < LONGEST
                && data[start + length] == data[at + length]
            {
                length += 1;
            }
            if length > best.0 {
                best = (length, at - start);
            }
        }
        if best.0 >= 3 {
            tokens.push(Token::Match {
                distance: best.1,
                length: best.0,
            });
            at += best.0;
        } else {
            tokens.push(Token::Literal(data[at]));
            at += 1;
        }
    }
    tokens
}

#[must_use]
pub fn calls_filtered(data: &[u8], marker: u8) -> (Vec<u8>, u32) {
    let mut out = data.to_vec();
    let mut at = 0;
    let mut filtered = 0;
    while at + 5 <= out.len() {
        if matches!(out[at], 0xe8 | 0xe9) {
            let relative = i32::from_le_bytes(out[at + 1..at + 5].try_into().unwrap());
            let target = i64::from(relative) + i64::try_from(at).unwrap() + 5;
            if (0..1 << 24).contains(&target) {
                out[at + 1] = marker;
                out[at + 2..at + 5]
                    .copy_from_slice(&u32::try_from(target).unwrap().to_be_bytes()[1..]);
                filtered += 1;
                at += 5;
                continue;
            }
        }
        at += 1;
    }
    (out, filtered)
}

fn put(file: &mut Vec<u8>, at: usize, bytes: &[u8]) {
    if file.len() < at + bytes.len() {
        file.resize(at + bytes.len(), 0);
    }
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

fn le(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

struct Section {
    address: u32,
    size_in_memory: u32,
    raw_at: u32,
    raw_size: u32,
}

fn headers(
    optional_header_bytes: u16,
    entry_point: u32,
    sections: &[Section],
    image_size: u32,
) -> Vec<u8> {
    let section_count = u16::try_from(sections.len()).unwrap();
    let mut file =
        vec![0u8; NEW_HEADER_AT + 0x18 + usize::from(optional_header_bytes) + 40 * sections.len()];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &le(0x80));
    put(&mut file, NEW_HEADER_AT, b"PE\0\0");
    put(&mut file, 0x84, &0x14cu16.to_le_bytes());
    put(&mut file, 0x86, &section_count.to_le_bytes());
    put(&mut file, 0x94, &optional_header_bytes.to_le_bytes());
    put(&mut file, 0x96, &0x10fu16.to_le_bytes());
    let optional = 0x98;
    put(&mut file, optional, &0x10bu16.to_le_bytes());
    put(&mut file, optional + 16, &le(entry_point));
    put(&mut file, optional + 28, &le(IMAGE_BASE));
    put(&mut file, optional + 32, &le(0x1000));
    put(&mut file, optional + 36, &le(0x200));
    put(&mut file, optional + 48, &4u16.to_le_bytes());
    put(&mut file, optional + 56, &le(image_size));
    put(&mut file, optional + 60, &le(0x200));
    put(&mut file, optional + 68, &2u16.to_le_bytes());
    put(&mut file, optional + 72, &le(0x10_0000));
    put(&mut file, optional + 76, &le(0x1000));
    put(&mut file, optional + 80, &le(0x10_0000));
    put(&mut file, optional + 84, &le(0x1000));
    put(&mut file, optional + 92, &le(2));
    let table = optional + usize::from(optional_header_bytes);
    for (index, section) in sections.iter().enumerate() {
        let entry = table + 40 * index;
        put(&mut file, entry, format!(".s{index}").as_bytes());
        put(&mut file, entry + 8, &le(section.size_in_memory));
        put(&mut file, entry + 12, &le(section.address));
        put(&mut file, entry + 16, &le(section.raw_size));
        put(&mut file, entry + 20, &le(section.raw_at));
        put(&mut file, entry + 36, &le(0xe000_0060));
    }
    file
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ThreeSectionForm {
    Upack039,
    Upack0151477,
    Upack0297729,
}

pub struct ThreeSections {
    pub form: ThreeSectionForm,
    pub tokens: Vec<Token>,
    pub literal_context_bits: u32,
    pub calls: Option<u32>,
    pub probability_count: Option<u8>,
    pub shift: Option<u8>,
    pub stub_at: usize,
    pub stub_jump: u8,
    pub head_reads_the_stub_jump_unsigned: bool,
    pub out_at: u32,
    pub stream_cut_to: Option<usize>,
    pub first_room: u32,
}

const MARKER: u8 = 0x11;
const ENTRY_AT: usize = 0x260;
const BLOCK_AT: usize = 0x500;
const TABLE_AT: usize = 0x520;

impl ThreeSections {
    #[must_use]
    pub fn of(payload: &[u8], literal_context_bits: u32) -> (Self, u32) {
        let (filtered, calls) = calls_filtered(payload, MARKER);
        (
            Self {
                form: ThreeSectionForm::Upack039,
                tokens: greedy_tokens(&filtered),
                literal_context_bits,
                calls: None,
                probability_count: None,
                shift: None,
                stub_at: 0x280,
                stub_jump: 0,
                head_reads_the_stub_jump_unsigned: false,
                out_at: 0,
                stream_cut_to: None,
                first_room: 0x4000,
            },
            calls,
        )
    }

    #[must_use]
    pub fn bytes(&self, filtered_calls: u32) -> Vec<u8> {
        let lc = self.literal_context_bits;
        let shift = self.shift.unwrap_or(u8::try_from(8 - lc).unwrap());
        let Encoded { stream, decoded } = encoded(&self.tokens, lc);
        let calls = self.calls.unwrap_or(filtered_calls);
        let probabilities_bytes = 0x1008 + 0xc00 * (1usize << lc);
        let count = self
            .probability_count
            .unwrap_or_else(|| u8::try_from((probabilities_bytes - 0x18).div_ceil(0x400)).unwrap());
        let room0 = self.first_room;
        let stream_room = u32::try_from((stream.len() + 0x10).div_ceil(0x1000) * 0x1000).unwrap();
        let table_to = room0 + stream_room;
        let room1 =
            stream_room + 0x100 + 0x9c + 0x18 + 4 * 0x100 * u32::from(count.max(1)) + 0x1000;
        let room1 = room1.div_ceil(0x1000) * 0x1000;
        let room2: u32 = 0x1000;
        let room = room0 + room1 + room2;
        let vma = IMAGE_BASE + 0x1000;
        let entry = ENTRY_AT;
        let raw1 = u32::try_from(stream.len().div_ceil(0x200) * 0x200).unwrap();
        let sections = [
            Section {
                address: 0x1000,
                size_in_memory: room0,
                raw_at: 0,
                raw_size: 0x800,
            },
            Section {
                address: 0x1000 + room0,
                size_in_memory: room1,
                raw_at: 0x800,
                raw_size: raw1,
            },
            Section {
                address: 0x1000 + room0 + room1,
                size_in_memory: room2,
                raw_at: 0,
                raw_size: 0x800,
            },
        ];
        let mut file = headers(
            0x148,
            0x1000 + u32::try_from(entry).unwrap(),
            &sections,
            0x1000 + room,
        );
        let (block, table) = (BLOCK_AT, TABLE_AT);
        let head = if self.stub_at < 0x2c0 - 0x60 {
            0x2c0
        } else {
            self.stub_at + 0x60
        };
        let marker_at = room0 + room1 + 0x400;
        put(&mut file, 0x400, &[MARKER]);
        let words = self.entry_code_written(&mut file, count, table_to, head);
        let (jecxz, after, shr) = if self.form == ThreeSectionForm::Upack0151477 {
            (head + 45, 7, head + 26)
        } else {
            (head + 42, 8, head + 24)
        };
        put(&mut file, shr, &[0xc1, 0xed, shift]);
        put(&mut file, jecxz, &[0xe3, 0]);
        let after_jecxz = jecxz + 2;
        let landing = usize::try_from(marker_at).unwrap()
            - if self.form == ThreeSectionForm::Upack0297729 {
                2
            } else {
                0
            };
        put(&mut file, after_jecxz + after, &[0xe9]);
        put(
            &mut file,
            after_jecxz + after + 1,
            &le(u32::try_from(landing)
                .unwrap()
                .wrapping_sub(u32::try_from(after_jecxz + after + 32).unwrap())),
        );
        put(&mut file, block, &le(vma + self.out_at));
        put(&mut file, block + 4, &le(0));
        put(&mut file, block + 8, &le(vma + table_to));
        let tail = table + 4 * words;
        put(&mut file, tail - 4, &le(vma + room0));
        let end = vma + self.out_at + u32::try_from(decoded.len()).unwrap();
        if self.form == ThreeSectionForm::Upack0297729 {
            put(&mut file, tail + 0x64, &le(end));
            put(&mut file, tail + 0x40, &le(calls));
        } else {
            put(&mut file, tail + 4, &le(calls));
            put(&mut file, tail + 0xc, &le(vma + self.out_at));
            put(&mut file, tail + 0x34, &le(end));
        }
        file.resize(0x800, 0);
        if let Some(cut) = self.stream_cut_to {
            file.extend_from_slice(&stream[..cut]);
        } else {
            file.extend_from_slice(&stream);
            file.resize(0x800 + usize::try_from(raw1).unwrap(), 0);
        }
        file
    }

    fn entry_code_written(
        &self,
        file: &mut Vec<u8>,
        count: u8,
        table_to: u32,
        head: usize,
    ) -> usize {
        let (entry, block, table) = (ENTRY_AT, BLOCK_AT, TABLE_AT);
        let vma = IMAGE_BASE + 0x1000;
        let stub = self.stub_at;
        if self.form == ThreeSectionForm::Upack0297729 {
            put(file, entry, &[0xbe]);
            put(file, entry + 1, &le(vma + u32::try_from(block).unwrap()));
            put(file, entry + 5, &[0xff, 0x36]);
            put(file, entry + 7, &[0xe9]);
            put(
                file,
                entry + 8,
                &le(u32::try_from(stub - (entry + 0xc)).unwrap()),
            );
            put(file, stub + 6, &[0xbe]);
            put(
                file,
                stub + 7,
                &le(IMAGE_BASE + u32::try_from(table).unwrap()),
            );
            put(file, stub + 11, &[0xbf]);
            put(file, stub + 12, &le(vma + table_to));
            let loads_count_at = stub + 0x25;
            put(file, loads_count_at, &[0xb5, count]);
            put(file, loads_count_at + 11, &[0xe9]);
            put(
                file,
                loads_count_at + 12,
                &le(u32::try_from(head - (stub + 0x35)).unwrap()),
            );
            0x16
        } else {
            put(file, entry, &[0xbe]);
            put(file, entry + 1, &le(vma + u32::try_from(block).unwrap()));
            put(file, entry + 5, &[0xad, 0x50]);
            let jump = u8::try_from(stub - (entry + 0xc)).unwrap();
            put(file, entry + 0xa, &[0xeb, jump]);
            put(file, stub + 7, &[0xbe]);
            put(file, stub + 8, &le(vma + u32::try_from(table).unwrap()));
            put(file, stub + 0x1a, &[0xeb, self.stub_jump]);
            let loads_count_at = stub + 0x1b + 1 + usize::from(self.stub_jump) + 0xa;
            put(file, loads_count_at, &[0xb5, count]);
            put(file, loads_count_at + 9, &[0xe9]);
            let head_reads = if self.head_reads_the_stub_jump_unsigned {
                i64::from(self.stub_jump)
            } else {
                i64::from(self.stub_jump.cast_signed())
            };
            let to_the_head =
                i64::try_from(head).unwrap() - i64::try_from(stub).unwrap() - 0x34 - head_reads;
            put(
                file,
                loads_count_at + 10,
                &le(u32::try_from(to_the_head.rem_euclid(1 << 32)).unwrap()),
            );
            0x27
        }
    }
}

fn two_section_file(
    stream_length: usize,
    entry: u32,
    first_section_at: u32,
) -> (Vec<u8>, u32, u32) {
    let raw1 = u32::try_from(0x800 + stream_length.div_ceil(0x200) * 0x200).unwrap();
    let address1 = 0x3000;
    let raw_at1 = 0x200;
    let sections = [
        Section {
            address: first_section_at,
            size_in_memory: address1 - first_section_at,
            raw_at: 0,
            raw_size: 0,
        },
        Section {
            address: address1,
            size_in_memory: 0x1_0000,
            raw_at: raw_at1,
            raw_size: raw1,
        },
    ];
    let mut file = headers(0xe0, entry, &sections, address1 + 0x1_0000);
    put(
        &mut file,
        usize::try_from(raw_at1 + raw1 - 1).unwrap(),
        &[0],
    );
    (file, address1, raw_at1)
}

pub struct TwoSections039 {
    pub tokens: Vec<Token>,
    pub literal_context_bits: u32,
    pub loops: u32,
    pub step: u32,
    pub first_section_at: u32,
}

impl TwoSections039 {
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let lc = self.literal_context_bits;
        let Encoded { stream, decoded } = encoded(&self.tokens, lc);
        let probabilities_bytes = 0x1008 + 0xc00 * (1usize << lc);
        let count = u8::try_from((probabilities_bytes - 0x18).div_ceil(0x400)).unwrap();
        let out_address = self.first_section_at;
        let entry: u32 = 0x3400;
        let block: u32 = 0x3000;
        let words_at: i64 = 0x7000;
        let input_address: u32 = 0x3800;
        let (mut file, address1, raw_at1) =
            two_section_file(stream.len(), entry, self.first_section_at);
        let mut at_address = |address: u32, bytes: &[u8]| {
            put(
                &mut file,
                usize::try_from(address - address1 + raw_at1).unwrap(),
                bytes,
            );
        };
        at_address(input_address, &stream);
        at_address(entry, &[0x60, 0xe8, 0x09, 0, 0, 0]);
        at_address(entry + 6, &le(entry + 6 - block));
        at_address(entry + 0x3a, &[count]);
        at_address(entry + 0x5f, &[u8::try_from(lc).unwrap()]);
        at_address(
            entry + 0x217,
            &le(out_address.wrapping_sub(entry + 0x217 + 4)),
        );
        at_address(entry + 0x1c1, &[MARKER]);
        at_address(block, &le((IMAGE_BASE + block).wrapping_sub(self.step)));
        let loops = if self.loops == 0 {
            1i128 << 32
        } else {
            i128::from(self.loops)
        };
        let fill_at = u64::try_from(
            (i128::from(words_at) + 4 + loops * (i128::from(self.step) + 4)).rem_euclid(1 << 64),
        )
        .unwrap()
        .cast_signed();
        let probabilities = fill_at + 4 + 0x14;
        if !(0..0x1_0000).contains(&fill_at) {
            let mut tail = Vec::new();
            for value in [
                IMAGE_BASE + u32::try_from(words_at).unwrap(),
                2,
                self.loops,
                IMAGE_BASE + out_address,
            ] {
                tail.extend_from_slice(&le(value));
            }
            at_address(block + 4, &tail);
            return file;
        }
        let mut words: BTreeMap<i64, u32> = BTreeMap::new();
        words.insert(fill_at, 0x400);
        words.insert(words_at, self.loops);
        words.insert(words_at + 4, IMAGE_BASE + out_address);
        words.insert(
            probabilities - 4,
            (IMAGE_BASE + input_address).wrapping_sub(self.step),
        );
        words.insert(probabilities, 0);
        words.insert(probabilities + 4, u32::MAX);
        for index in 2..6 {
            words.entry(probabilities + 4 * index).or_insert(1);
        }
        words.insert(
            words_at + 0x2c,
            IMAGE_BASE + out_address + u32::try_from(decoded.len()).unwrap(),
        );
        words.insert(words_at + 0x48, 0);
        let first_fill = (probabilities + 0x18).max(words.keys().max().unwrap() + 4);
        let count_of_words = (first_fill - words_at) / 4;
        let mut tail = Vec::new();
        tail.extend_from_slice(&le(IMAGE_BASE + u32::try_from(words_at).unwrap()));
        tail.extend_from_slice(&le(u32::try_from(count_of_words).unwrap()));
        for index in 0..count_of_words {
            let at = words_at + 4 * index;
            let value = words
                .get(&at)
                .copied()
                .unwrap_or(if at >= probabilities + 0x18 { 0x400 } else { 0 });
            tail.extend_from_slice(&le(value));
        }
        at_address(block + 4, &tail);
        file
    }
}

#[must_use]
pub fn two_sections_11(payload: &[u8], literal_context_bits: u32) -> Vec<u8> {
    let lc = literal_context_bits;
    let Encoded { stream, decoded } = encoded(&greedy_tokens(payload), lc);
    let probabilities_bytes = 0x1008 + 0xc00 * (1usize << lc);
    let count = u8::try_from((probabilities_bytes - 0x18).div_ceil(0x400)).unwrap();
    let out_address: u32 = 0x1000;
    let entry: u32 = 0x3400;
    let words_at: u32 = 0x7000;
    let input_address: u32 = 0x3800;
    let (mut file, address1, raw_at1) = two_section_file(stream.len(), entry, 0x1000);
    put(
        &mut file,
        0x130,
        &le(IMAGE_BASE + out_address + u32::try_from(decoded.len()).unwrap()),
    );
    put(&mut file, 0x148, &le(IMAGE_BASE + words_at));
    put(&mut file, 0x14c, &le(IMAGE_BASE + input_address));
    put(&mut file, 0x150, &le(IMAGE_BASE + out_address));
    let mut at_address = |address: u32, bytes: &[u8]| {
        put(
            &mut file,
            usize::try_from(address - address1 + raw_at1).unwrap(),
            bytes,
        );
    };
    at_address(input_address, &stream);
    at_address(entry, &[0xbe]);
    at_address(entry + 1, &le(IMAGE_BASE + 0x148));
    at_address(entry + 5, &[0xad, 0x8b, 0xf8]);
    at_address(entry + 0x1b, &[count]);
    at_address(entry + 0x41, &[u8::try_from(lc).unwrap()]);
    at_address(entry + 0x174, &le(0));
    at_address(entry + 0x184, &[MARKER]);
    at_address(
        entry + 0x1a4,
        &le(out_address.wrapping_sub(entry + 0x1a4 + 4)),
    );
    file
}

pub const MARKED_TEXT_START: &[u8] = b"DEBARUPACKMARKER-0123456789 ";

#[must_use]
pub fn marked_text() -> Vec<u8> {
    let mut text = MARKED_TEXT_START.repeat(4);
    text.extend(b"The quick brown fox jumps over the lazy dog. ".repeat(6));
    text.extend_from_slice(&[0xe8, 0x10, 0, 0, 0]);
    text.extend_from_slice(&[0x90; 16]);
    text.extend_from_slice(&[0xe9, 0xf0, 0xff, 0xff, 0xff]);
    text.extend(b"tail".repeat(8));
    text
}
