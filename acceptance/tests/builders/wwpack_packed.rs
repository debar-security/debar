use std::collections::HashMap;

pub const MARKER: &[u8] = b"DEBARWWPACKMARKER";
pub const ENTRY_HEAD: [u8; 7] = [0x53, 0x55, 0x8b, 0xe8, 0x33, 0xdb, 0xeb];
pub const ENTRY_AT_68: [u8; 19] = [
    0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x2d, 0x6d, 0x00, 0x00, 0x00, 0x50, 0x60, 0x33, 0xc9, 0x50,
    0x58, 0x50, 0x50,
];
const IMAGE_BASE: u32 = 0x40_0000;
const LONGEST: u32 = 16_383;
const FARTHEST: u32 = 0x5fe1 + 0x7fff;
const SECTION_TABLE: usize = 0x178;
const WORDS: [&[u8]; 17] = [
    b"push",
    b"ebp",
    b"mov",
    b"esp",
    b"call",
    b"ret",
    b"DEBAR",
    b"WWPACK",
    b"section",
    b"image",
    b"\x00\x00\x00",
    b"\xff\xff",
    b"\x90",
    b"\xcc\xcc\xcc\xcc",
    b"kernel32",
    b"LoadLibraryA",
    b"Get",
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

    fn random_bytes(&mut self, count: usize) -> Vec<u8> {
        assert_eq!(count % 4, 0);
        (0..count / 4)
            .flat_map(|_| self.next_word().to_le_bytes())
            .collect()
    }
}

fn random_bytes(count: usize, seed: u32) -> Vec<u8> {
    PythonRandom::new(seed).random_bytes(count)
}

fn round_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    assert!(at + field.len() <= bytes.len(), "{at:#x} {}", field.len());
    bytes[at..at + field.len()].copy_from_slice(field);
}

fn put_word(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

fn put_half(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

fn with_word(mut file: Vec<u8>, at: usize, value: u32) -> Vec<u8> {
    put_word(&mut file, at, value);
    file
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Word(u32),
    Match(u32, u32),
    WideMatch(u32, u32),
    End,
}

struct Writer {
    out: Vec<u8>,
    current: usize,
    value: u32,
    left: u32,
}

impl Writer {
    fn new() -> Self {
        Self {
            out: vec![0; 4],
            current: 0,
            value: 0,
            left: 32,
        }
    }

    fn next_word(&mut self) {
        put_word(&mut self.out, self.current, self.value);
        self.current = self.out.len();
        self.out.extend_from_slice(&[0; 4]);
        self.value = 0;
        self.left = 32;
    }

    fn bits(&mut self, count: u32, value: u32) {
        assert!(
            count > 0 && count <= 15 && value < (1 << count),
            "{count} {value}"
        );
        if self.left >= count {
            self.value |= value << (self.left - count);
            self.left -= count;
            if self.left == 0 {
                self.next_word();
            }
        } else {
            let rest = count - self.left;
            self.value |= value >> rest;
            self.next_word();
            self.value |= (value & ((1 << rest) - 1)) << (32 - rest);
            self.left = 32 - rest;
        }
    }

    fn byte(&mut self, byte: u8) {
        self.out.push(byte);
    }

    fn finish(mut self) -> (Vec<u8>, bool) {
        let used_up = self.left == 32 && self.current == self.out.len() - 4;
        put_word(&mut self.out, self.current, self.value);
        (self.out, used_up)
    }
}

fn put_distance(writer: &mut Writer, distance: u32) {
    for width in 5..13u32 {
        let low = (1 << width) - 31;
        let high = (1 << (width + 1)) - 32;
        if (low..=high).contains(&distance) {
            match width {
                5..=7 => writer.bits(3, width - 5),
                8 | 9 => {
                    writer.bits(3, 3);
                    writer.bits(1, width - 8);
                }
                10 | 11 => {
                    writer.bits(3, 4);
                    writer.bits(1, width - 10);
                }
                _ => writer.bits(3, 5),
            }
            writer.bits(width, distance - low);
            return;
        }
    }
    assert!(distance <= FARTHEST, "distance {distance}");
    if distance <= 0x1fe1 + 0x3fff {
        writer.bits(3, 6);
        writer.bits(14, distance - 0x1fe1);
    } else {
        writer.bits(3, 7);
        writer.bits(15, distance - 0x5fe1);
    }
}

fn put_length(writer: &mut Writer, length: u32, wide: bool) {
    let mut send = |pieces: &[(u32, u32)]| {
        for &(count, value) in pieces {
            writer.bits(count, value);
        }
    };
    if wide || !(5..=252).contains(&length) {
        assert!(length <= LONGEST);
        send(&[(1, 1), (3, 0), (4, 0), (1, 0), (1, 0), (1, 0), (14, length)]);
    } else if length <= 6 {
        send(&[(1, 0), (1, length - 5)]);
    } else if length <= 13 {
        send(&[(1, 1), (3, length - 6)]);
    } else if length <= 28 {
        send(&[(1, 1), (3, 0), (4, length - 13)]);
    } else if length <= 60 {
        send(&[(1, 1), (3, 0), (4, 0), (1, 1), (5, length - 29)]);
    } else if length <= 124 {
        send(&[(1, 1), (3, 0), (4, 0), (1, 0), (1, 1), (6, length - 61)]);
    } else {
        send(&[
            (1, 1),
            (3, 0),
            (4, 0),
            (1, 0),
            (1, 0),
            (1, 1),
            (7, length - 125),
        ]);
    }
}

fn put_word_distance(writer: &mut Writer, distance: u32) {
    let (form, (width, low)) = [(5u32, 1u32), (6, 33), (8, 97), (9, 353)]
        .into_iter()
        .enumerate()
        .find(|&(form, (width, low))| {
            (low..low + (1 << width) - u32::from(form == 3)).contains(&distance)
        })
        .unwrap();
    writer.bits(2, form as u32);
    writer.bits(width, distance - low);
}

fn put_token(writer: &mut Writer, token: Token) {
    match token {
        Token::Literal(byte) => {
            writer.bits(1, 0);
            writer.byte(byte);
        }
        Token::Word(distance) => {
            writer.bits(1, 1);
            writer.bits(2, 3);
            put_word_distance(writer, distance);
        }
        Token::Match(distance, length) | Token::WideMatch(distance, length) => {
            let wide = matches!(token, Token::WideMatch(..));
            let short = (length == 3 || length == 4) && !wide;
            writer.bits(1, 1);
            writer.bits(2, if short { length - 2 } else { 0 });
            put_distance(writer, distance);
            if !short {
                put_length(writer, length, wide);
            }
        }
        Token::End => {
            writer.bits(1, 1);
            writer.bits(2, 3);
            writer.bits(2, 3);
            writer.bits(9, 0x1ff);
        }
    }
}

fn encoded_with_state(tokens: &[Token]) -> (Vec<u8>, bool) {
    let mut writer = Writer::new();
    for &token in tokens {
        put_token(&mut writer, token);
    }
    writer.finish()
}

pub fn encoded(tokens: &[Token]) -> Vec<u8> {
    encoded_with_state(tokens).0
}

fn padded(mut stream: Vec<u8>) -> Vec<u8> {
    stream.resize(round_up(stream.len(), 4), 0);
    stream
}

fn applied(tokens: &[Token], image: &mut [u8], mut at: usize) -> usize {
    for &token in tokens {
        match token {
            Token::Literal(byte) => {
                image[at] = byte;
                at += 1;
            }
            Token::Word(distance) => {
                for _ in 0..2 {
                    image[at] = image[at - distance as usize];
                    at += 1;
                }
            }
            Token::Match(distance, length) | Token::WideMatch(distance, length) => {
                for _ in 0..length {
                    image[at] = image[at - distance as usize];
                    at += 1;
                }
            }
            Token::End => {}
        }
    }
    at
}

pub fn greedy(plain: &[u8], context: &[u8]) -> Vec<Token> {
    let data: Vec<u8> = context.iter().chain(plain).copied().collect();
    let mut heads: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let mut tokens = Vec::new();
    let remember = |heads: &mut HashMap<[u8; 3], Vec<usize>>, at: usize| {
        if at + 3 <= data.len() {
            heads
                .entry([data[at], data[at + 1], data[at + 2]])
                .or_default()
                .push(at);
        }
    };
    for at in 0..context.len() {
        remember(&mut heads, at);
    }
    let mut at = context.len();
    while at < data.len() {
        let (mut best_length, mut best_distance) = (0usize, 0usize);
        if at + 3 <= data.len()
            && let Some(starts) = heads.get(&[data[at], data[at + 1], data[at + 2]])
        {
            for &start in starts.iter().rev().take(16) {
                let distance = at - start;
                if distance > FARTHEST as usize {
                    break;
                }
                let mut length = 0;
                while at + length < data.len()
                    && length < LONGEST as usize
                    && data[start + length] == data[at + length]
                {
                    length += 1;
                }
                if length > best_length {
                    (best_length, best_distance) = (length, distance);
                }
            }
        }
        if best_length >= 3 {
            tokens.push(Token::Match(best_distance as u32, best_length as u32));
            for position in at..at + best_length {
                remember(&mut heads, position);
            }
            at += best_length;
            continue;
        }
        if at >= 1 && at + 2 <= data.len() {
            let word = (1..=at.min(863))
                .find(|&distance| data[at - distance..at - distance + 2] == data[at..at + 2]);
            if let Some(distance) = word {
                tokens.push(Token::Word(distance as u32));
                remember(&mut heads, at);
                remember(&mut heads, at + 1);
                at += 2;
                continue;
            }
        }
        tokens.push(Token::Literal(data[at]));
        remember(&mut heads, at);
        at += 1;
    }
    tokens.push(Token::End);
    tokens
}

pub fn stream_for(plain: &[u8]) -> Vec<u8> {
    padded(encoded(&greedy(plain, &[])))
}

#[derive(Clone)]
pub struct Section {
    pub name: &'static [u8],
    pub address: u32,
    pub room: u32,
    pub data: Option<Vec<u8>>,
    pub at: Option<usize>,
    pub raw_size: Option<u32>,
}

pub fn section(name: &'static [u8], address: u32, room: u32, data: Vec<u8>) -> Section {
    Section {
        name,
        address,
        room,
        data: Some(data),
        at: None,
        raw_size: None,
    }
}

pub fn without_data(
    name: &'static [u8],
    address: u32,
    room: u32,
    at: usize,
    raw_size: u32,
) -> Section {
    Section {
        name,
        address,
        room,
        data: None,
        at: Some(at),
        raw_size: Some(raw_size),
    }
}

fn placed_at(mut section: Section, at: usize) -> Section {
    section.at = Some(at);
    section
}

#[derive(Clone, Copy)]
pub struct Layout {
    pub entry_point: Option<u32>,
    pub headers: usize,
    pub file_alignment: usize,
    pub section_alignment: u32,
    pub new_header: usize,
    pub image_size: Option<u32>,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            entry_point: None,
            headers: 0x400,
            file_alignment: 0x200,
            section_alignment: 0x1000,
            new_header: 0x80,
            image_size: None,
        }
    }
}

struct TableEntry {
    name: &'static [u8],
    address: u32,
    room: u32,
    at: u32,
    raw_size: u32,
}

fn pe_header(size: usize, table: &[TableEntry], entry_point: u32, layout: &Layout) -> Vec<u8> {
    let mut header = vec![0u8; size];
    put(&mut header, 0, b"MZ");
    put_word(&mut header, 0x3c, layout.new_header as u32);
    let new_header = layout.new_header;
    put(&mut header, new_header, b"PE\0\0");
    put_half(&mut header, new_header + 4, 0x14c);
    put_half(&mut header, new_header + 6, table.len() as u16);
    put_half(&mut header, new_header + 20, 0xe0);
    put_half(&mut header, new_header + 22, 0x10f);
    let optional = new_header + 0x18;
    put_half(&mut header, optional, 0x10b);
    put_word(&mut header, optional + 16, entry_point);
    put_word(&mut header, optional + 28, IMAGE_BASE);
    put_word(&mut header, optional + 32, layout.section_alignment);
    put_word(&mut header, optional + 36, layout.file_alignment as u32);
    put_half(&mut header, optional + 40, 4);
    put_half(&mut header, optional + 48, 4);
    let image_size = layout.image_size.unwrap_or_else(|| {
        let end = table
            .iter()
            .map(|entry| entry.address + entry.room)
            .max()
            .unwrap();
        round_up(end as usize, layout.section_alignment as usize) as u32
    });
    put_word(&mut header, optional + 56, image_size);
    put_word(&mut header, optional + 60, layout.headers as u32);
    put_half(&mut header, optional + 68, 2);
    for (step, value) in [0x10000u32, 0x1000, 0x10000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put_word(&mut header, optional + 72 + 4 * step, value);
    }
    put_word(&mut header, optional + 92, 16);
    let table_at = optional + 0xe0;
    assert!(table_at + 40 * table.len() <= size);
    for (index, entry) in table.iter().enumerate() {
        let at = table_at + 40 * index;
        put(&mut header, at, entry.name);
        put_word(&mut header, at + 8, entry.room);
        put_word(&mut header, at + 12, entry.address);
        put_word(&mut header, at + 16, entry.raw_size);
        put_word(&mut header, at + 20, entry.at);
        put_word(&mut header, at + 36, 0xe000_0060);
    }
    header
}

pub fn laid_out(sections: &[Section], layout: &Layout) -> Vec<u8> {
    let entry_point = layout
        .entry_point
        .unwrap_or_else(|| sections.last().unwrap().address);
    let mut at = layout.headers;
    let mut table = Vec::new();
    let mut placed = Vec::new();
    for section in sections {
        let Some(data) = &section.data else {
            table.push(TableEntry {
                name: section.name,
                address: section.address,
                room: section.room,
                at: section.at.unwrap_or(0) as u32,
                raw_size: section.raw_size.unwrap_or(0),
            });
            continue;
        };
        let start = section.at.unwrap_or(at);
        table.push(TableEntry {
            name: section.name,
            address: section.address,
            room: section.room,
            at: start as u32,
            raw_size: section
                .raw_size
                .unwrap_or(round_up(data.len(), layout.file_alignment) as u32),
        });
        at = at.max(round_up(start + data.len(), layout.file_alignment));
        placed.push((start, data));
    }
    let mut file = pe_header(at.max(layout.headers), &table, entry_point, layout);
    for (start, data) in placed {
        if start + data.len() > file.len() {
            file.resize(start + data.len(), 0);
        }
        put(&mut file, start, data);
    }
    file
}

pub enum Record {
    Placed {
        source: u32,
        at: u32,
        length: u32,
        flag: u8,
    },
    Raw {
        delta: u32,
        dwords: u32,
        source_end: u32,
        flag: u8,
    },
}

pub fn placed(source: u32, at: u32, length: usize, flag: u8) -> Record {
    Record::Placed {
        source,
        at,
        length: length as u32,
        flag,
    }
}

pub struct Packer {
    pub records: Vec<Record>,
    pub address: u32,
    pub original_entry_point: u32,
    pub size: usize,
    pub entry: bool,
}

impl Packer {
    pub fn of(records: Vec<Record>, address: u32) -> Self {
        Self {
            records,
            address,
            original_entry_point: 0x1010,
            size: 0x400,
            entry: true,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut packer = vec![0u8; self.size];
        if self.entry {
            put(&mut packer, 0, &ENTRY_HEAD);
            put(&mut packer, 0x68, &ENTRY_AT_68);
        }
        put_word(
            &mut packer,
            0x295,
            self.original_entry_point
                .wrapping_sub(self.address)
                .wrapping_sub(0x299),
        );
        let mut at = 0x2a1;
        for record in &self.records {
            let (delta, dwords, source_end, flag) = match *record {
                Record::Raw {
                    delta,
                    dwords,
                    source_end,
                    flag,
                } => (delta, dwords, source_end, flag),
                Record::Placed {
                    source,
                    at,
                    length,
                    flag,
                } => {
                    assert_eq!(length % 4, 0);
                    (
                        self.address.wrapping_sub(source),
                        length / 4,
                        (at + length - 4).wrapping_sub(source),
                        flag,
                    )
                }
            };
            let mut fields = Vec::new();
            for value in [delta, 0, dwords, source_end] {
                fields.extend_from_slice(&value.to_le_bytes());
            }
            fields.push(flag);
            put(&mut packer, at, &fields);
            at += 17;
        }
        packer
    }
}

fn packer(records: Vec<Record>, address: u32) -> Vec<u8> {
    Packer::of(records, address).bytes()
}

pub fn plain_text(count: usize, seed: u32, marker: bool) -> Vec<u8> {
    let mut random = PythonRandom::new(seed);
    let mut out = Vec::new();
    if marker {
        out.extend_from_slice(b"<PACKMARKER|DEBARWW>");
    }
    while out.len() < count - 64 {
        let word = WORDS[random.below(WORDS.len() as u32) as usize];
        out.extend_from_slice(word);
        out.push(random.below(256) as u8);
        if marker && out.len() > count / 2 && !holds_the_marker(&out) {
            out.extend_from_slice(b"DEBARWWPACKMARKER");
        }
    }
    out.resize(count, 0);
    assert!(!marker || holds_the_marker(&out));
    out
}

pub fn holds_the_marker(contents: &[u8]) -> bool {
    contents
        .windows(MARKER.len())
        .any(|window| window == MARKER)
}

pub struct Standard {
    pub plain: Vec<u8>,
    pub stream: Option<Vec<u8>>,
    pub pad: usize,
    pub records: Option<Vec<Record>>,
    pub data_room: u32,
    pub packer_size: usize,
    pub layout: Layout,
}

impl Default for Standard {
    fn default() -> Self {
        Self {
            plain: plain_text(0x1800, 1, true),
            stream: None,
            pad: 0,
            records: None,
            data_room: 0x4000,
            packer_size: 0x400,
            layout: Layout::default(),
        }
    }
}

impl Standard {
    pub fn bytes(self) -> Vec<u8> {
        let mut stream = self.stream.unwrap_or_else(|| stream_for(&self.plain));
        stream.resize(stream.len() + self.pad, 0);
        let address = 0x2000 + self.data_room;
        let records = self
            .records
            .unwrap_or_else(|| vec![placed(0x2000, 0x2000, stream.len(), 0)]);
        let mut packer = Packer::of(records, address);
        packer.size = self.packer_size;
        laid_out(
            &[
                section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
                section(b".data", 0x2000, self.data_room, stream),
                section(b".WWP32", address, 0x1000, packer.bytes()),
            ],
            &self.layout,
        )
    }
}

fn standard() -> Vec<u8> {
    Standard::default().bytes()
}

fn with_stream(stream: Vec<u8>) -> Vec<u8> {
    let length = stream.len();
    Standard {
        stream: Some(stream),
        records: Some(vec![placed(0x2000, 0x2000, length, 0)]),
        ..Standard::default()
    }
    .bytes()
}

fn tokens_every_form() -> Vec<Token> {
    let mut random = PythonRandom::new(5);
    let mut tokens: Vec<Token> = b"<every form>".iter().map(|&b| Token::Literal(b)).collect();
    for distance in [1, 32, 33, 96, 97, 352, 353, 863] {
        tokens.push(Token::Word(distance));
    }
    let mut distances = Vec::new();
    for width in 5..13u32 {
        distances.push((1 << width) - 31);
        distances.push((1 << (width + 1)) - 32);
    }
    distances.extend([0x1fe1, 0x1fe1 + 0x3fff, 0x5fe1, FARTHEST]);
    let lengths = [
        3, 4, 5, 6, 7, 13, 14, 28, 29, 60, 61, 124, 125, 252, 253, 1000, LONGEST,
    ];
    for (index, &distance) in distances.iter().enumerate() {
        tokens.push(Token::Match(distance, lengths[index % lengths.len()]));
        tokens.push(Token::Literal(random.below(256) as u8));
    }
    for &length in &lengths {
        tokens.push(Token::Match(7, length));
    }
    for length in [1, 2, 3, 4, 5, 252] {
        tokens.push(Token::WideMatch(3, length));
    }
    tokens.extend(b"DEBARWW".iter().map(|&b| Token::Literal(b)));
    let mut scratch = vec![0u8; 0x21000];
    let at = applied(&tokens, &mut scratch, 0x11000);
    tokens.push(Token::Match(at as u32 - 0x10fe0, 10));
    tokens.push(Token::End);
    tokens
}

fn every_form() -> Vec<u8> {
    let mut text = random_bytes(0x10000, 11);
    put(&mut text, 0xffe0, b"PACKMARKER");
    let stream = padded(encoded(&tokens_every_form()));
    let address = 0x21000;
    let length = stream.len();
    laid_out(
        &[
            section(b".text", 0x1000, 0x10000, text),
            section(b".data", 0x11000, 0x10000, stream),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x11000, 0x11000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}

fn two_streams(first_flag: u8, third_record: bool, second_cut: usize) -> Vec<u8> {
    let first = stream_for(&plain_text(0x1000, 2, true));
    let second = stream_for(&plain_text(0x800, 3, false));
    let address = 0x6000;
    let mut records = vec![placed(0x2000, 0x2000, first.len(), first_flag)];
    if third_record {
        records.push(placed(0x4000, 0x4000, second.len(), 1));
    }
    records.push(placed(0x4000, 0x4000, second.len() - second_cut, 0));
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x2000, first),
            section(b".rdata", 0x4000, 0x2000, second),
            section(b".WWP32", address, 0x1000, packer(records, address)),
        ],
        &Layout::default(),
    )
}

fn second_reads_first() -> Vec<u8> {
    let second = stream_for(&plain_text(0x800, 4, true));
    let first = stream_for(&second);
    let address = 0x6000;
    let records = vec![
        placed(0x4000, 0x4000, first.len(), 1),
        placed(0x4000, 0x4000, second.len(), 0),
    ];
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".rdata", 0x4000, 0x2000, first),
            section(b".WWP32", address, 0x1000, packer(records, address)),
        ],
        &Layout::default(),
    )
}

fn ff_tail() -> Vec<u8> {
    let plain = plain_text(0x200, 5, true);
    let stream = stream_for(&plain);
    let length = stream.len();
    Standard {
        plain,
        stream: Some(stream),
        pad: 0x400 + 0x200,
        records: Some(vec![placed(0x2000, 0x2000, length + 0x400, 0)]),
        ..Standard::default()
    }
    .bytes()
}

fn over_next() -> Vec<u8> {
    let stream = stream_for(&plain_text(0x2400, 6, true));
    let address = 0x6000;
    let length = stream.len();
    assert!(length + 0x200 <= 0x2000);
    let mut data = stream;
    data.extend(random_bytes(0x200, 8));
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x2000, data),
            section(b".tail", 0x4000, 0x2000, random_bytes(0x800, 9)),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}

fn back_into_text() -> Vec<u8> {
    let mut text = random_bytes(0x200, 7);
    put(&mut text, 0x100, b"PACKMARKER");
    let mut context = vec![0u8; 0x1000];
    context.extend_from_slice(&text);
    context.resize(0x2000, 0);
    let mut plain = text[0x40..0x80].to_vec();
    plain.extend_from_slice(b"DEBARWWPACKMARKER");
    plain.extend_from_slice(&[0; 0x40]);
    plain.extend(plain_text(0x200, 12, false));
    let tokens = greedy(&plain, &context);
    assert!(
        tokens[..3]
            .iter()
            .any(|token| matches!(token, Token::Match(distance, _) if *distance > 0x40))
    );
    let stream = padded(encoded(&tokens));
    let address = 0x4000;
    let length = stream.len();
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, text),
            section(b".data", 0x2000, 0x2000, stream),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}

fn end_at_word(padded_by_a_word: bool) -> Vec<u8> {
    let mut tokens = greedy(&plain_text(0x100, 13, false), &[]);
    tokens.pop();
    let mut found = None;
    for extra in 0..64 {
        let mut tried = tokens.clone();
        tried.extend(std::iter::repeat_n(Token::Literal(0x41), extra));
        tried.push(Token::End);
        let (stream, used_up) = encoded_with_state(&tried);
        if used_up {
            found = Some(stream);
            break;
        }
    }
    let mut stream = found.unwrap();
    assert_eq!(stream[stream.len() - 4..], [0; 4]);
    if !padded_by_a_word {
        stream.truncate(stream.len() - 4);
    }
    with_stream(stream)
}

fn no_records(packer_bytes: usize) -> Vec<u8> {
    let plain = plain_text(0x1000, 1, true);
    let stream = stream_for(&plain);
    let mut file = Standard {
        plain,
        stream: Some(stream),
        records: Some(Vec::new()),
        ..Standard::default()
    }
    .bytes();
    let raw = file.len() - 0x400;
    file.truncate(raw + packer_bytes);
    file
}

fn head_gap() -> Vec<u8> {
    let stream = stream_for(&plain_text(0x1000, 1, true));
    let address = 0x6000;
    let length = stream.len();
    let packer_at = round_up(0x800 + length, 0x200);
    let mut file = laid_out(
        &[
            placed_at(
                section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
                0x600,
            ),
            placed_at(section(b".data", 0x2000, 0x4000, stream), 0x800),
            placed_at(
                section(
                    b".WWP32",
                    address,
                    0x1000,
                    packer(vec![placed(0x2000, 0x2000, length, 0)], address),
                ),
                packer_at,
            ),
        ],
        &Layout {
            headers: 0x200,
            ..Layout::default()
        },
    );
    put(&mut file, 0x200, &random_bytes(0x400, 21));
    file
}

fn entry_bytes(length: usize) -> Vec<u8> {
    let mut entry = vec![0u8; length];
    put(&mut entry, 0, &ENTRY_HEAD);
    put(&mut entry, 0x68, &ENTRY_AT_68);
    entry
}

pub fn entry_in_headers(bytes_after_the_entry: usize) -> Vec<u8> {
    let stream = stream_for(&plain_text(0x1000, 1, true));
    let address = 0x6000;
    let length = stream.len();
    let mut packer = Packer::of(vec![placed(0x2000, 0x2000, length, 0)], address);
    packer.entry = false;
    let mut file = laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x4000, stream),
            section(b".WWP32", address, 0x1000, packer.bytes()),
        ],
        &Layout::default(),
    );
    assert!(file.len() <= 0x6000);
    file.resize(0x6000, 0);
    file.extend(entry_bytes(bytes_after_the_entry));
    with_word(file, 0x80 + 0x18 + 60, 0x7000)
}

fn section_over_headers() -> Vec<u8> {
    let stream = stream_for(&plain_text(0x1000, 1, true));
    let address = 0x6000;
    let length = stream.len();
    laid_out(
        &[
            section(b".text", 0x200, 0x200, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x4000, stream),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout {
            section_alignment: 0x200,
            ..Layout::default()
        },
    )
}

pub fn entry_in_earlier(bytes_after_the_entry: usize) -> Vec<u8> {
    let stream = stream_for(&plain_text(0x1000, 1, true));
    let mut data = vec![0u8; round_up(stream.len(), 0x200) + 0x4000];
    put(&mut data, 0, &stream);
    data.truncate(0x4000);
    data.extend(entry_bytes(bytes_after_the_entry));
    let data_length = data.len();
    let file = laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x5000, data),
            without_data(b".WWP32", 0x6000, 0x1000, 0x400, 0),
        ],
        &Layout::default(),
    );
    file[..0x600 + data_length].to_vec()
}

fn header_from_block() -> Vec<u8> {
    let address = 0x6000;
    let block_bytes = 0x1c0;
    let mut file = laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x4000, random_bytes(0x200, 8)),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0, 0x40, block_bytes, 0)], address),
            ),
        ],
        &Layout {
            new_header: 0x200,
            ..Layout::default()
        },
    );
    let mut plain = file[0x40..0x370].to_vec();
    put_half(&mut plain, 0x200 - 0x40 + 20, 0x108);
    put_word(&mut plain, 0x200 - 0x40 + 0x18 + 56, 0x9000);
    put(&mut plain, 0x100, b"PACKMARKERDEBARWW");
    let mut stream = padded(encoded(&greedy(&plain, &[])));
    assert!(stream.len() <= block_bytes);
    stream.resize(block_bytes, 0);
    put(&mut file, 0x40, &stream);
    file
}

fn removed_first() -> Vec<u8> {
    let stream = stream_for(&plain_text(0x1000, 1, true));
    let address = 0x6000;
    let length = stream.len();
    laid_out(
        &[
            without_data(b".gone", 0x8000, 0x1000, 0x10_0000, 0x200),
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, 0x4000, stream),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}

pub fn upx_first(sizes_refused_by_upx: bool) -> Vec<u8> {
    let mut stream = stream_for(&plain_text(0x1000, 1, true));
    let address = 0x7000;
    let data_room = if sizes_refused_by_upx { 0x200 } else { 0x4000 };
    if sizes_refused_by_upx {
        stream.resize(0x2000, 0);
    }
    let length = stream.len();
    let empty_room = if sizes_refused_by_upx { 0x10 } else { 0x1000 };
    laid_out(
        &[
            without_data(b".bss", 0x1000, empty_room, 0x400, 0),
            section(b".data", 0x2000, data_room, stream),
            section(b".text", 0x6000, 0x1000, random_bytes(0x200, 7)),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}

fn raw_table(entries: &[(&'static [u8], u32, u32, u32, u32)]) -> Vec<TableEntry> {
    entries
        .iter()
        .map(|&(name, address, room, at, raw_size)| TableEntry {
            name,
            address,
            room,
            at,
            raw_size,
        })
        .collect()
}

fn no_record() -> Vec<Record> {
    vec![Record::Raw {
        delta: 0,
        dwords: 0,
        source_end: 0,
        flag: 0,
    }]
}

fn pe_past_image() -> Vec<u8> {
    let table = raw_table(&[
        (b".text", 0x200, 0x200, 0x200, 0x200),
        (b".WWP32", 0x400, 0x400, 0x400, 0x400),
    ]);
    let mut file = pe_header(
        0x1200,
        &table,
        0x400,
        &Layout {
            section_alignment: 0x200,
            headers: 0x200,
            new_header: 0x1000,
            ..Layout::default()
        },
    );
    put(&mut file, 0x200, &random_bytes(0x200, 7));
    put(&mut file, 0x400, &packer(no_record(), 0x400));
    file
}

fn table_past_image() -> Vec<u8> {
    let table = raw_table(&[
        (b".text", 0x100, 0xa0, 0x100, 0xa0),
        (b".WWP32", 0x200, 0x400, 0x200, 0x400),
    ]);
    let mut file = pe_header(
        0x600,
        &table,
        0x200,
        &Layout {
            section_alignment: 0x20,
            file_alignment: 0x20,
            headers: 0x100,
            ..Layout::default()
        },
    );
    put(&mut file, 0x200, &packer(no_record(), 0x200));
    file
}

fn stream_position_wrapping() -> Vec<u8> {
    let plain = plain_text(0x1000, 1, true);
    let stream = stream_for(&plain);
    let length = stream.len() as u32;
    Standard {
        plain,
        stream: Some(stream),
        records: Some(vec![Record::Raw {
            delta: 0x6000 + 0x1000,
            dwords: length / 4,
            source_end: 0x3000 + length - 4,
            flag: 0,
        }]),
        ..Standard::default()
    }
    .bytes()
}

fn literal_past() -> Vec<u8> {
    let mut tokens = vec![Token::Literal(0x41); 3];
    tokens.push(Token::End);
    let mut stream = encoded(&tokens)[..4].to_vec();
    stream.extend_from_slice(&[0; 4]);
    Standard {
        stream: Some(stream),
        records: Some(vec![placed(0x2000, 0x2000, 4, 0)]),
        ..Standard::default()
    }
    .bytes()
}

fn raw_record(delta: u32, dwords: u32, source_end: u32) -> Vec<Record> {
    vec![Record::Raw {
        delta,
        dwords,
        source_end,
        flag: 0,
    }]
}

fn with_records(records: Vec<Record>) -> Vec<u8> {
    Standard {
        records: Some(records),
        ..Standard::default()
    }
    .bytes()
}

fn one_packer_section(address: u32) -> Section {
    section(b".WWP32", address, 0x1000, packer(Vec::new(), address))
}

pub fn not_taken() -> Vec<(&'static str, Vec<u8>)> {
    let file = standard();
    let packer_at = file.len() - 0x400;
    let mut entry_head = file.clone();
    entry_head[packer_at + 6] = 0xea;
    let mut entry_68 = file.clone();
    entry_68[packer_at + 0x7a] = 0x51;
    let text = || section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7));
    vec![
        ("n-switch-off", file),
        ("n-entry-head", entry_head),
        ("n-entry-68", entry_68),
        (
            "n-entry-not-at-start",
            Standard {
                layout: Layout {
                    entry_point: Some(0x6001),
                    ..Layout::default()
                },
                ..Standard::default()
            }
            .bytes(),
        ),
        (
            "n-one-section",
            laid_out(&[one_packer_section(0x1000)], &Layout::default()),
        ),
        (
            "n-head-zero",
            laid_out(
                &[
                    text(),
                    without_data(b".bss", 0x2000, 0, 0, 0),
                    one_packer_section(0x3000),
                ],
                &Layout::default(),
            ),
        ),
        (
            "n-image-empty",
            laid_out(
                &[
                    without_data(b".z", 0, 0, 0x200, 0),
                    one_packer_section(0x1000),
                ],
                &Layout::default(),
            ),
        ),
        (
            "n-head-over-image",
            laid_out(
                &[
                    placed_at(section(b".text", 0, 0x100, random_bytes(0x200, 7)), 0x1200),
                    placed_at(one_packer_section(0x2000), 0x1400),
                ],
                &Layout::default(),
            ),
        ),
        (
            "n-damaged",
            laid_out(
                &[
                    text(),
                    section(b".data", 0x2000, 0x1000, random_bytes(0x1200, 8)),
                    one_packer_section(0x3000),
                ],
                &Layout::default(),
            ),
        ),
    ]
}

pub fn successes() -> Vec<(&'static str, Vec<u8>)> {
    let file = standard();
    vec![
        ("s-basic", file.clone()),
        ("s-every-form", every_form()),
        ("s-two-records", two_streams(1, false, 0)),
        ("s-flag-stops", two_streams(0, true, 0)),
        ("s-second-reads-first", second_reads_first()),
        ("s-ff-tail", ff_tail()),
        ("s-over-next", over_next()),
        ("s-back-into-text", back_into_text()),
        ("s-end-at-word", end_at_word(true)),
        ("s-no-records", no_records(0x2a0)),
        ("s-0x299", no_records(0x299)),
        (
            "s-record-outside",
            with_records(vec![
                placed(0x2000, 0x6000, 0x400, 0),
                placed(0x2000, 0x2000, 0x400, 0),
            ]),
        ),
        ("s-szd-zero", with_records(raw_record(0x4000, 0, 0x100))),
        (
            "s-szd-wrap",
            with_records(raw_record(0x4000, 0x4000_0000, 0x100)),
        ),
        ("p-unpd-wrap", stream_position_wrapping()),
        (
            "s-unaligned-va",
            with_word(file.clone(), SECTION_TABLE + 2 * 40 + 12, 0x6010),
        ),
        ("s-removed-first", removed_first()),
        (
            "s-sizeofimage-wrap",
            Standard {
                layout: Layout {
                    image_size: Some(0x100),
                    ..Layout::default()
                },
                ..Standard::default()
            }
            .bytes(),
        ),
        ("s-header-from-block", header_from_block()),
        ("s-head-gap", head_gap()),
        (
            "s-raw-rounded",
            with_word(file.clone(), SECTION_TABLE + 16, 0x100),
        ),
        ("s-entry-in-headers", entry_in_headers(200)),
        ("s-section-over-headers", section_over_headers()),
        ("s-upx-first", upx_first(false)),
        ("z-filesize-pass", file.clone()),
        ("z-scansize-pass", file),
    ]
}

pub fn failures() -> Vec<(&'static str, Vec<u8>)> {
    let plain = plain_text(0x1800, 1, true);
    let stream = stream_for(&plain);
    let short = stream.len() - 8;
    let one_match = |tokens: &[Token]| with_stream(padded(encoded(tokens)));
    vec![
        ("f-end-at-word", end_at_word(false)),
        ("f-packer-short", no_records(0x298)),
        (
            "f-out-of-bits",
            Standard {
                stream: Some(stream),
                records: Some(vec![placed(0x2000, 0x2000, short, 0)]),
                ..Standard::default()
            }
            .bytes(),
        ),
        ("f-literal-past", literal_past()),
        (
            "f-before-image",
            one_match(&[Token::Literal(0x41), Token::Match(0x2002, 5), Token::End]),
        ),
        (
            "f-past-image",
            Standard {
                data_room: 0x1000,
                ..Standard::default()
            }
            .bytes(),
        ),
        (
            "f-length-zero",
            one_match(&[Token::Literal(0x41), Token::WideMatch(1, 0), Token::End]),
        ),
        ("f-second-record", two_streams(1, false, 16)),
        ("f-pe-past-image", pe_past_image()),
        ("f-table-past-image", table_past_image()),
    ]
}

pub fn every_case() -> Vec<(&'static str, Vec<u8>)> {
    let file = standard();
    let mut cases = successes();
    cases.extend(failures());
    cases.extend(not_taken());
    cases.extend([
        ("e-entry-in-headers-199", entry_in_headers(199)),
        ("e-packer-empty", entry_in_earlier(0x200)),
        ("e-earlier-199", entry_in_earlier(199)),
        ("e-upx-mismatch", upx_first(true)),
        ("z-filesize-refuse", file.clone()),
        ("z-scansize-refuse", file),
    ]);
    cases
}

fn run_of(first: u8, size: u32) -> Vec<Token> {
    let mut tokens = vec![Token::Literal(first)];
    let mut left = size - 1;
    while left > 0 {
        let length = left.min(LONGEST);
        tokens.push(Token::WideMatch(1, length));
        left -= length;
    }
    tokens.push(Token::End);
    tokens
}

pub fn one_long_block(size: u32) -> Vec<u8> {
    let stream = padded(encoded(&run_of(0x41, size)));
    let room = round_up(size as usize, 0x1000) as u32;
    let address = 0x2000 + room;
    let length = stream.len();
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, room, stream),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}

pub fn blocks_over_the_same_bytes(size: u32, count: usize) -> Vec<u8> {
    let stream = padded(encoded(&run_of(0x41, size)));
    let length = stream.len();
    let room = round_up(count * length + size as usize, 0x1000) as u32;
    let address = 0x2000 + room;
    let records = (0..count)
        .map(|index| {
            let at = 0x2000 + ((count - 1 - index) * length) as u32;
            placed(0x2000, at, length, u8::from(index < count - 1))
        })
        .collect();
    let mut packer = Packer::of(records, address);
    packer.size = round_up(0x2a1 + 17 * count, 0x200);
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, room, stream.repeat(count)),
            section(b".WWP32", address, 0x1000, packer.bytes()),
        ],
        &Layout::default(),
    )
}

pub fn standard_block_bytes() -> usize {
    stream_for(&plain_text(0x1800, 1, true)).len()
}

pub fn image_past_a_gibibyte() -> Vec<u8> {
    Standard {
        data_room: 0x4000_0000,
        ..Standard::default()
    }
    .bytes()
}

pub fn one_block_read_from_a_long_region(room_after_the_stream: u32) -> Vec<u8> {
    let stream = padded(encoded(&run_of(0x41, 0x1000)));
    let length = stream.len() + room_after_the_stream as usize;
    let room = round_up(length, 0x1000) as u32;
    let address = 0x2000 + room;
    laid_out(
        &[
            section(b".text", 0x1000, 0x1000, random_bytes(0x200, 7)),
            section(b".data", 0x2000, room, stream),
            section(
                b".WWP32",
                address,
                0x1000,
                packer(vec![placed(0x2000, 0x2000, length, 0)], address),
            ),
        ],
        &Layout::default(),
    )
}
