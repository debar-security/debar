use std::collections::BTreeMap;

const MARK: [u8; 2] = [0x60, 0xea];
const FIXED_FIELDS: usize = 30;
const ARCHIVE_HEADER: u8 = 2;
const GARBLED: u8 = 0x01;
const GOES_ON: u8 = 0x04;
const WINDOW: usize = 26_624;
const FASTEST_WINDOW: usize = 15_872;
const LONGEST_COPY: usize = 256;
const SHORTEST_COPY: usize = 3;
const MOST_SYMBOLS_IN_A_BLOCK: usize = 5_000;
pub const END_MARK: [u8; 4] = [0x60, 0xea, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Copy { distance: usize, length: usize },
}

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used: usize,
}

impl Bits {
    fn put(&mut self, value: usize, count: usize) {
        for shift in (0..count).rev() {
            if self.used.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if value >> shift & 1 == 1 {
                *self.bytes.last_mut().unwrap() |= 0x80 >> (self.used % 8);
            }
            self.used += 1;
        }
    }

    fn put_number(&mut self, value: usize, narrowest: usize, widest: usize) {
        let mut width = narrowest;
        let mut left = value;
        while width < widest && left >= 1 << width {
            left -= 1 << width;
            width += 1;
            self.put(1, 1);
        }
        if width < widest {
            self.put(0, 1);
        }
        self.put(left, width);
    }

    fn put_symbol(&mut self, symbol: usize) {
        if symbol < 2 {
            self.put(symbol, 8);
        } else {
            self.put(symbol + 2, 9);
        }
    }

    fn put_distance(&mut self, distance: usize) {
        let width = usize::try_from(distance.bit_width()).unwrap();
        if width < 15 {
            self.put(width, 4);
        } else {
            self.put(width + 15, 5);
        }
        if width > 1 {
            self.put(distance - (1 << (width - 1)), width - 1);
        }
    }

    fn put_tables(&mut self) {
        self.put(12, 5);
        self.put(0, 9);
        self.put(3, 2);
        self.put(0, 12);
        self.put(1, 3);
        self.put(1, 3);
        self.put(510, 9);
        self.put(0, 2);
        for _ in 2..510 {
            self.put(1, 1);
        }
        self.put(17, 5);
        for _ in 0..15 {
            self.put(4, 3);
        }
        self.put(5, 3);
        self.put(5, 3);
    }
}

#[must_use]
pub fn tokens_of(contents: &[u8], window: usize) -> Vec<Token> {
    let mut latest: BTreeMap<&[u8], usize> = BTreeMap::new();
    let mut tokens = Vec::new();
    let mut at = 0;
    while let Some(byte) = contents.get(at) {
        let next = contents.get(at..at + SHORTEST_COPY);
        let from = next.and_then(|next| latest.insert(next, at));
        let copied = from.filter(|from| at - from <= window).map(|from| {
            let length = (0..LONGEST_COPY)
                .take_while(|more| contents.get(at + more) == contents.get(from + more))
                .take_while(|more| at + more < contents.len())
                .count();
            Token::Copy {
                distance: at - from - 1,
                length,
            }
        });
        let token = copied.unwrap_or(Token::Literal(*byte));
        at += match token {
            Token::Literal(_) => 1,
            Token::Copy { length, .. } => length,
        };
        tokens.push(token);
    }
    tokens
}

#[must_use]
pub fn huffman_coded(tokens: &[Token]) -> Vec<u8> {
    let mut bits = Bits::default();
    for block in tokens.chunks(MOST_SYMBOLS_IN_A_BLOCK) {
        bits.put(block.len(), 16);
        bits.put_tables();
        for token in block {
            match *token {
                Token::Literal(byte) => bits.put_symbol(usize::from(byte)),
                Token::Copy { distance, length } => {
                    bits.put_symbol(256 + length - SHORTEST_COPY);
                    bits.put_distance(distance);
                }
            }
        }
    }
    bits.bytes
}

#[must_use]
pub fn fastest_coded(tokens: &[Token]) -> Vec<u8> {
    let mut bits = Bits::default();
    for token in tokens {
        match *token {
            Token::Literal(byte) => {
                bits.put_number(0, 0, 7);
                bits.put(usize::from(byte), 8);
            }
            Token::Copy { distance, length } => {
                bits.put_number(length - SHORTEST_COPY + 1, 0, 7);
                bits.put_number(distance, 9, 13);
            }
        }
    }
    bits.bytes
}

#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[derive(Debug, Clone)]
struct Header {
    flags: u8,
    method: u8,
    kind: u8,
    packed_size: u32,
    size: u32,
    crc: u32,
    name: Vec<u8>,
    comment: Vec<u8>,
    extended: Vec<Vec<u8>>,
}

impl Header {
    fn bytes(&self) -> Vec<u8> {
        let mut basic = vec![
            u8::try_from(FIXED_FIELDS).unwrap(),
            11,
            1,
            0,
            self.flags,
            self.method,
            self.kind,
            0,
        ];
        basic.extend_from_slice(&0u32.to_le_bytes());
        for field in [self.packed_size, self.size, self.crc] {
            basic.extend_from_slice(&field.to_le_bytes());
        }
        basic.resize(FIXED_FIELDS, 0);
        for text in [&self.name, &self.comment] {
            basic.extend_from_slice(text);
            basic.push(0);
        }
        let mut bytes = MARK.to_vec();
        bytes.extend_from_slice(&u16::try_from(basic.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&basic);
        bytes.extend_from_slice(&crc32(&basic).to_le_bytes());
        for extended in &self.extended {
            bytes.extend_from_slice(&u16::try_from(extended.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(extended);
            bytes.extend_from_slice(&crc32(extended).to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        bytes
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    header: Header,
    packed: Vec<u8>,
}

impl Entry {
    #[must_use]
    pub fn stored(name: &str, contents: &[u8]) -> Self {
        Self::packed_as(name, 0, contents, contents.to_vec())
    }

    #[must_use]
    pub fn compressed(name: &str, method: u8, contents: &[u8]) -> Self {
        let packed = match method {
            0 => contents.to_vec(),
            4 => fastest_coded(&tokens_of(contents, FASTEST_WINDOW)),
            _ => huffman_coded(&tokens_of(contents, WINDOW)),
        };
        Self::packed_as(name, method, contents, packed)
    }

    #[must_use]
    pub fn packed_as(name: &str, method: u8, contents: &[u8], packed: Vec<u8>) -> Self {
        Self {
            header: Header {
                flags: 0,
                method,
                kind: 0,
                packed_size: u32::try_from(packed.len()).unwrap(),
                size: u32::try_from(contents.len()).unwrap(),
                crc: crc32(contents),
                name: name.as_bytes().to_vec(),
                comment: Vec::new(),
                extended: Vec::new(),
            },
            packed,
        }
    }

    #[must_use]
    pub const fn garbled(mut self) -> Self {
        self.header.flags |= GARBLED;
        self
    }

    #[must_use]
    pub const fn going_on_in_another_volume(mut self) -> Self {
        self.header.flags |= GOES_ON;
        self
    }

    #[must_use]
    pub fn commented(mut self, comment: &[u8]) -> Self {
        self.header.comment = comment.to_vec();
        self
    }

    #[must_use]
    pub fn extended_by(mut self, extended: &[u8]) -> Self {
        self.header.extended.push(extended.to_vec());
        self
    }

    #[must_use]
    pub const fn declaring(mut self, size: u32) -> Self {
        self.header.size = size;
        self
    }

    #[must_use]
    pub const fn listing_another_check(mut self) -> Self {
        self.header.crc ^= 1;
        self
    }

    #[must_use]
    pub const fn packed_size(&self) -> usize {
        self.packed.len()
    }

    #[must_use]
    pub fn header_length(&self) -> usize {
        self.header.bytes().len()
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [self.header.bytes(), self.packed.clone()].concat()
    }
}

#[must_use]
pub fn main_header(comment: &[u8]) -> Vec<u8> {
    Header {
        flags: 0,
        method: 0,
        kind: ARCHIVE_HEADER,
        packed_size: 0,
        size: 0,
        crc: 0,
        name: b"archive.arj".to_vec(),
        comment: comment.to_vec(),
        extended: Vec::new(),
    }
    .bytes()
}

#[must_use]
pub fn arj_archive(entries: &[Entry]) -> Vec<u8> {
    let mut archive = main_header(b"");
    for entry in entries {
        archive.extend_from_slice(&entry.bytes());
    }
    archive.extend_from_slice(&END_MARK);
    archive
}
