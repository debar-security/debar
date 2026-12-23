use std::collections::BTreeMap;
use std::ops::Range;

const MARK: [u8; 16] = [
    0xa3, 0x48, 0x4b, 0xbe, 0x98, 0x6c, 0x4a, 0xa9, 0x99, 0x4c, 0x53, 0x0a, 0x86, 0xd6, 0x48, 0x7d,
];
const LONGEST_MATCH_FOUND: usize = 4_000;
const FARTHEST_MATCH: usize = 32_767;
pub const TOKENISED_SCRIPT: &str = ">>>AUTOIT SCRIPT<<<";
pub const PLAIN_SCRIPT: &str = ">AUTOIT SCRIPT<";
pub const BEFORE_THE_SCRIPT: &str = ">>>AUTOIT NO CMDEXECUTE<<<";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Ea05,
    Ea06,
}

struct Keys {
    magic: u32,
    kind: (u32, u32),
    name: (u32, u32),
    size: u32,
    checksum: u32,
    data: u32,
}

impl Version {
    pub const ALL: [Self; 2] = [Self::Ea05, Self::Ea06];

    const fn digit(self) -> u8 {
        match self {
            Self::Ea05 => b'5',
            Self::Ea06 => b'6',
        }
    }

    const fn keys(self) -> Keys {
        match self {
            Self::Ea05 => Keys {
                magic: 0xceb0_6dff,
                kind: (0x29bc, 0xa25e),
                name: (0x29ac, 0xf25e),
                size: 0x45aa,
                checksum: 0xc3d2,
                data: 0x22af,
            },
            Self::Ea06 => Keys {
                magic: 0x52ca_436b,
                kind: (0xadbc, 0xb33f),
                name: (0xf820, 0xf479),
                size: 0x87bc,
                checksum: 0xa685,
                data: 0x2477,
            },
        }
    }

    fn enciphered(self, seed: u32, bytes: &[u8]) -> Vec<u8> {
        let keystream = match self {
            Self::Ea05 => mersenne_twister(seed, bytes.len()),
            Self::Ea06 => lagged_generator(seed, bytes.len()),
        };
        bytes
            .iter()
            .zip(keystream)
            .map(|(byte, key)| byte ^ key)
            .collect()
    }
}

fn mersenne_twister(seed: u32, length: usize) -> Vec<u8> {
    let mut state = vec![seed];
    for index in 1..624u32 {
        let last = *state.last().unwrap();
        state.push(
            (last ^ (last >> 30))
                .wrapping_mul(0x6c07_8965)
                .wrapping_add(index),
        );
    }
    let mut made = Vec::new();
    let mut at = 0;
    while made.len() < length {
        let joined = (state[at] & 0x8000_0000) | (state[(at + 1) % 624] & 0x7fff_ffff);
        state[at] = state[(at + 397) % 624] ^ (joined >> 1) ^ ((joined & 1) * 0x9908_b0df);
        let mut word = state[at];
        word ^= word >> 11;
        word ^= (word << 7) & 0x9d2c_5680;
        word ^= (word << 15) & 0xefc6_0000;
        word ^= word >> 18;
        made.push((word >> 1).to_le_bytes()[0]);
        at = (at + 1) % 624;
    }
    made
}

fn lagged_generator(seed: u32, length: usize) -> Vec<u8> {
    let mut words = Vec::new();
    let mut last = seed;
    for _ in 0..17 {
        last = 1u32.wrapping_sub(last.wrapping_mul(0x53a9_b4fb));
        words.push(last);
    }
    let (mut first, mut second) = (0, 10);
    let mut step = || {
        words[first] = words[first]
            .rotate_left(9)
            .wrapping_add(words[second].rotate_left(13));
        let made = words[first];
        first = (first + 16) % 17;
        second = (second + 16) % 17;
        made
    };
    for _ in 0..9 {
        step();
    }
    (0..length)
        .map(|_| {
            step();
            step().to_be_bytes()[0]
        })
        .collect()
}

#[derive(Default)]
struct BitsWritten(Vec<bool>);

impl BitsWritten {
    fn put(&mut self, value: usize, bits: u32) {
        self.0
            .extend((0..bits).rev().map(|bit| value >> bit & 1 == 1));
    }

    fn into_bytes(mut self) -> Vec<u8> {
        while !self.0.len().is_multiple_of(16) {
            self.0.push(false);
        }
        self.0
            .chunks(8)
            .map(|bits| bits.iter().fold(0, |byte, bit| byte << 1 | u8::from(*bit)))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symbol {
    Literal(u8),
    Match { distance: usize, length: usize },
}

pub fn symbols_of(data: &[u8]) -> Vec<Symbol> {
    let mut seen = BTreeMap::new();
    let mut symbols = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let start = data.get(at..at + 3);
        let earlier = start.and_then(|start| seen.get(start).copied());
        let found = earlier.filter(|earlier| at - earlier <= FARTHEST_MATCH);
        let length = if let Some(earlier) = found {
            let length = (0..LONGEST_MATCH_FOUND)
                .take_while(|next| {
                    data.get(at + next)
                        .is_some_and(|byte| *byte == data[earlier + next])
                })
                .count();
            symbols.push(Symbol::Match {
                distance: at - earlier,
                length,
            });
            length
        } else {
            symbols.push(Symbol::Literal(data[at]));
            1
        };
        for passed in at..at + length {
            if let Some(start) = data.get(passed..passed + 3) {
                seen.insert(start.to_vec(), passed);
            }
        }
        at += length;
    }
    symbols
}

pub fn packed_as(version: Version, declared: usize, symbols: &[Symbol]) -> Vec<u8> {
    let literal = usize::from(version == Version::Ea06);
    let mut bits = BitsWritten::default();
    for symbol in symbols {
        match *symbol {
            Symbol::Literal(byte) => {
                bits.put(literal, 1);
                bits.put(usize::from(byte), 8);
            }
            Symbol::Match { distance, length } => {
                bits.put(1 - literal, 1);
                bits.put(distance, 15);
                put_length(&mut bits, length - 3);
            }
        }
    }
    let mut packed = [b"EA0".as_slice(), &[version.digit()]].concat();
    packed.extend_from_slice(&u32::try_from(declared).unwrap().to_be_bytes());
    packed.extend(bits.into_bytes());
    packed
}

fn put_length(bits: &mut BitsWritten, mut left: usize) {
    for (width, most) in [(2, 3), (3, 7), (5, 31)] {
        bits.put(left.min(most), width);
        if left < most {
            return;
        }
        left -= most;
    }
    while left >= 255 {
        bits.put(255, 8);
        left -= 255;
    }
    bits.put(left, 8);
}

#[derive(Debug, Clone)]
pub struct Member {
    kind: String,
    name: String,
    flag: u8,
    stored: Vec<u8>,
    unpacked: usize,
    checksum: Option<u32>,
}

impl Member {
    pub fn stored(kind: &str, data: &[u8]) -> Self {
        Self::holding(kind, 0, data.to_vec(), data.len())
    }

    pub fn packed(version: Version, kind: &str, data: &[u8]) -> Self {
        let stored = packed_as(version, data.len(), &symbols_of(data));
        Self::holding(kind, 1, stored, data.len())
    }

    pub fn holding(kind: &str, flag: u8, stored: Vec<u8>, unpacked: usize) -> Self {
        Self {
            kind: kind.to_owned(),
            name: "C:\\work\\a file.txt".to_owned(),
            flag,
            stored,
            unpacked,
            checksum: None,
        }
    }

    pub const fn with_checksum(mut self, checksum: u32) -> Self {
        self.checksum = Some(checksum);
        self
    }
}

pub struct Written {
    pub bytes: Vec<u8>,
    pub members: Vec<Range<usize>>,
    pub data: Vec<Range<usize>>,
}

pub fn autoit_archive(version: Version, members: &[Member]) -> Written {
    let digest: Vec<u8> = (100..116).collect();
    let keys = version.keys();
    let data_seed = match version {
        Version::Ea05 => keys.data + digest.iter().map(|byte| u32::from(*byte)).sum::<u32>(),
        Version::Ea06 => keys.data,
    };
    let mut written = Written {
        bytes: [&MARK, b"AU3!EA0".as_slice(), &[version.digit()], &digest].concat(),
        members: Vec::new(),
        data: Vec::new(),
    };
    for member in members {
        let starts_at = written.bytes.len();
        written.bytes.extend_from_slice(&keys.magic.to_le_bytes());
        for (text, (length_key, seed)) in [(&member.kind, keys.kind), (&member.name, keys.name)] {
            let bytes = match version {
                Version::Ea05 => text.clone().into_bytes(),
                Version::Ea06 => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            };
            let units = match version {
                Version::Ea05 => bytes.len(),
                Version::Ea06 => bytes.len() / 2,
            };
            let units = u32::try_from(units).unwrap();
            written
                .bytes
                .extend_from_slice(&(units ^ length_key).to_le_bytes());
            written
                .bytes
                .extend(version.enciphered(units + seed, &bytes));
        }
        written.bytes.push(member.flag);
        for size in [member.stored.len(), member.unpacked] {
            let size = u32::try_from(size).unwrap();
            written
                .bytes
                .extend_from_slice(&(size ^ keys.size).to_le_bytes());
        }
        let checksum = member.checksum.unwrap_or_else(|| adler32(&member.stored));
        written
            .bytes
            .extend_from_slice(&(checksum ^ keys.checksum).to_le_bytes());
        written.bytes.extend_from_slice(&[0x11; 16]);
        let data_at = written.bytes.len();
        written
            .bytes
            .extend(version.enciphered(data_seed, &member.stored));
        written.data.push(data_at..written.bytes.len());
        written.members.push(starts_at..written.bytes.len());
    }
    written
}

fn adler32(bytes: &[u8]) -> u32 {
    let (low, high) = bytes.iter().fold((1u32, 0u32), |(low, high), byte| {
        let low = (low + u32::from(*byte)) % 65_521;
        (low, (high + low) % 65_521)
    });
    high << 16 | low
}

#[derive(Debug, Clone)]
pub enum Token {
    Keyword(u32),
    Function(u32),
    Integer(u32),
    Long(u64),
    Double(f64),
    Text(u8, String),
    Operator(u8),
}

pub fn variable(name: &str) -> Token {
    Token::Text(0x33, name.to_owned())
}

pub fn quoted(text: &str) -> Token {
    Token::Text(0x36, text.to_owned())
}

pub const EQUALS: Token = Token::Operator(0x41);

pub fn script(lines: &[Vec<Token>]) -> Vec<u8> {
    let mut script = u32::try_from(lines.len()).unwrap().to_le_bytes().to_vec();
    for line in lines {
        for token in line {
            match token {
                Token::Keyword(number) => {
                    script.push(0);
                    script.extend_from_slice(&number.to_le_bytes());
                }
                Token::Function(number) => {
                    script.push(1);
                    script.extend_from_slice(&number.to_le_bytes());
                }
                Token::Integer(number) => {
                    script.push(5);
                    script.extend_from_slice(&number.to_le_bytes());
                }
                Token::Long(number) => {
                    script.push(0x10);
                    script.extend_from_slice(&number.to_le_bytes());
                }
                Token::Double(number) => {
                    script.push(0x20);
                    script.extend_from_slice(&number.to_le_bytes());
                }
                Token::Text(token, text) => {
                    let units: Vec<u16> = text.encode_utf16().collect();
                    let length = u32::try_from(units.len()).unwrap();
                    let key =
                        u16::from_le_bytes([length.to_le_bytes()[0], length.to_le_bytes()[1]]);
                    script.push(*token);
                    script.extend_from_slice(&length.to_le_bytes());
                    script.extend(units.iter().flat_map(|unit| (unit ^ key).to_le_bytes()));
                }
                Token::Operator(token) => script.push(*token),
            }
        }
        script.push(0x7f);
    }
    script
}
