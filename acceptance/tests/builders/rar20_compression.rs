const MAIN_SYMBOLS: usize = 298;
const DISTANCE_SYMBOLS: usize = 48;
const LENGTH_SYMBOLS: usize = 28;
const AUDIO_SYMBOLS: usize = 257;
const LENGTH_CODE_SYMBOLS: usize = 19;
const REPEAT_LAST_SYMBOL: usize = 256;
const FIRST_OLD_DISTANCE_SYMBOL: usize = 257;
const FIRST_SHORT_MATCH_SYMBOL: usize = 261;
const TABLE_HEADER_SYMBOL: usize = 269;
const FIRST_MATCH_SYMBOL: usize = 270;
const AUDIO_TABLE_HEADER_SYMBOL: usize = 256;
const LENGTH_BASES: [u64; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LENGTH_EXTRA_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const SHORT_DISTANCE_BASES: [u64; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORT_DISTANCE_EXTRA_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];
const DISTANCE_SLOTS_OF_EACH_WIDTH: [usize; 17] =
    [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Match { length: u64, distance: u64 },
    ShortMatch { distance: u64 },
    RepeatLast,
    RepeatOld { back: usize, length: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Lz(Vec<Token>),
    Audio {
        channels: usize,
        bytes: Vec<u8>,
    },
    Coded {
        lengths: Vec<u8>,
        tokens: Vec<Token>,
    },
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

#[derive(Default, Clone, Copy)]
struct AudioChannel {
    weights: [i32; 5],
    deltas: [i32; 4],
    last_delta: i32,
    last: i32,
    error_sums: [u32; 11],
    bytes: u32,
}

enum Codes {
    Lz {
        main: Code,
        distance: Code,
        length: Code,
    },
    Audio(Vec<Code>),
}

#[derive(Default)]
pub struct Stream {
    bits: Bits,
    codes: Option<Codes>,
    ring: [u64; 4],
    newest: usize,
    last_length: u64,
    last_distance: u64,
    channel: usize,
    channels: usize,
    channel_delta: i32,
    voices: [AudioChannel; 4],
}

impl Stream {
    #[must_use]
    pub fn new() -> Self {
        Self {
            channels: 1,
            ..Self::default()
        }
    }

    pub fn block(&mut self, block: &Block) -> &mut Self {
        match &self.codes {
            Some(Codes::Lz { main, .. }) => main.write(&mut self.bits, TABLE_HEADER_SYMBOL),
            Some(Codes::Audio(codes)) => {
                codes[self.channel].write(&mut self.bits, AUDIO_TABLE_HEADER_SYMBOL);
            }
            None => {}
        }
        self.table_header(block);
        match block {
            Block::Lz(tokens) | Block::Coded { tokens, .. } => {
                for token in tokens {
                    self.token(token);
                }
            }
            Block::Audio { bytes, .. } => {
                for byte in bytes {
                    self.audio_byte(*byte);
                }
            }
        }
        self
    }

    pub fn tokens(&mut self, tokens: &[Token]) -> &mut Self {
        for token in tokens {
            self.token(token);
        }
        self
    }

    pub fn audio(&mut self, bytes: &[u8]) -> &mut Self {
        for byte in bytes {
            self.audio_byte(*byte);
        }
        self
    }

    pub fn raw_bits(&mut self, value: u64, count: u32) -> &mut Self {
        self.bits.put(value, count);
        self
    }

    pub fn take_bytes(&mut self) -> Vec<u8> {
        self.bits.used_in_last = 0;
        std::mem::take(&mut self.bits.bytes)
    }

    fn table_header(&mut self, block: &Block) {
        let lengths = match block {
            Block::Coded { lengths, .. } => {
                self.bits.put(0, 2);
                lengths.clone()
            }
            Block::Lz(_) => {
                self.bits.put(0, 2);
                let mut lengths = vec![9u8; MAIN_SYMBOLS];
                lengths.extend(vec![6u8; DISTANCE_SYMBOLS]);
                lengths.extend(vec![5u8; LENGTH_SYMBOLS]);
                lengths
            }
            Block::Audio { channels, .. } => {
                self.bits.put(0b10, 2);
                self.bits.put(u64::try_from(*channels - 1).unwrap(), 2);
                self.channels = *channels;
                if self.channel >= *channels {
                    self.channel = 0;
                }
                vec![9u8; AUDIO_SYMBOLS * channels]
            }
        };
        let mut code_lengths = [0u8; LENGTH_CODE_SYMBOLS];
        code_lengths[..16].fill(4);
        for length in code_lengths {
            self.bits.put(u64::from(length), 4);
        }
        let length_code = Code::canonical(&code_lengths);
        for length in &lengths {
            length_code.write(&mut self.bits, usize::from(*length));
        }
        self.codes = Some(match block {
            Block::Lz(_) | Block::Coded { .. } => Codes::Lz {
                main: Code::canonical(&lengths[..MAIN_SYMBOLS]),
                distance: Code::canonical(&lengths[MAIN_SYMBOLS..MAIN_SYMBOLS + DISTANCE_SYMBOLS]),
                length: Code::canonical(&lengths[MAIN_SYMBOLS + DISTANCE_SYMBOLS..]),
            },
            Block::Audio { channels, .. } => Codes::Audio(
                (0..*channels)
                    .map(|channel| {
                        Code::canonical(
                            &lengths[channel * AUDIO_SYMBOLS..(channel + 1) * AUDIO_SYMBOLS],
                        )
                    })
                    .collect(),
            ),
        });
    }

    fn token(&mut self, token: &Token) {
        let Some(Codes::Lz {
            main,
            distance,
            length,
        }) = &self.codes
        else {
            panic!("LZ tokens need LZ tables");
        };
        let bits = &mut self.bits;
        let (match_length, match_distance) = match token {
            Token::Literal(byte) => {
                main.write(bits, usize::from(*byte));
                return;
            }
            Token::RepeatLast => {
                main.write(bits, REPEAT_LAST_SYMBOL);
                (self.last_length, self.last_distance)
            }
            Token::RepeatOld {
                back,
                length: wanted,
            } => {
                let old = self.ring[(self.newest + 4 - back) & 3];
                main.write(bits, FIRST_OLD_DISTANCE_SYMBOL + back - 1);
                let bonus = [0x101, 0x2000, 0x4_0000]
                    .iter()
                    .filter(|from| old >= **from)
                    .count();
                let bonus = u64::try_from(bonus).unwrap();
                write_length(bits, length, wanted - 2 - bonus);
                (*wanted, old)
            }
            Token::ShortMatch { distance: wanted } => {
                let value = wanted - 1;
                let slot = SHORT_DISTANCE_BASES
                    .iter()
                    .rposition(|base| *base <= value)
                    .unwrap();
                main.write(bits, FIRST_SHORT_MATCH_SYMBOL + slot);
                bits.put(
                    value - SHORT_DISTANCE_BASES[slot],
                    SHORT_DISTANCE_EXTRA_BITS[slot],
                );
                (2, *wanted)
            }
            Token::Match {
                length: wanted,
                distance: wanted_distance,
            } => {
                let bonus = [0x2000, 0x4_0000]
                    .iter()
                    .filter(|from| *wanted_distance >= **from)
                    .count();
                let bonus = u64::try_from(bonus).unwrap();
                let encoded = wanted - 3 - bonus;
                let slot = LENGTH_BASES
                    .iter()
                    .rposition(|base| *base <= encoded)
                    .unwrap();
                main.write(bits, FIRST_MATCH_SYMBOL + slot);
                bits.put(encoded - LENGTH_BASES[slot], LENGTH_EXTRA_BITS[slot]);
                let value = wanted_distance - 1;
                let slots = distance_slots();
                let slot = slots.iter().rposition(|(base, _)| *base <= value).unwrap();
                distance.write(bits, slot);
                bits.put(value - slots[slot].0, slots[slot].1);
                (*wanted, *wanted_distance)
            }
        };
        self.ring[self.newest & 3] = match_distance;
        self.newest += 1;
        self.last_length = match_length;
        self.last_distance = match_distance;
    }

    fn audio_byte(&mut self, wanted: u8) {
        let Some(Codes::Audio(codes)) = &self.codes else {
            panic!("audio bytes need audio tables");
        };
        let channel_delta = self.channel_delta;
        let voice = &mut self.voices[self.channel];
        let [d1, d2, d3, _] = voice.deltas;
        voice.deltas = [voice.last_delta, voice.last_delta - d1, d2, d3];
        let [k1, k2, k3, k4, k5] = voice.weights;
        let [e1, e2, e3, e4] = voice.deltas;
        let prediction =
            ((8 * voice.last + k1 * e1 + k2 * e2 + k3 * e3 + k4 * e4 + k5 * channel_delta) >> 3)
                & 0xff;
        let delta = u8::try_from((prediction - i32::from(wanted)).rem_euclid(256)).unwrap();
        codes[self.channel].write(&mut self.bits, usize::from(delta));
        let value = prediction - i32::from(delta);
        let scaled = i32::from(i8::from_ne_bytes([delta])) * 8;
        let against = [
            0,
            e1,
            -e1,
            e2,
            -e2,
            e3,
            -e3,
            e4,
            -e4,
            channel_delta,
            -channel_delta,
        ];
        for (sum, compared) in voice.error_sums.iter_mut().zip(against) {
            *sum += (scaled - compared).unsigned_abs();
        }
        let new_delta = i32::from(i8::from_ne_bytes([u8::try_from(
            (value - voice.last).rem_euclid(256),
        )
        .unwrap()]));
        voice.last_delta = new_delta;
        voice.last = value;
        voice.bytes += 1;
        if voice.bytes.is_multiple_of(32) {
            let smallest = (0..11)
                .min_by_key(|index| (voice.error_sums[*index], *index))
                .unwrap();
            voice.error_sums = [0; 11];
            if smallest > 0 {
                let weight = &mut voice.weights[(smallest - 1) / 2];
                if smallest % 2 == 1 {
                    if *weight >= -16 {
                        *weight -= 1;
                    }
                } else if *weight < 16 {
                    *weight += 1;
                }
            }
        }
        self.channel_delta = new_delta;
        self.channel = (self.channel + 1) % self.channels;
    }
}

fn write_length(bits: &mut Bits, code: &Code, encoded: u64) {
    let slot = LENGTH_BASES
        .iter()
        .rposition(|base| *base <= encoded)
        .unwrap();
    code.write(bits, slot);
    bits.put(encoded - LENGTH_BASES[slot], LENGTH_EXTRA_BITS[slot]);
}

fn distance_slots() -> Vec<(u64, u32)> {
    let mut slots = Vec::new();
    let mut base = 0u64;
    for (width, count) in DISTANCE_SLOTS_OF_EACH_WIDTH.iter().enumerate() {
        let width = u32::try_from(width).unwrap();
        for _ in 0..*count {
            slots.push((base, width));
            base += 1 << width;
        }
    }
    slots
}
