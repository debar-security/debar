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
const SHORT_DISTANCE_WIDTHS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];
const BYTES_BETWEEN_WEIGHT_CHANGES: usize = 32;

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

#[derive(Default)]
struct AudioChannel {
    byte: u8,
    changes: Vec<i32>,
    weights: [i32; 5],
    coded: Vec<([i32; 5], i32)>,
}

impl AudioChannel {
    fn signals(&self, change_of_the_byte_before: i32) -> [i32; 5] {
        let mut latest_first = self.changes.iter().rev().copied().chain([0; 4]);
        let [first, second, third, fourth] = std::array::from_fn(|_| latest_first.next().unwrap());
        [
            first,
            first - second,
            second - third,
            third - fourth,
            change_of_the_byte_before,
        ]
    }

    fn symbol_for(&mut self, wanted: u8, change_of_the_byte_before: i32) -> u8 {
        let signals = self.signals(change_of_the_byte_before);
        let sum: i32 = (0..5).map(|at| self.weights[at] * signals[at]).sum();
        let predicted = i32::from(self.byte) + sum.div_euclid(8);
        let symbol = low_byte(predicted - i32::from(wanted));
        self.changes
            .push(signed(low_byte(i32::from(wanted) - i32::from(self.byte))));
        self.byte = wanted;
        self.coded.push((signals, signed(symbol)));
        if self.coded.len() == BYTES_BETWEEN_WEIGHT_CHANGES {
            self.change_a_weight();
        }
        symbol
    }

    fn change_a_weight(&mut self) {
        let away_from = |candidate: &dyn Fn(&[i32; 5]) -> i32| -> i32 {
            self.coded
                .iter()
                .map(|(signals, symbol)| (8 * symbol - candidate(signals)).abs())
                .sum()
        };
        let mut nearest = away_from(&|_| 0);
        let mut weights = self.weights;
        for at in 0..5 {
            for (sign, weight) in [
                (1, (self.weights[at] - 1).max(-17)),
                (-1, (self.weights[at] + 1).min(16)),
            ] {
                let away = away_from(&|signals| sign * signals[at]);
                if away < nearest {
                    nearest = away;
                    weights = self.weights;
                    weights[at] = weight;
                }
            }
        }
        self.weights = weights;
        self.coded.clear();
    }
}

fn low_byte(value: i32) -> u8 {
    u8::try_from(value.rem_euclid(256)).unwrap()
}

fn signed(byte: u8) -> i32 {
    i32::from(byte.cast_signed())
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
    change_of_the_byte_before: i32,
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
                let place = place_in_slots(SHORT_DISTANCE_WIDTHS, value);
                main.write(bits, FIRST_SHORT_MATCH_SYMBOL + place.slot);
                place.write_extra(bits);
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
                let place = place_in_slots(length_widths(), encoded);
                main.write(bits, FIRST_MATCH_SYMBOL + place.slot);
                place.write_extra(bits);
                let place = place_in_slots(distance_widths(), wanted_distance - 1);
                distance.write(bits, place.slot);
                place.write_extra(bits);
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
        let voice = &mut self.voices[self.channel];
        let symbol = voice.symbol_for(wanted, self.change_of_the_byte_before);
        self.change_of_the_byte_before = *voice.changes.last().unwrap();
        codes[self.channel].write(&mut self.bits, usize::from(symbol));
        self.channel = (self.channel + 1) % self.channels;
    }
}

struct PlaceInSlots {
    slot: usize,
    extra: u64,
    width: u32,
}

impl PlaceInSlots {
    fn write_extra(&self, bits: &mut Bits) {
        bits.put(self.extra, self.width);
    }
}

fn place_in_slots(widths: impl IntoIterator<Item = u32>, value: u64) -> PlaceInSlots {
    let mut left = value;
    for (slot, width) in widths.into_iter().enumerate() {
        if left < 1 << width {
            return PlaceInSlots {
                slot,
                extra: left,
                width,
            };
        }
        left -= 1 << width;
    }
    panic!("no slot covers {value}")
}

fn length_widths() -> impl Iterator<Item = u32> {
    [0; 8].into_iter().chain((8..28).map(|slot| slot / 4 - 1))
}

fn distance_widths() -> impl Iterator<Item = u32> {
    [0; 4]
        .into_iter()
        .chain((4..34).map(|slot| slot / 2 - 1))
        .chain([16; 14])
}

fn write_length(bits: &mut Bits, code: &Code, encoded: u64) {
    let place = place_in_slots(length_widths(), encoded);
    code.write(bits, place.slot);
    place.write_extra(bits);
}
