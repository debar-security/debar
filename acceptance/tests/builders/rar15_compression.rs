#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Literal(u8),
    ShortMatch { length: u32, distance: u32 },
    Repeat,
    RepeatByItsIndex,
    LongMatch { length: u32, distance: u32 },
}

type WordsOfEachLength = &'static [(u32, u32)];

const LENGTHS_NEAR_0: WordsOfEachLength = &[
    (2, 2),
    (3, 1),
    (4, 2),
    (5, 2),
    (6, 4),
    (7, 5),
    (8, 4),
    (9, 4),
    (10, 8),
    (12, 224),
];
const LENGTHS_FARTHER_FROM_0: WordsOfEachLength = &[
    (3, 5),
    (4, 2),
    (5, 2),
    (6, 4),
    (7, 5),
    (8, 4),
    (9, 4),
    (10, 8),
    (11, 2),
    (12, 220),
];
const PLACES: [WordsOfEachLength; 5] = [
    &[(4, 8), (5, 8), (6, 8), (7, 9), (12, 224)],
    &[
        (5, 4),
        (6, 40),
        (7, 16),
        (8, 16),
        (9, 4),
        (11, 47),
        (12, 130),
    ],
    &[(5, 2), (6, 5), (7, 46), (8, 64), (9, 116), (10, 24)],
    &[(6, 2), (7, 14), (8, 202), (9, 33), (10, 6)],
    &[(8, 255), (9, 2)],
];

fn word_of(code: WordsOfEachLength, number: u32) -> (u32, u32) {
    let mut first_word = 0;
    let mut first_number = 0;
    let mut length_before = 0;
    for (length, words) in code {
        first_word <<= length - length_before;
        if number < first_number + words {
            return (first_word + number - first_number, *length);
        }
        first_word += words;
        first_number += words;
        length_before = *length;
    }
    panic!("{number} has no word")
}

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used_in_last: u32,
}

impl Bits {
    fn put(&mut self, value: u32, count: u32) {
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

enum Piece {
    Bits { value: u32, count: u32 },
    Flags(u8),
}

#[derive(Default)]
struct Entry {
    pieces: Vec<Piece>,
    flags_at: usize,
    flags_used: u32,
}

impl Entry {
    fn put(&mut self, value: u32, count: u32) {
        self.pieces.push(Piece::Bits { value, count });
    }

    fn put_number(&mut self, code: WordsOfEachLength, number: usize) {
        let (word, length) = word_of(code, u32::try_from(number).unwrap());
        self.put(word, length);
    }

    fn put_flag(&mut self, flag: bool) {
        if self.the_flags_are_used_up() {
            self.flags_at = self.pieces.len();
            self.flags_used = 0;
            self.pieces.push(Piece::Flags(0));
        }
        if let Piece::Flags(flags) = &mut self.pieces[self.flags_at] {
            *flags |= u8::from(flag) << (7 - self.flags_used);
        }
        self.flags_used += 1;
    }

    fn the_flags_are_used_up(&self) -> bool {
        self.pieces.is_empty() || self.flags_used == 8
    }

    fn packed(&self, flag_bytes: &mut ByUse) -> Vec<u8> {
        let mut bits = Bits::default();
        for piece in &self.pieces {
            let (value, count) = match piece {
                Piece::Bits { value, count } => (*value, *count),
                Piece::Flags(flags) => {
                    let place = flag_bytes.place_used_by(*flags);
                    word_of(PLACES[2], u32::try_from(place).unwrap())
                }
            };
            bits.put(value, count);
        }
        bits.bytes
    }
}

struct Ranked {
    byte: u8,
    uses: u32,
}

struct ByUse {
    ranked: Vec<Ranked>,
    most_uses: u32,
}

impl ByUse {
    fn of(bytes: impl Iterator<Item = u8>, most_uses: u32) -> Self {
        Self {
            ranked: bytes.map(|byte| Ranked { byte, uses: 0 }).collect(),
            most_uses,
        }
    }

    fn place_used_by(&mut self, byte: u8) -> usize {
        let place = self.ranked.iter().position(|at| at.byte == byte).unwrap();
        if self.ranked[place].uses == self.most_uses {
            self.count_from_the_places();
        }
        let uses = self.ranked[place].uses;
        let ahead = self.ranked.iter().filter(|at| at.uses > uses).count();
        self.ranked.swap(ahead, place);
        self.ranked[ahead].uses += 1;
        place
    }

    fn count_from_the_places(&mut self) {
        for (eighth, places) in self.ranked.chunks_mut(32).enumerate() {
            for at in places {
                at.uses = 7 - u32::try_from(eighth).unwrap();
            }
        }
    }
}

struct Mean {
    scale: usize,
    held: usize,
}

impl Mean {
    const fn new(scale: usize, start: usize) -> Self {
        Self {
            scale,
            held: start * scale,
        }
    }

    const fn add(&mut self, item: usize) {
        let sum = self.held + item;
        self.held = sum - sum / self.scale;
    }

    const fn is_below(&self, whole: usize) -> bool {
        self.held < whole * self.scale
    }
}

pub struct Writer {
    literals: ByUse,
    flag_bytes: ByUse,
    high_distances: ByUse,
    short_distances: Vec<u8>,
    literal_place: Mean,
    long_place: Mean,
    short_length: Mean,
    long_length: Mean,
    literal_weight: u32,
    long_weight: u32,
    literals_running: u32,
    repeats: u32,
    only_literals: bool,
    close: u32,
    far_from: u32,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    #[must_use]
    pub fn new() -> Self {
        let mut high_distances = ByUse::of(0..=255, 255);
        high_distances.count_from_the_places();
        Self {
            literals: ByUse::of(0..=255, 161),
            flag_bytes: ByUse::of(std::iter::once(0).chain((1..=255).rev()), 255),
            high_distances,
            short_distances: (0..=255).collect(),
            literal_place: Mean::new(256, 53),
            long_place: Mean::new(256, 0),
            short_length: Mean::new(16, 0),
            long_length: Mean::new(32, 0),
            literal_weight: 128,
            long_weight: 128,
            literals_running: 0,
            repeats: 0,
            only_literals: false,
            close: 0,
            far_from: 8193,
        }
    }

    pub fn entry(&mut self, ops: &[Op]) -> Vec<u8> {
        self.repeats = 0;
        self.only_literals = false;
        let mut entry = Entry::default();
        for op in ops {
            match *op {
                Op::Literal(byte) => self.literal(&mut entry, byte),
                Op::ShortMatch { length, distance } => {
                    self.short(&mut entry);
                    self.plain_length(&mut entry, length, distance);
                }
                Op::Repeat => {
                    self.short(&mut entry);
                    if self.repeats == 2 {
                        entry.put(1, 1);
                    } else {
                        self.repeat_by_its_word(&mut entry);
                    }
                }
                Op::RepeatByItsIndex => {
                    self.short(&mut entry);
                    self.decline_the_one_bit_repeat(&mut entry);
                    self.repeat_by_its_word(&mut entry);
                }
                Op::LongMatch { length, distance } => self.long(&mut entry, length, distance),
            }
        }
        entry.packed(&mut self.flag_bytes)
    }

    #[must_use]
    pub fn output_of(ops: &[Op], before: &[u8]) -> Vec<u8> {
        let mut out = before.to_vec();
        let (mut last_length, mut last_distance) = (0u32, 0u32);
        for op in ops {
            let (length, distance) = match op {
                Op::Literal(byte) => {
                    out.push(*byte);
                    continue;
                }
                Op::Repeat | Op::RepeatByItsIndex => {
                    assert!(
                        last_length > 0,
                        "a repeat before any match in its own entry repeats the previous entry's last match, which output_of does not carry across entries"
                    );
                    (last_length, last_distance)
                }
                Op::ShortMatch { length, distance } | Op::LongMatch { length, distance } => {
                    (*length, *distance)
                }
            };
            (last_length, last_distance) = (length, distance);
            for _ in 0..length {
                out.push(out[out.len() - usize::try_from(distance).unwrap()]);
            }
        }
        out[before.len()..].to_vec()
    }

    fn literal(&mut self, entry: &mut Entry, byte: u8) {
        if !self.only_literals {
            let flags: &[bool] = if self.long_weight > self.literal_weight {
                &[false, true]
            } else {
                &[true]
            };
            for flag in flags {
                entry.put_flag(*flag);
            }
        }
        let code = self.literal_code();
        let place = self.literals.place_used_by(byte);
        self.literal_place.add(place);
        if self.only_literals {
            entry.put_number(code, place + 1);
        } else {
            entry.put_number(code, place);
            self.literals_running += 1;
            self.only_literals = self.literals_running > 16 && entry.the_flags_are_used_up();
        }
        outweigh(&mut self.literal_weight, &mut self.long_weight);
    }

    fn literal_code(&self) -> WordsOfEachLength {
        let thresholds_reached = [14, 54, 94, 118]
            .iter()
            .filter(|from| !self.literal_place.is_below(**from))
            .count();
        PLACES[thresholds_reached]
    }

    fn leave_the_literals(&mut self, entry: &mut Entry) {
        if self.only_literals {
            entry.put_number(self.literal_code(), 0);
            entry.put(1, 1);
            self.only_literals = false;
        }
        self.literals_running = 0;
    }

    fn short(&mut self, entry: &mut Entry) {
        self.leave_the_literals(entry);
        entry.put_flag(false);
        entry.put_flag(false);
    }

    fn decline_the_one_bit_repeat(&mut self, entry: &mut Entry) {
        if self.repeats == 2 {
            entry.put(0, 1);
            self.repeats = 0;
        }
    }

    fn repeat_by_its_word(&mut self, entry: &mut Entry) {
        entry.put(0b1100, 4);
        self.repeats += 1;
    }

    fn plain_length(&mut self, entry: &mut Entry, length: u32, distance: u32) {
        assert!((2..=10).contains(&length) && (1..=256).contains(&distance));
        self.decline_the_one_bit_repeat(entry);
        self.repeats = 0;
        let words = if self.short_length.held < 37 {
            [
                "0", "101", "1101", "1110", "11110", "111110", "1111110", "11111110", "11111111",
            ]
        } else {
            [
                "00", "010", "011", "101", "1101", "1110", "11110", "111110", "111111",
            ]
        };
        let above_the_shortest = usize::try_from(length - 2).unwrap();
        let word = words[above_the_shortest];
        entry.put(
            u32::from_str_radix(word, 2).unwrap(),
            u32::try_from(word.len()).unwrap(),
        );
        self.short_length.add(above_the_shortest);
        let place = self
            .short_distances
            .iter()
            .position(|held| u32::from(*held) + 1 == distance)
            .unwrap();
        entry.put_number(PLACES[2], place);
        self.short_distances.swap(place.saturating_sub(1), place);
    }

    fn long(&mut self, entry: &mut Entry, length: u32, distance: u32) {
        self.leave_the_literals(entry);
        if self.long_weight <= self.literal_weight {
            entry.put_flag(false);
        }
        entry.put_flag(true);
        outweigh(&mut self.long_weight, &mut self.literal_weight);

        let added = if distance <= 256 { 8 } else { 0 } + u32::from(distance >= self.far_from);
        let number = length - 3 - added;
        let by_zeros = self.long_length.is_below(2);
        if by_zeros && number < 8 {
            entry.put(1, number + 1);
        } else if by_zeros {
            assert!(
                number < 256,
                "a long match of {length} bytes needs a length form this writer does not write"
            );
            entry.put(number, 16);
        } else {
            let code = if self.long_length.held < 122 {
                LENGTHS_NEAR_0
            } else {
                LENGTHS_FARTHER_FROM_0
            };
            entry.put_number(code, usize::try_from(number).unwrap());
        }
        self.long_length.add(usize::try_from(number).unwrap());

        let code = [7, 41]
            .iter()
            .filter(|from| !self.long_place.is_below(**from))
            .count();
        let high = u8::try_from(distance / 128).unwrap();
        let place = self.high_distances.place_used_by(high);
        entry.put_number(PLACES[code], place);
        self.long_place.add(place);
        entry.put(distance % 128, 7);

        let raised = self.close > 176 || (by_zeros && !self.literal_place.is_below(42));
        if number == 0 && distance <= self.far_from {
            self.close = (self.close + 1).min(255);
        } else if number != 1 && number != 4 {
            self.close = self.close.saturating_sub(1);
        }
        self.far_from = if raised { 32512 } else { 8193 };
    }
}

fn outweigh(weight: &mut u32, other: &mut u32) {
    *weight += 16;
    if *weight > 255 {
        *weight = 144;
        *other /= 2;
    }
}

#[must_use]
pub fn literals(contents: &[u8]) -> Vec<Op> {
    contents.iter().map(|byte| Op::Literal(*byte)).collect()
}
