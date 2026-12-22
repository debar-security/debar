#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Literal(u8),
    ShortMatch { length: u32, distance: u32 },
    Repeat,
    RepeatByItsIndex,
    LongMatch { length: u32, distance: u32 },
}

struct FixedCode {
    id: usize,
    start: u32,
    bounds: &'static [u32],
    bases: [u32; 13],
}

const L1: FixedCode = FixedCode {
    id: 0,
    start: 2,
    bounds: &[
        0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff,
    ],
    bases: [0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32],
};
const L2: FixedCode = FixedCode {
    id: 1,
    start: 3,
    bounds: &[
        0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff,
    ],
    bases: [0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36],
};
const HF0: FixedCode = FixedCode {
    id: 2,
    start: 4,
    bounds: &[
        0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff,
    ],
    bases: [0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33],
};
const HF1: FixedCode = FixedCode {
    id: 3,
    start: 5,
    bounds: &[
        0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff,
    ],
    bases: [0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127],
};
const HF2: FixedCode = FixedCode {
    id: 4,
    start: 5,
    bounds: &[
        0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff,
    ],
    bases: [0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0],
};
const HF3: FixedCode = FixedCode {
    id: 5,
    start: 6,
    bounds: &[0x0800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff],
    bases: [0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0],
};
const HF4: FixedCode = FixedCode {
    id: 6,
    start: 8,
    bounds: &[0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff],
    bases: [0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0],
};

const SHORT_CODES_BELOW_37: [(u32, u32); 15] = [
    (0b0, 1),
    (0b101, 3),
    (0b1101, 4),
    (0b1110, 4),
    (0b1_1110, 5),
    (0b11_1110, 6),
    (0b111_1110, 7),
    (0b1111_1110, 8),
    (0b1111_1111, 8),
    (0b1100, 4),
    (0b1000, 4),
    (0b1_0010, 5),
    (0b10_0110, 6),
    (0b10_0111, 6),
    (0b1011, 4),
];
const SHORT_CODES_FROM_37: [(u32, u32); 15] = [
    (0b00, 2),
    (0b010, 3),
    (0b011, 3),
    (0b101, 3),
    (0b1101, 4),
    (0b1110, 4),
    (0b1_1110, 5),
    (0b11_1110, 6),
    (0b11_1111, 6),
    (0b1100, 4),
    (0b1000, 4),
    (0b1_0010, 5),
    (0b10_0110, 6),
    (0b10_0111, 6),
    (0b1011, 4),
];

fn decoded(code: &FixedCode, sixteen: u32) -> (u32, u32) {
    let kept = sixteen & 0xfff0;
    let passed = code
        .bounds
        .iter()
        .take_while(|bound| **bound <= kept)
        .count();
    let length = code.start + u32::try_from(passed).unwrap();
    let below = if passed == 0 {
        0
    } else {
        code.bounds[passed - 1]
    };
    let value = ((kept - below) >> (16 - length)) + code.bases[usize::try_from(length).unwrap()];
    (value, length)
}

type Inverse = Vec<Option<(u32, u32)>>;

fn put_number(bits: &mut Bits, code: &FixedCode, wanted: u32) {
    static INVERSES: std::sync::OnceLock<Vec<Inverse>> = std::sync::OnceLock::new();
    let inverses = INVERSES.get_or_init(|| {
        [&L1, &L2, &HF0, &HF1, &HF2, &HF3, &HF4]
            .iter()
            .map(|code| {
                let mut inverse = vec![None; 257];
                for prefix in 0..4096u32 {
                    let (value, length) = decoded(code, prefix << 4);
                    inverse[usize::try_from(value).unwrap()]
                        .get_or_insert((prefix >> (12 - length), length));
                }
                inverse
            })
            .collect()
    });
    let (prefix, length) = inverses[code.id][usize::try_from(wanted).unwrap()]
        .unwrap_or_else(|| panic!("{wanted} has no code"));
    bits.put(u64::from(prefix), length);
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

#[derive(Clone)]
struct List {
    entries: [u16; 256],
    next: [u8; 256],
    rescale_above: Option<u16>,
}

impl List {
    fn of(value: impl Fn(usize) -> u8, rescale_above: Option<u16>) -> Self {
        Self {
            entries: std::array::from_fn(|place| u16::from(value(place)) << 8),
            next: [0; 256],
            rescale_above,
        }
    }

    fn place_of(&self, value: u8) -> usize {
        self.entries
            .iter()
            .position(|entry| entry.to_be_bytes()[0] == value)
            .unwrap()
    }

    fn used(&mut self, place: usize) {
        loop {
            let entry = self.entries[place];
            let count = usize::from(entry & 0xff);
            let next = usize::from(self.next[count]);
            self.next[count] = self.next[count].wrapping_add(1);
            let bumped = entry.wrapping_add(1);
            let count = bumped.to_le_bytes()[0];
            let rescale = match self.rescale_above {
                Some(limit) => u16::from(count) > limit,
                None => count == 0,
            };
            if rescale {
                self.rescale();
                continue;
            }
            self.entries[place] = self.entries[next];
            self.entries[next] = bumped;
            return;
        }
    }

    fn rescale(&mut self) {
        for (place, entry) in self.entries.iter_mut().enumerate() {
            *entry = (*entry & 0xff00) | u16::try_from(7 - place / 32).unwrap();
        }
        self.next = [0; 256];
        for (count, next) in self.next.iter_mut().take(7).enumerate() {
            *next = u8::try_from((7 - count) * 32).unwrap();
        }
    }
}

#[derive(Clone)]
struct Model {
    literals: List,
    long_distances: List,
    flags: List,
    short_distances: [u8; 256],
    average_place: u32,
    average_long_place: u32,
    average_short_length: u32,
    average_long_length: u32,
    average_far_length: u32,
    literal_weight: u32,
    match_weight: u32,
    literals_in_a_row: u32,
    far_distance: u32,
    repeats_in_a_row: u32,
    literal_only: bool,
    flags_left: i32,
}

impl Model {
    fn new() -> Self {
        let mut long_distances = List::of(byte_of, None);
        long_distances.rescale();
        Self {
            literals: List::of(byte_of, Some(0xa1)),
            long_distances,
            flags: List::of(|place| byte_of(256 - place), None),
            short_distances: std::array::from_fn(byte_of),
            average_place: 0x3500,
            average_long_place: 0,
            average_short_length: 0,
            average_long_length: 0,
            average_far_length: 0,
            literal_weight: 0x80,
            match_weight: 0x80,
            literals_in_a_row: 0,
            far_distance: 0x2001,
            repeats_in_a_row: 0,
            literal_only: false,
            flags_left: 0,
        }
    }
}

enum FlagBytes {
    Recording(Vec<u8>, u32),
    Playing(std::vec::IntoIter<u8>, u8),
}

pub struct Writer {
    model: Model,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            model: Model::new(),
        }
    }

    pub fn entry(&mut self, ops: &[Op]) -> Vec<u8> {
        let saved = self.model.clone();
        let mut recording = FlagBytes::Recording(Vec::new(), 0);
        self.run(ops, &mut recording, &mut Bits::default());
        let FlagBytes::Recording(bytes, _) = recording else {
            panic!("the first pass records")
        };
        self.model = saved;
        let mut bits = Bits::default();
        self.run(
            ops,
            &mut FlagBytes::Playing(bytes.into_iter(), 0),
            &mut bits,
        );
        bits.bytes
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

    fn run(&mut self, ops: &[Op], flags: &mut FlagBytes, bits: &mut Bits) {
        let model = &mut self.model;
        model.flags_left = 0;
        model.literal_only = false;
        model.repeats_in_a_row = 0;
        if !ops.is_empty() {
            flags_byte(model, flags, bits);
            model.flags_left = 8;
        }
        for op in ops {
            if model.literal_only {
                if let Op::Literal(byte) = op {
                    let index = model.literals.place_of(*byte);
                    put_number(bits, literal_code(model), u32::try_from(index).unwrap() + 1);
                    literal_used(model, index);
                    continue;
                }
                put_number(bits, literal_code(model), 0);
                bits.put(1, 1);
                model.literal_only = false;
                model.literals_in_a_row = 0;
            }
            let matches_lead = model.match_weight > model.literal_weight;
            let choice: &[bool] = match op {
                Op::Literal(_) if matches_lead => &[false, true],
                Op::Literal(_) => &[true],
                Op::LongMatch { .. } if matches_lead => &[true],
                Op::LongMatch { .. } => &[false, true],
                Op::ShortMatch { .. } | Op::Repeat | Op::RepeatByItsIndex => &[false, false],
            };
            for bit in choice {
                flag(model, flags, bits, *bit);
            }
            match op {
                Op::Literal(byte) => literal(model, bits, *byte),
                Op::ShortMatch { length, distance } => {
                    short_match(model, bits, *length, *distance);
                }
                Op::Repeat => repeat(model, bits),
                Op::RepeatByItsIndex => repeat_by_its_index(model, bits),
                Op::LongMatch { length, distance } => long_match(model, bits, *length, *distance),
            }
        }
    }
}

fn flag(model: &mut Model, flags: &mut FlagBytes, bits: &mut Bits, wanted: bool) {
    model.flags_left -= 1;
    if model.flags_left < 0 {
        flags_byte(model, flags, bits);
        model.flags_left = 7;
    }
    match flags {
        FlagBytes::Recording(bytes, used) => {
            if wanted {
                *bytes.last_mut().unwrap() |= 0x80 >> *used;
            }
            *used += 1;
        }
        FlagBytes::Playing(_, current) => {
            assert_eq!(*current & 0x80 != 0, wanted, "the planned flag holds");
            *current <<= 1;
        }
    }
}

fn flags_byte(model: &mut Model, flags: &mut FlagBytes, bits: &mut Bits) {
    match flags {
        FlagBytes::Recording(bytes, used) => {
            bytes.push(0);
            *used = 0;
        }
        FlagBytes::Playing(planned, current) => {
            let value = planned.next().unwrap();
            let place = model.flags.place_of(value);
            put_number(bits, &HF2, u32::try_from(place).unwrap());
            model.flags.used(place);
            *current = value;
        }
    }
}

fn literal_code(model: &Model) -> &'static FixedCode {
    match model.average_place {
        place if place > 0x75ff => &HF4,
        place if place > 0x5dff => &HF3,
        place if place > 0x35ff => &HF2,
        place if place > 0x0dff => &HF1,
        _ => &HF0,
    }
}

fn literal(model: &mut Model, bits: &mut Bits, byte: u8) {
    let index = model.literals.place_of(byte);
    put_number(bits, literal_code(model), u32::try_from(index).unwrap());
    let counted = model.literals_in_a_row;
    model.literals_in_a_row += 1;
    if counted >= 16 && model.flags_left == 0 {
        model.literal_only = true;
    }
    literal_used(model, index);
}

fn literal_used(model: &mut Model, index: usize) {
    model.average_place += u32::try_from(index).unwrap();
    model.average_place -= model.average_place >> 8;
    model.literal_weight += 16;
    if model.literal_weight > 0xff {
        model.literal_weight = 0x90;
        model.match_weight >>= 1;
    }
    model.literals.used(index);
}

fn short_match(model: &mut Model, bits: &mut Bits, length: u32, distance: u32) {
    assert!((2..=10).contains(&length) && (1..=256).contains(&distance));
    model.literals_in_a_row = 0;
    if model.repeats_in_a_row == 2 {
        bits.put(0, 1);
    }
    let index = length - 2;
    put_short_index(model, bits, usize::try_from(index).unwrap());
    model.repeats_in_a_row = 0;
    model.average_short_length += index;
    model.average_short_length -= model.average_short_length >> 4;
    let value = u8::try_from(distance - 1).unwrap();
    let place = model
        .short_distances
        .iter()
        .position(|held| *held == value)
        .unwrap();
    put_number(bits, &HF2, u32::try_from(place).unwrap());
    if place > 0 {
        model.short_distances.swap(place - 1, place);
    }
}

fn repeat(model: &mut Model, bits: &mut Bits) {
    model.literals_in_a_row = 0;
    if model.repeats_in_a_row == 2 {
        bits.put(1, 1);
        return;
    }
    put_short_index(model, bits, 9);
    model.repeats_in_a_row += 1;
}

fn repeat_by_its_index(model: &mut Model, bits: &mut Bits) {
    model.literals_in_a_row = 0;
    if model.repeats_in_a_row == 2 {
        bits.put(0, 1);
        model.repeats_in_a_row = 0;
    }
    put_short_index(model, bits, 9);
    model.repeats_in_a_row += 1;
}

fn put_short_index(model: &Model, bits: &mut Bits, index: usize) {
    let codes = if model.average_short_length < 37 {
        &SHORT_CODES_BELOW_37
    } else {
        &SHORT_CODES_FROM_37
    };
    let (code, length) = codes[index];
    bits.put(u64::from(code), length);
}

fn long_match(model: &mut Model, bits: &mut Bits, length: u32, distance: u32) {
    model.literals_in_a_row = 0;
    model.match_weight += 16;
    if model.match_weight > 0xff {
        model.match_weight = 0x90;
        model.literal_weight >>= 1;
    }
    let mut bonus = 0;
    if distance >= model.far_distance {
        bonus += 1;
    }
    if distance <= 256 {
        bonus += 8;
    }
    let raw = length - 3 - bonus;
    let average_long_length_before = model.average_long_length;
    if model.average_long_length >= 122 {
        put_number(bits, &L2, raw);
    } else if model.average_long_length >= 64 {
        put_number(bits, &L1, raw);
    } else if raw < 8 {
        bits.put(1, raw + 1);
    } else {
        assert!(
            raw < 256,
            "a long match of {length} bytes needs a length form this writer does not write"
        );
        bits.put(u64::from(raw), 16);
    }
    model.average_long_length += raw;
    model.average_long_length -= model.average_long_length >> 5;
    let code = if model.average_long_place > 0x28ff {
        &HF2
    } else if model.average_long_place > 0x6ff {
        &HF1
    } else {
        &HF0
    };
    let high = u8::try_from(distance >> 7).unwrap();
    let place = model.long_distances.place_of(high);
    put_number(bits, code, u32::try_from(place).unwrap());
    model.average_long_place += u32::try_from(place).unwrap();
    model.average_long_place -= model.average_long_place >> 8;
    model.long_distances.used(place);
    bits.put(u64::from(distance & 0x7f), 7);
    let average_far_length_before = model.average_far_length;
    if raw != 1 && raw != 4 {
        if raw == 0 && distance <= model.far_distance {
            model.average_far_length += 1;
            model.average_far_length -= model.average_far_length >> 8;
        } else if model.average_far_length > 0 {
            model.average_far_length -= 1;
        }
    }
    model.far_distance = if average_far_length_before > 0xb0
        || (model.average_place >= 0x2a00 && average_long_length_before < 0x40)
    {
        0x7f00
    } else {
        0x2001
    };
}

fn byte_of(place: usize) -> u8 {
    u8::try_from(place & 0xff).unwrap()
}

#[must_use]
pub fn literals(contents: &[u8]) -> Vec<Op> {
    contents.iter().map(|byte| Op::Literal(*byte)).collect()
}
