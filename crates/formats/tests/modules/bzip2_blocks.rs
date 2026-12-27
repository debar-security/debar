const BLOCK_MARK: u64 = 0x3141_5926_5359;
const END_MARK: u64 = 0x1772_4538_5090;
const SYMBOLS_PER_GROUP: usize = 50;

#[derive(Default)]
pub struct Bits {
    bytes: Vec<u8>,
    count: usize,
}

impl Bits {
    pub fn push(&mut self, value: u64, bits: u32) -> &mut Self {
        for at in (0..bits).rev() {
            if self.count.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let bit = u8::try_from((value >> at) & 1).unwrap();
            *self.bytes.last_mut().unwrap() |= bit << (7 - self.count % 8);
            self.count += 1;
        }
        self
    }
}

pub fn sum_of(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |sum, byte| {
        (0..8).fold(sum ^ (u32::from(*byte) << 24), |sum, _| {
            (sum << 1) ^ if sum >> 31 == 1 { 0x04c1_1db7 } else { 0 }
        })
    })
}

pub fn runs_shortened(body: &[u8]) -> Vec<u8> {
    let mut shortened = Vec::new();
    for run in body.chunk_by(|one, other| one == other) {
        for run in run.chunks(4 + 255) {
            shortened.extend(run.iter().take(4));
            if let Some(more) = run.len().checked_sub(4) {
                shortened.push(u8::try_from(more).unwrap());
            }
        }
    }
    shortened
}

pub struct Symbols {
    pub used: Vec<u8>,
    pub origin: usize,
    pub coded: Vec<u16>,
}

pub fn run_symbols(mut length: usize) -> Vec<u16> {
    let mut symbols = Vec::new();
    while length > 0 {
        symbols.push(u16::from(length.is_multiple_of(2)));
        length = (length - 1) / 2;
    }
    symbols
}

pub fn symbols_of(text: &[u8]) -> Symbols {
    let mut turned: Vec<usize> = (0..text.len()).collect();
    turned.sort_by_key(|at| [&text[*at..], &text[..*at]].concat());
    let origin = turned.iter().position(|at| *at == 0).unwrap();
    let mut used = text.to_vec();
    used.sort_unstable();
    used.dedup();
    let mut order = used.clone();
    let mut symbols = Vec::new();
    let mut run = 0;
    for at in turned {
        let byte = text[(at + text.len() - 1) % text.len()];
        let place = order.iter().position(|held| *held == byte).unwrap();
        order[..=place].rotate_right(1);
        if place == 0 {
            run += 1;
            continue;
        }
        symbols.extend(run_symbols(std::mem::take(&mut run)));
        symbols.push(u16::try_from(place + 1).unwrap());
    }
    symbols.extend(run_symbols(run));
    symbols.push(u16::try_from(used.len() + 1).unwrap());
    Symbols {
        used,
        origin,
        coded: symbols,
    }
}

pub fn starts(level: u8) -> Bits {
    let mut bits = Bits::default();
    for byte in [b'B', b'Z', b'h', b'0' + level] {
        bits.push(u64::from(byte), 8);
    }
    bits
}

pub fn add_a_block(bits: &mut Bits, block: &Symbols, sum: u32) {
    let alphabet = block.used.len() + 2;
    let length = alphabet.next_power_of_two().ilog2().max(1);
    bits.push(BLOCK_MARK, 48)
        .push(u64::from(sum), 32)
        .push(0, 1);
    bits.push(u64::try_from(block.origin).unwrap(), 24);
    let holds = |range: usize| {
        block
            .used
            .iter()
            .any(|byte| usize::from(*byte) / 16 == range)
    };
    for range in 0..16 {
        bits.push(u64::from(holds(range)), 1);
    }
    for range in (0..16).filter(|range| holds(*range)) {
        for within in 0..16 {
            let byte = u8::try_from(16 * range + within).unwrap();
            bits.push(u64::from(block.used.contains(&byte)), 1);
        }
    }
    let groups = block.coded.len().div_ceil(SYMBOLS_PER_GROUP);
    bits.push(2, 3).push(u64::try_from(groups).unwrap(), 15);
    for _ in 0..groups {
        bits.push(0, 1);
    }
    for _ in 0..2 {
        bits.push(u64::from(length), 5);
        for _ in 0..alphabet {
            bits.push(0, 1);
        }
    }
    for symbol in &block.coded {
        bits.push(u64::from(*symbol), length);
    }
}

pub fn ended(mut bits: Bits, sums: &[u32]) -> Vec<u8> {
    let combined = sums
        .iter()
        .fold(0u32, |combined, sum| combined.rotate_left(1) ^ sum);
    bits.push(END_MARK, 48).push(u64::from(combined), 32);
    bits.bytes
}

pub fn bzip2_of(bodies: &[&[u8]]) -> Vec<u8> {
    let mut bits = starts(1);
    let sums: Vec<u32> = bodies.iter().map(|body| sum_of(body)).collect();
    for (body, sum) in bodies.iter().zip(&sums) {
        add_a_block(&mut bits, &symbols_of(&runs_shortened(body)), *sum);
    }
    ended(bits, &sums)
}
