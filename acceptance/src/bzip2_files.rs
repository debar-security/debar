use std::cmp::Reverse;
use std::collections::BinaryHeap;

const STREAM_MAGIC: &[u8] = b"BZh1";
const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_OF_STREAM_MAGIC: u64 = 0x1772_4538_5090;
const MAGIC_BITS: u32 = 48;
const LARGEST_RUN_LENGTH_CODED_BLOCK: usize = 100_000 - 19;
const SHORTEST_CODED_RUN: usize = 4;
const LONGEST_CODED_RUN: usize = SHORTEST_CODED_RUN + 251;
const GROUPS: u32 = 2;
const SYMBOLS_PER_GROUP: usize = 50;
const LONGEST_CODE: u32 = 17;
const RUN_A: u16 = 0;
const RUN_B: u16 = 1;
const CRC_POLYNOMIAL: u32 = 0x04c1_1db7;

#[derive(Default)]
struct HighBitsFirst {
    bytes: Vec<u8>,
    held: u64,
    held_count: u32,
}

impl HighBitsFirst {
    fn bits(&mut self, value: u64, count: u32) {
        let mask = 1u64.wrapping_shl(count).wrapping_sub(1);
        self.held = self.held.wrapping_shl(count) | (value & mask);
        self.held_count = self.held_count.wrapping_add(count);
        while self.held_count >= 8 {
            self.held_count = self.held_count.wrapping_sub(8);
            self.bytes
                .push(self.held.wrapping_shr(self.held_count).to_le_bytes()[0]);
        }
    }

    fn flag(&mut self, set: bool) {
        self.bits(u64::from(set), 1);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.held_count > 0 {
            let padding = 8u32.wrapping_sub(self.held_count);
            self.bits(0, padding);
        }
        self.bytes
    }
}

#[must_use]
pub fn bzip2_file(contents: &[u8]) -> Vec<u8> {
    let mut out = HighBitsFirst::default();
    for byte in STREAM_MAGIC {
        out.bits(u64::from(*byte), 8);
    }
    let mut combined_crc = 0u32;
    let mut rest = contents;
    while !rest.is_empty() {
        let (taken, run_length_coded) = run_length_coded_block(rest);
        let (block, after) = rest.split_at(taken.min(rest.len()));
        let crc = block_crc(block);
        combined_crc = combined_crc.rotate_left(1) ^ crc;
        write_block(&mut out, &run_length_coded, crc);
        rest = after;
    }
    out.bits(END_OF_STREAM_MAGIC, MAGIC_BITS);
    out.bits(u64::from(combined_crc), 32);
    out.finish()
}

fn run_length_coded_block(contents: &[u8]) -> (usize, Vec<u8>) {
    let mut coded = Vec::new();
    let mut taken = 0usize;
    while let Some(byte) = contents.get(taken).copied() {
        if coded.len() >= LARGEST_RUN_LENGTH_CODED_BLOCK {
            break;
        }
        let run = contents
            .get(taken..)
            .unwrap_or_default()
            .iter()
            .take(LONGEST_CODED_RUN)
            .take_while(|next| **next == byte)
            .count();
        if run >= SHORTEST_CODED_RUN {
            coded.extend(std::iter::repeat_n(byte, SHORTEST_CODED_RUN));
            coded.push(u8::try_from(run.wrapping_sub(SHORTEST_CODED_RUN)).unwrap_or(0));
        } else {
            coded.extend(std::iter::repeat_n(byte, run));
        }
        taken = taken.wrapping_add(run);
    }
    (taken, coded)
}

fn write_block(out: &mut HighBitsFirst, block: &[u8], crc: u32) {
    let (origin, last_column) = burrows_wheeler(block);
    let used: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| last_column.contains(byte))
        .collect();
    let symbols = move_to_front_symbols(&last_column, &used);
    let alphabet = used.len().wrapping_add(2);
    let lengths = code_lengths(&symbols, alphabet);
    let codes = canonical_codes(&lengths);
    out.bits(BLOCK_MAGIC, MAGIC_BITS);
    out.bits(u64::from(crc), 32);
    out.flag(false);
    out.bits(u64::try_from(origin).unwrap_or(0), 24);
    write_used_bytes(out, &used);
    out.bits(u64::from(GROUPS), 3);
    let selectors = symbols.len().div_ceil(SYMBOLS_PER_GROUP);
    out.bits(u64::try_from(selectors).unwrap_or(0), 15);
    for _ in 0..selectors {
        out.flag(false);
    }
    for _ in 0..GROUPS {
        write_code_lengths(out, &lengths);
    }
    for symbol in symbols {
        if let Some((code, length)) = codes.get(usize::from(symbol)) {
            out.bits(*code, *length);
        }
    }
}

fn burrows_wheeler(block: &[u8]) -> (usize, Vec<u8>) {
    let length = block.len();
    let doubled = [block, block].concat();
    let rotation = |start: usize| {
        doubled
            .get(start..start.wrapping_add(length))
            .unwrap_or_default()
    };
    let mut sorted: Vec<usize> = (0..length).collect();
    sorted.sort_by(|first, second| rotation(*first).cmp(rotation(*second)));
    let origin = sorted.iter().position(|start| *start == 0).unwrap_or(0);
    let last_column = sorted
        .iter()
        .map(|start| {
            doubled
                .get(start.wrapping_add(length).wrapping_sub(1))
                .copied()
                .unwrap_or(0)
        })
        .collect();
    (origin, last_column)
}

fn move_to_front_symbols(last_column: &[u8], used: &[u8]) -> Vec<u16> {
    let end_of_block = u16::try_from(used.len().wrapping_add(1)).unwrap_or(u16::MAX);
    let mut order = used.to_vec();
    let mut symbols = Vec::new();
    let mut zeros = 0usize;
    for byte in last_column {
        let at = order.iter().position(|held| held == byte).unwrap_or(0);
        if at == 0 {
            zeros = zeros.wrapping_add(1);
            continue;
        }
        push_zero_run(&mut symbols, zeros);
        zeros = 0;
        order.remove(at);
        order.insert(0, *byte);
        symbols.push(u16::try_from(at.wrapping_add(1)).unwrap_or(u16::MAX));
    }
    push_zero_run(&mut symbols, zeros);
    symbols.push(end_of_block);
    symbols
}

fn push_zero_run(symbols: &mut Vec<u16>, mut run: usize) {
    while run > 0 {
        if run % 2 == 1 {
            symbols.push(RUN_A);
            run = run.wrapping_sub(1) / 2;
        } else {
            symbols.push(RUN_B);
            run = run.wrapping_sub(2) / 2;
        }
    }
}

fn write_used_bytes(out: &mut HighBitsFirst, used: &[u8]) {
    let in_range = |range: u8| used.iter().any(|byte| byte / 16 == range);
    for range in 0..16u8 {
        out.flag(in_range(range));
    }
    for range in (0..16u8).filter(|range| in_range(*range)) {
        for low in 0..16u8 {
            out.flag(used.contains(&(range.wrapping_mul(16) | low)));
        }
    }
}

fn code_lengths(symbols: &[u16], alphabet: usize) -> Vec<u32> {
    let mut frequencies = vec![1u64; alphabet];
    for symbol in symbols {
        if let Some(frequency) = frequencies.get_mut(usize::from(*symbol)) {
            *frequency = frequency.wrapping_add(1);
        }
    }
    loop {
        let lengths = huffman_lengths(&frequencies);
        if lengths.iter().all(|length| *length <= LONGEST_CODE) {
            return lengths;
        }
        for frequency in &mut frequencies {
            *frequency = (*frequency / 2).wrapping_add(1);
        }
    }
}

fn huffman_lengths(frequencies: &[u64]) -> Vec<u32> {
    let mut parents: Vec<Option<usize>> = vec![None; frequencies.len()];
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = frequencies
        .iter()
        .enumerate()
        .map(|(node, frequency)| Reverse((*frequency, node)))
        .collect();
    while let (Some(Reverse((first_weight, first))), Some(Reverse((second_weight, second)))) =
        (heap.pop(), heap.pop())
    {
        let joined = parents.len();
        parents.push(None);
        for child in [first, second] {
            if let Some(parent) = parents.get_mut(child) {
                *parent = Some(joined);
            }
        }
        heap.push(Reverse((first_weight.wrapping_add(second_weight), joined)));
    }
    (0..frequencies.len())
        .map(|leaf| {
            let mut depth = 0u32;
            let mut node = leaf;
            while let Some(Some(parent)) = parents.get(node) {
                depth = depth.wrapping_add(1);
                node = *parent;
            }
            depth
        })
        .collect()
}

fn canonical_codes(lengths: &[u32]) -> Vec<(u64, u32)> {
    let mut codes = vec![(0u64, 0u32); lengths.len()];
    let mut next = 0u64;
    for wanted in 1..=LONGEST_CODE {
        for (symbol, length) in lengths.iter().enumerate() {
            if *length == wanted
                && let Some(code) = codes.get_mut(symbol)
            {
                *code = (next, wanted);
                next = next.wrapping_add(1);
            }
        }
        next = next.wrapping_shl(1);
    }
    codes
}

fn write_code_lengths(out: &mut HighBitsFirst, lengths: &[u32]) {
    let mut current = lengths.first().copied().unwrap_or(1);
    out.bits(u64::from(current), 5);
    for length in lengths {
        while current < *length {
            out.bits(0b10, 2);
            current = current.wrapping_add(1);
        }
        while current > *length {
            out.bits(0b11, 2);
            current = current.wrapping_sub(1);
        }
        out.flag(false);
    }
}

fn block_crc(block: &[u8]) -> u32 {
    !block.iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte).wrapping_shl(24), |crc, _| {
            if crc & 0x8000_0000 == 0 {
                crc.wrapping_shl(1)
            } else {
                crc.wrapping_shl(1) ^ CRC_POLYNOMIAL
            }
        })
    })
}
