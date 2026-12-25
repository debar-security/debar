#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
#![allow(clippy::cast_sign_loss, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines, clippy::unwrap_used)]

use super::written_jpegs::{
    ADOBE, BASELINE_FRAME, BitWriter, COMMENT, END_OF_IMAGE, FrameEntry, HUFFMAN_TABLES,
    PICTURE_INFORMATION, PROGRESSIVE_FRAME, QUANTISATION_TABLES, RESTART_INTERVAL, START_OF_IMAGE,
    frame_header, huffman_table, scan_header, segment, size_of_magnitude,
};

const DC_CLASS: u8 = 0;
const AC_CLASS: u8 = 1;
const PAIRED_SAMPLINGS: [(usize, usize); 4] = [(1, 1), (2, 1), (1, 2), (2, 2)];

pub(super) struct Dice(u64);

impl Dice {
    pub(super) fn seeded(seed: u64) -> Self {
        let mut dice = Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..4 {
            dice.roll();
        }
        dice
    }

    fn roll(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }

    fn byte(&mut self) -> u8 {
        self.roll() as u8
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.roll() % bound.max(1) as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn one_of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let other = self.below(last + 1);
            items.swap(last, other);
        }
    }
}

fn nearly_full_table(dice: &mut Dice, head: u8, symbols: &[u8], out: &mut Vec<u8>) {
    let mut leaves = vec![0_u8];
    let target = (symbols.len() + 1).min(200);
    while leaves.len() < target {
        let split = if dice.chance(40) {
            dice.below(leaves.len())
        } else {
            let shortest = *leaves.iter().min().unwrap();
            leaves.iter().position(|leaf| *leaf == shortest).unwrap()
        };
        if leaves[split] < 16 {
            leaves[split] += 1;
            leaves.push(leaves[split]);
        }
    }
    loop {
        let longest = *leaves.iter().max().unwrap();
        if longest >= 16 {
            break;
        }
        let split = leaves.iter().position(|leaf| *leaf == longest).unwrap();
        leaves[split] += 1;
        leaves.push(longest + 1);
    }
    let mut counts = [0_u8; 16];
    for leaf in &leaves {
        counts[usize::from(*leaf) - 1] += 1;
    }
    counts[15] -= 1;
    let listed: Vec<u8> = (0..leaves.len() - 1)
        .map(|at| match symbols.get(at) {
            Some(symbol) => *symbol,
            None => dice.one_of(symbols),
        })
        .collect();
    huffman_table(out, head, counts, &listed);
}

fn table_of_any_lengths(dice: &mut Dice, head: u8, symbols: &[u8], out: &mut Vec<u8>) {
    let mut counts = [0_u8; 16];
    let mut left = symbols.len();
    let mut code = 0_u64;
    let greedy = dice.chance(50);
    for length in 1..=16_u32 {
        if left == 0 {
            break;
        }
        let free = (1_u64 << length) - code;
        let mut taken = 0_u64;
        while taken < left as u64
            && taken < 255
            && free > taken + 1
            && (free - taken - 1) << (16 - length) > left as u64 - taken - 1
            && (length == 16 || dice.chance(if greedy { 45 } else { 15 + 5 * length as usize }))
        {
            taken += 1;
        }
        counts[length as usize - 1] = taken as u8;
        left -= taken as usize;
        code = (code + taken) << 1;
    }
    let listed: usize = counts.iter().map(|count| usize::from(*count)).sum();
    huffman_table(out, head, counts, &symbols[..listed.min(symbols.len())]);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SymbolsFor {
    Dc,
    BaselineAc,
    FirstAc,
    RefiningAc,
}

fn any_table(dice: &mut Dice, id: u8, use_of: SymbolsFor, out: &mut Vec<u8>) {
    let class = if use_of == SymbolsFor::Dc {
        DC_CLASS
    } else {
        AC_CLASS
    };
    let symbols = if use_of == SymbolsFor::Dc {
        let largest = dice.one_of(&[0, 1, 2, 4, 7, 11, 15]);
        (0..=largest).collect()
    } else {
        ac_symbols(dice, use_of)
    };
    let head = class << 4 | id;
    if dice.chance(85) {
        nearly_full_table(dice, head, &symbols, out);
    } else {
        table_of_any_lengths(dice, head, &symbols, out);
    }
}

fn ac_symbols(dice: &mut Dice, use_of: SymbolsFor) -> Vec<u8> {
    let wanted = dice.one_of(&[2, 5, 20, 60, 162, 256]);
    let largest_size = dice.one_of(&[1, 2, 4, 10, 15]);
    let mut symbols = vec![0];
    if dice.chance(80) {
        symbols.push(0xf0);
    }
    for _ in 0..wanted {
        let run = if dice.chance(60) {
            dice.below(3)
        } else {
            dice.below(16)
        };
        let size = if use_of == SymbolsFor::RefiningAc {
            if dice.chance(98) {
                dice.below(2)
            } else {
                dice.below(16)
            }
        } else {
            dice.below(largest_size + 1)
        };
        let symbol = (run << 4 | size) as u8;
        if !symbols.contains(&symbol) {
            symbols.push(symbol);
        }
    }
    dice.shuffle(&mut symbols);
    if dice.chance(50) {
        let end_of_block = symbols.iter().position(|symbol| *symbol == 0).unwrap();
        symbols.swap(0, end_of_block);
    }
    symbols
}

fn any_quantisation_table(dice: &mut Dice, id: u8, out: &mut Vec<u8>) {
    let wide = dice.chance(10);
    let largest = dice.one_of(&[1, 2, 4, 16, 64, 255]);
    let mut data = vec![u8::from(wide) << 4 | id];
    let some_zero = dice.chance(8);
    for _ in 0..64 {
        let mut value = 1 + dice.below(largest);
        if some_zero && dice.chance(50) {
            value = 0;
        }
        if wide {
            if dice.chance(5) {
                value = dice.below(65_536);
            }
            data.extend((value as u16).to_be_bytes());
        } else {
            data.push(value as u8);
        }
    }
    segment(out, QUANTISATION_TABLES, &data);
}

fn entropy(dice: &mut Dice, out: &mut Vec<u8>, length: usize, restart_every: usize) {
    let style = dice.below(5);
    let mut left = 1 + dice.below(2 * restart_every.max(1));
    let mut restart = 0;
    for _ in 0..length {
        let mut byte = dice.byte();
        match style {
            1 => byte &= 0x7f,
            2 if dice.chance(30) => byte = 0,
            3 if dice.chance(4) => byte = 0xff,
            4 if dice.chance(40) => byte = dice.one_of(&[0x55, 0xaa, 0x33, 0xf0]),
            _ => {}
        }
        out.push(byte);
        if byte == 0xff {
            if dice.chance(3) {
                let fill = dice.below(5);
                out.extend(std::iter::repeat_n(0xff, fill));
            }
            out.push(0);
        }
        if restart_every > 0 {
            left -= 1;
            if left == 0 {
                out.extend([0xff, 0xd0 + restart]);
                restart = (restart + 1) % 8;
                left = 1 + dice.below(2 * restart_every);
            }
        }
    }
}

struct ScanPlan {
    components: Vec<usize>,
    band: (u8, u8),
    approximation: (u8, u8),
}

impl ScanPlan {
    fn of(components: Vec<usize>, first: u8, last: u8, high: u8, low: u8) -> Self {
        Self {
            components,
            band: (first, last),
            approximation: (high, low),
        }
    }
}

struct Shape {
    ids: Vec<u8>,
    samplings: Vec<(usize, usize)>,
    blocks: usize,
    bytes_a_block: usize,
    restart_interval: usize,
    plenty_of_data: bool,
}

pub(super) fn of_any_shape(seed: u64) -> Vec<u8> {
    let dice = &mut Dice::seeded(seed);
    let two_or_three = if dice.chance(20) { 2 } else { 3 };
    let count = dice.one_of(&[1, 3, 3, 3, 3, 3, 3, 4, 4, 4, 1, two_or_three]);
    let progressive = dice.chance(55);
    let frame = if progressive {
        PROGRESSIVE_FRAME
    } else {
        BASELINE_FRAME + dice.below(2) as u8
    };
    let (width, height) = if dice.chance(4) {
        (1 + dice.below(3000), 1 + dice.below(40))
    } else if dice.chance(20) {
        (1 + dice.below(17), 1 + dice.below(17))
    } else {
        (1 + dice.below(260), 1 + dice.below(200))
    };
    let samplings = any_samplings(dice, count);
    let mut out = START_OF_IMAGE.to_vec();
    if dice.chance(50) {
        segment(
            &mut out,
            PICTURE_INFORMATION,
            b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0",
        );
    }
    if dice.chance(if count == 4 { 70 } else { 10 }) {
        let mut data = b"Adobe\0\x64\0\0\0\0".to_vec();
        data.push(dice.below(3) as u8);
        segment(&mut out, ADOBE, &data);
    }
    let ids: Vec<u8> = match dice.below(12) {
        0 => b"RGBA".to_vec(),
        1 => vec![0, 1, 2, 3],
        _ => vec![1, 2, 3, 4],
    };
    let tables = 1 + dice.below(3);
    for table in 0..tables {
        any_quantisation_table(dice, table as u8, &mut out);
    }
    let entries: Vec<FrameEntry> = (0..count)
        .map(|position| FrameEntry {
            id: ids[position],
            sampling: samplings[position],
            quantisation_table: if dice.chance(98) {
                dice.below(tables)
            } else {
                dice.below(4)
            } as u8,
        })
        .collect();
    frame_header(&mut out, frame, (width, height), &entries);
    let most_across = samplings.iter().map(|sampling| sampling.0).max().unwrap();
    let most_down = samplings.iter().map(|sampling| sampling.1).max().unwrap();
    let blocks = samplings.iter().map(|s| s.0 * s.1).sum::<usize>()
        * width.div_ceil(8 * most_across)
        * height.div_ceil(8 * most_down);
    let mut restart_interval = 0;
    if dice.chance(35) {
        restart_interval = dice.one_of(&[1, 2, 3, 7, 40, 500]);
        segment(
            &mut out,
            RESTART_INTERVAL,
            &(restart_interval as u16).to_be_bytes(),
        );
    }
    let bytes_a_block = dice.one_of(&[1, 3, 8, 20, 60]);
    let baseline_tables = if progressive { 4 } else { 1 + dice.below(3) };
    let shape = Shape {
        ids: ids[..count].to_vec(),
        samplings,
        blocks,
        bytes_a_block,
        restart_interval,
        plenty_of_data: dice.chance(70),
    };
    if progressive {
        progressive_scans(dice, &shape, &mut out);
    } else {
        baseline_scan(dice, &shape, baseline_tables, &mut out);
    }
    if dice.chance(90) {
        out.extend(END_OF_IMAGE);
    }
    if dice.chance(15) {
        mutate(dice, &mut out);
    }
    out
}

fn any_samplings(dice: &mut Dice, count: usize) -> Vec<(usize, usize)> {
    let mut samplings = vec![(1, 1); count];
    match dice.below(10) {
        0 => {}
        1 | 2 => samplings[0] = (2, 1),
        3 => samplings[0] = (1, 2),
        4..=6 => samplings[0] = (2, 2),
        7 => {
            samplings[0] = (2, 2);
            for sampling in samplings.iter_mut().skip(1) {
                *sampling = dice.one_of(&PAIRED_SAMPLINGS);
            }
        }
        8 => {
            for sampling in &mut samplings {
                *sampling = dice.one_of(&PAIRED_SAMPLINGS);
            }
        }
        _ => {
            if dice.chance(40) {
                for sampling in &mut samplings {
                    *sampling = (1 + dice.below(4), 1 + dice.below(4));
                }
            } else {
                samplings[0] = (2, 2);
            }
        }
    }
    samplings
}

fn baseline_scan(dice: &mut Dice, shape: &Shape, tables: usize, out: &mut Vec<u8>) {
    for table in 0..tables {
        any_table(dice, table as u8, SymbolsFor::Dc, out);
        any_table(dice, table as u8, SymbolsFor::BaselineAc, out);
    }
    let components: Vec<(u8, u8)> = shape
        .ids
        .iter()
        .map(|id| {
            let table = dice.below(tables) as u8;
            (*id, table << 4 | table)
        })
        .collect();
    scan_header(out, &components, (0, 63), (0, 0));
    let length = if shape.plenty_of_data {
        shape.blocks * shape.bytes_a_block + 300
    } else {
        dice.below(shape.blocks * shape.bytes_a_block + 2)
    };
    let restart_every = if shape.restart_interval > 0 {
        let unit: usize = shape.samplings.iter().map(|s| s.0 * s.1).sum();
        shape.restart_interval * shape.bytes_a_block * (1 + dice.below(unit))
    } else {
        0
    };
    entropy(dice, out, length.min(120_000), restart_every);
}

fn planned_scans(dice: &mut Dice, count: usize) -> Vec<ScanPlan> {
    let every: Vec<usize> = (0..count).collect();
    let mut scans = Vec::new();
    let dc_low = dice.below(3) as u8;
    if dice.chance(80) {
        scans.push(ScanPlan::of(every.clone(), 0, 0, 0, dc_low));
    } else {
        for position in 0..count {
            scans.push(ScanPlan::of(vec![position], 0, 0, 0, dc_low));
        }
    }
    let mut rest = Vec::new();
    for position in 0..count {
        if !dice.chance(90) {
            continue;
        }
        let low = dice.below(4) as u8;
        let cut = 1 + dice.below(63) as u8;
        let one = || vec![position];
        if dice.chance(60) {
            rest.push(ScanPlan::of(one(), 1, cut, 0, low));
            if cut < 63 {
                rest.push(ScanPlan::of(one(), cut + 1, 63, 0, low));
            }
        } else {
            rest.push(ScanPlan::of(one(), 1, 63, 0, low));
        }
        for high in (1..=low).rev() {
            if dice.chance(30) {
                let cut = 1 + dice.below(62) as u8;
                rest.push(ScanPlan::of(one(), 1, cut, high, high - 1));
                rest.push(ScanPlan::of(one(), cut + 1, 63, high, high - 1));
            } else {
                rest.push(ScanPlan::of(one(), 1, 63, high, high - 1));
            }
        }
    }
    for low in (0..dc_low).rev() {
        rest.push(ScanPlan::of(every.clone(), 0, 0, low + 1, low));
    }
    if dice.chance(25) {
        for _ in 0..dice.below(5) {
            let first = 1 + dice.below(63) as u8;
            let last = first + dice.below(64 - usize::from(first)) as u8;
            let low = dice.below(14) as u8;
            let high = if dice.chance(60) { low + 1 } else { 0 };
            let position = dice.below(count);
            rest.push(ScanPlan::of(vec![position], first, last, high.min(13), low));
        }
    }
    if dice.chance(20) {
        dice.shuffle(&mut rest);
    }
    if dice.chance(5) {
        let position = dice.below(count);
        let [first, last] = [dice.below(64) as u8, dice.below(64) as u8];
        let [high, low] = [dice.below(14) as u8, dice.below(14) as u8];
        rest.push(ScanPlan::of(vec![position], first, last, high, low));
    }
    scans.extend(rest);
    scans
}

fn progressive_scans(dice: &mut Dice, shape: &Shape, out: &mut Vec<u8>) {
    let count = shape.ids.len();
    let mut restart_interval = shape.restart_interval;
    for table in 0..4 {
        any_table(dice, table, SymbolsFor::Dc, out);
    }
    for table in 0..4 {
        any_table(dice, table, ac_use_of(table), out);
    }
    for scan in planned_scans(dice, count) {
        if dice.chance(12) {
            let table = dice.below(4) as u8;
            any_table(dice, table, ac_use_of(table), out);
        }
        if dice.chance(3) {
            let table = dice.below(3) as u8;
            any_quantisation_table(dice, table, out);
        }
        if dice.chance(4) {
            restart_interval = dice.one_of(&[0, 1, 5, 100]);
            segment(
                out,
                RESTART_INTERVAL,
                &(restart_interval as u16).to_be_bytes(),
            );
        }
        if dice.chance(2) {
            segment(out, COMMENT, b"hello");
        }
        if dice.chance(1) {
            let mut data = b"Adobe\0\x64\0\0\0\0".to_vec();
            let transform = dice.below(3) as u8;
            data.push(if count == 4 && transform == 1 {
                0
            } else {
                transform
            });
            segment(out, ADOBE, &data);
        }
        let refining = scan.approximation.0 > 0;
        let components: Vec<(u8, u8)> = scan
            .components
            .iter()
            .map(|position| {
                let ac = if refining { 2 } else { 0 } + dice.below(2) as u8;
                (shape.ids[*position], (dice.below(4) as u8) << 4 | ac)
            })
            .collect();
        scan_header(out, &components, scan.band, scan.approximation);
        let blocks = shape.blocks * scan.components.len() / count + 1;
        let length = if scan.band.0 == 0 {
            if dice.chance(80) {
                blocks / 10 + 1
            } else {
                blocks
            }
        } else if shape.plenty_of_data {
            blocks * shape.bytes_a_block / 2 + 280
        } else {
            dice.below(blocks * shape.bytes_a_block + 2)
        };
        let restart_every = restart_interval * shape.bytes_a_block;
        entropy(dice, out, length.min(40_000), restart_every);
    }
}

fn ac_use_of(table: u8) -> SymbolsFor {
    if table >= 2 {
        SymbolsFor::RefiningAc
    } else {
        SymbolsFor::FirstAc
    }
}

pub(super) fn mutate(dice: &mut Dice, bytes: &mut Vec<u8>) {
    let from = if dice.chance(70) { bytes.len() / 3 } else { 2 };
    for _ in 0..=dice.below(4) {
        if bytes.len() <= from + 1 {
            return;
        }
        let at = from + dice.below(bytes.len() - from);
        match dice.below(7) {
            0 => bytes[at] = dice.byte(),
            1 => bytes[at] ^= 1 << dice.below(8),
            2 => {
                if dice.chance(50) {
                    bytes.truncate(at);
                }
            }
            3 => {
                let marker = dice.one_of(&[
                    0xd0,
                    0xd3,
                    0xd7,
                    0xd9,
                    0xda,
                    0xdb,
                    HUFFMAN_TABLES,
                    RESTART_INTERVAL,
                    ADOBE,
                    COMMENT,
                    1,
                    0xff,
                    0,
                ]);
                bytes.splice(at..at, [0xff, marker]);
            }
            4 => {
                let end = (at + dice.below(9)).min(bytes.len());
                bytes.drain(at..end);
            }
            5 => {
                let end = (at + dice.below(3000)).min(bytes.len());
                let copied = bytes[at..end].to_vec();
                let to = from + dice.below(bytes.len() - from);
                bytes.splice(to..to, copied);
            }
            _ => {
                let end = (at + dice.below(400)).min(bytes.len());
                for byte in &mut bytes[at..end] {
                    *byte = dice.byte() & 0xfe;
                }
            }
        }
    }
}

pub(super) fn densely_refined(seed: u64) -> Vec<u8> {
    let dice = &mut Dice::seeded(seed);
    let count = if dice.chance(70) { 1 } else { 3 };
    let (width, height) = (1 + dice.below(90), 1 + dice.below(90));
    let subsampled = count == 3 && dice.chance(50);
    let mut out = START_OF_IMAGE.to_vec();
    any_quantisation_table(dice, 0, &mut out);
    let entries: Vec<FrameEntry> = (0..count)
        .map(|position| FrameEntry {
            id: position as u8 + 1,
            sampling: if position == 0 && subsampled {
                (2, 2)
            } else {
                (1, 1)
            },
            quantisation_table: 0,
        })
        .collect();
    frame_header(&mut out, PROGRESSIVE_FRAME, (width, height), &entries);
    any_table(dice, 0, SymbolsFor::Dc, &mut out);
    let blocks = (width.div_ceil(8) + 1) * (height.div_ceil(8) + 1);
    let every: Vec<(u8, u8)> = entries.iter().map(|entry| (entry.id, 0)).collect();
    scan_header(&mut out, &every, (0, 0), (0, 0));
    let length = 1 + dice.below(blocks / 8 + 2);
    entropy(dice, &mut out, length, 0);
    for (position, entry) in entries.iter().enumerate() {
        let low = if dice.chance(25) {
            5 + dice.below(9)
        } else {
            1 + dice.below(3)
        } as u8;
        first_dense_scan(dice, &mut out, entry.id, low);
        let scale = if subsampled && position == 0 { 4 } else { 1 };
        entropy(dice, &mut out, blocks * 90 * scale, 0);
        for bit in (0..low).rev() {
            refining_dense_scan_header(dice, &mut out, entry.id, bit);
            let at = out.len();
            entropy(dice, &mut out, blocks * 14, 0);
            if dice.chance(50) {
                for byte in &mut out[at..] {
                    if *byte != 0xff && dice.0 >> (*byte & 31) & 3 != 0 {
                        *byte &= 0x1f;
                    }
                }
            }
        }
    }
    out.extend(END_OF_IMAGE);
    out
}

fn first_dense_scan(dice: &mut Dice, out: &mut Vec<u8>, id: u8, low: u8) {
    let mut symbols: Vec<u8> = vec![1, 2, 3];
    for _ in 0..dice.below(6) {
        symbols.push(1 + dice.below(15) as u8);
    }
    for (symbol, percent) in [(0x11, 50), (0, 30), (0x0f, 20)] {
        if dice.chance(percent) {
            symbols.push(symbol);
        }
    }
    symbols.sort_unstable();
    symbols.dedup();
    nearly_full_table(dice, AC_CLASS << 4, &symbols, out);
    let last = 63
        - if dice.chance(30) {
            dice.below(40) as u8
        } else {
            0
        };
    scan_header(out, &[(id, 0)], (1, last), (0, low));
}

fn refining_dense_scan_header(dice: &mut Dice, out: &mut Vec<u8>, id: u8, bit: u8) {
    let choices = [
        0x01, 0x00, 0x10, 0x20, 0x30, 0x50, 0xe0, 0xf0, 0x11, 0x21, 0xf1, 0x71,
    ];
    let mut symbols: Vec<u8> = choices.into_iter().filter(|_| dice.chance(45)).collect();
    if symbols.len() < 2 {
        symbols = vec![0, 1];
    }
    let first = dice.below(symbols.len());
    symbols.swap(0, first);
    let head = AC_CLASS << 4 | 1;
    if dice.chance(40) && !dice.chance(80) {
        let mut counts = [0; 16];
        counts[3] = 1;
        counts[15] = symbols.len() as u8 - 1;
        huffman_table(out, head, counts, &symbols);
    } else {
        nearly_full_table(dice, head, &symbols, out);
    }
    let last = if dice.chance(80) {
        63
    } else {
        1 + dice.below(63) as u8
    };
    scan_header(out, &[(id, 0x01)], (1, last), (bit + 1, bit));
}

pub(super) fn near_the_clamps(seed: u64) -> Vec<u8> {
    let dice = &mut Dice::seeded(seed);
    let luma = dice.one_of(&PAIRED_SAMPLINGS);
    let mut samplings = [luma, (1, 1), (1, 1)];
    if dice.chance(15) {
        for chroma in samplings.iter_mut().skip(1) {
            *chroma = (1 + dice.below(luma.0), 1 + dice.below(luma.1));
        }
    }
    let progressive = dice.chance(40);
    let (width, height) = (1 + dice.below(150), 1 + dice.below(110));
    let (across, down) = (width.div_ceil(8 * luma.0), height.div_ceil(8 * luma.1));
    let mut out = START_OF_IMAGE.to_vec();
    let mut quantisation = vec![0, 8];
    quantisation.extend([if dice.chance(50) { 8 } else { 3 }; 63]);
    segment(&mut out, QUANTISATION_TABLES, &quantisation);
    let entries: Vec<FrameEntry> = samplings
        .iter()
        .zip(1..)
        .map(|(sampling, id)| FrameEntry {
            id,
            sampling: *sampling,
            quantisation_table: 0,
        })
        .collect();
    let frame = if progressive {
        PROGRESSIVE_FRAME
    } else {
        BASELINE_FRAME
    };
    frame_header(&mut out, frame, (width, height), &entries);
    let mut dc_counts = [0; 16];
    dc_counts[3] = 12;
    huffman_table(
        &mut out,
        DC_CLASS << 4,
        dc_counts,
        &(0..12).collect::<Vec<_>>(),
    );
    let mut ac_counts = [0; 16];
    ac_counts[0] = 1;
    ac_counts[2] = 2;
    huffman_table(&mut out, AC_CLASS << 4, ac_counts, &[0, 1, 0x22]);
    let chroma = drifting_chroma(dice, across * down);
    let data = units_near_the_clamps(dice, &chroma, across, &samplings, progressive);
    let last = if progressive { 0 } else { 63 };
    scan_header(&mut out, &[(1, 0), (2, 0), (3, 0)], (0, last), (0, 0));
    out.extend(data);
    out.extend(END_OF_IMAGE);
    out
}

fn drifting_chroma(dice: &mut Dice, units: usize) -> Vec<(i32, i32)> {
    let jump = dice.one_of(&[2, 10, 40, 100]);
    let step = dice.one_of(&[1, 3, 12, 60]);
    let (mut blue, mut red) = (128_i32, 128_i32);
    (0..units)
        .map(|_| {
            if dice.chance(jump) {
                blue = dice.below(256) as i32;
                red = dice.below(256) as i32;
            } else {
                blue += dice.below(2 * step + 1) as i32 - step as i32;
                red += dice.below(2 * step + 1) as i32 - step as i32;
            }
            blue = blue.clamp(0, 255);
            red = red.clamp(0, 255);
            (blue, red)
        })
        .collect()
}

fn units_near_the_clamps(
    dice: &mut Dice,
    chroma: &[(i32, i32)],
    across: usize,
    samplings: &[(usize, usize); 3],
    progressive: bool,
) -> Vec<u8> {
    let down = chroma.len() / across;
    let mut bits = BitWriter::default();
    let mut predictions = [0_i32; 3];
    let textured = dice.chance(35);
    for unit_row in 0..down {
        for unit_column in 0..across {
            for (position, sampling) in samplings.iter().enumerate() {
                for _ in 0..sampling.0 * sampling.1 {
                    let mut beside = |at: usize, end: usize| {
                        (at as i32 + dice.below(3) as i32 - 1).clamp(0, end as i32 - 1) as usize
                    };
                    let near_column = beside(unit_column, across);
                    let near_row = beside(unit_row, down);
                    let near = chroma[near_row * across + near_column];
                    let own = chroma[unit_row * across + unit_column];
                    let level = match position {
                        1 => own.0,
                        2 => own.1,
                        _ => luma_at_a_clamp(dice, near),
                    }
                    .clamp(0, 255);
                    let value = level - 128;
                    let difference = value - predictions[position];
                    predictions[position] = value;
                    let size = size_of_magnitude(difference);
                    bits.put(size, 4);
                    if size > 0 {
                        bits.put_magnitude(difference, size);
                    }
                    if progressive {
                        continue;
                    }
                    if textured {
                        for _ in 0..dice.below(4) {
                            if dice.below(2) == 0 {
                                bits.put(0b100, 3);
                                bits.put(dice.below(2) as u32, 1);
                            } else {
                                bits.put(0b101, 3);
                                bits.put(dice.below(4) as u32, 2);
                            }
                        }
                    }
                    bits.put(0, 1);
                }
            }
        }
    }
    bits.finish()
}

fn luma_at_a_clamp(dice: &mut Dice, (blue, red): (i32, i32)) -> i32 {
    let offsets = [
        1.402 * f64::from(red - 128),
        1.772 * f64::from(blue - 128),
        -0.344 * f64::from(blue - 128) - 0.714 * f64::from(red - 128),
    ];
    let error = dice.below(5) as i32 - 2;
    if dice.chance(50) {
        255 - offsets.iter().copied().fold(0.0, f64::max).round() as i32 + error
    } else {
        -offsets.iter().copied().fold(0.0, f64::min).round() as i32 + error
    }
}
