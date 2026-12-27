const END_OF_STREAM: &[u8; 4] = b"bvx$";
const STORED: &[u8; 4] = b"bvx-";
const PLAIN_WEIGHTS: &[u8; 4] = b"bvx1";
const PACKED_WEIGHTS: &[u8; 4] = b"bvx2";
const LZVN: &[u8; 4] = b"bvxn";
const PACKED_HEADER_BYTES: usize = 32;
const LITERALS_IN_A_BLOCK: usize = 40_000;
const MATCHES_IN_A_BLOCK: usize = 10_000;
const LITERAL_STREAMS: usize = 4;
const LITERAL_STATES: u32 = 1024;
const LENGTH_STATES: u32 = 64;
const DISTANCE_STATES: u32 = 256;
const BYTES_BEFORE_THE_MATCHES: usize = 8;
const LONGEST_LITERAL_RUN: usize = 315;
const LONGEST_MATCH: usize = 2359;
pub const FARTHEST_LZFSE_DISTANCE: usize = 262_139;
pub const FARTHEST_LZVN_DISTANCE: usize = 65_535;
const SHORTEST_MATCH: usize = 4;
const HASH_BITS: u32 = 16;
const LITERAL_RUN_BASES: [usize; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const LITERAL_RUN_EXTRA_BITS: [u32; 20] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const MATCH_BASES: [usize; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const MATCH_EXTRA_BITS: [u32; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const DISTANCE_SYMBOLS: usize = 64;
const LZVN_END: [u8; 8] = [0x06, 0, 0, 0, 0, 0, 0, 0];
const LZVN_LONGEST_RUN: usize = 271;
const LZVN_LONGEST_SHORT_RUN: usize = 15;
const LZVN_NEAR_DISTANCE: usize = 0x600;
const LZVN_MEDIUM_DISTANCE: usize = 0x4000;
const LZVN_MEDIUM_MATCH: usize = 34;
const LZVN_MOST_MATCHED_AFTER: [usize; 4] = [10, 8, 6, 4];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    Stored,
    PlainWeights,
    PackedWeights,
    Lzvn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command {
    pub literals: usize,
    pub matched: usize,
    pub distance: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchBlock {
    pub raw_bytes: usize,
    pub literals: Vec<u8>,
    pub commands: Vec<Command>,
}

#[must_use]
pub fn lzfse_stream(contents: &[u8], kinds: &[BlockKind], block_bytes: usize) -> Vec<u8> {
    let mut stream = Vec::new();
    let mut at = 0usize;
    for kind in kinds.iter().cycle() {
        if at >= contents.len() {
            break;
        }
        let end = at.saturating_add(block_bytes.max(1)).min(contents.len());
        let block = contents.get(at..end).unwrap_or_default();
        match kind {
            BlockKind::Stored => stream.extend(stored_block(block)),
            BlockKind::Lzvn => {
                stream.extend(lzvn_block(block.len(), &lzvn_opcodes(contents, at, end)));
            }
            BlockKind::PlainWeights => {
                for block in match_blocks(contents, at, end) {
                    stream.extend(block.with_plain_weights());
                }
            }
            BlockKind::PackedWeights => {
                for block in match_blocks(contents, at, end) {
                    stream.extend(block.with_packed_weights());
                }
            }
        }
        at = end;
    }
    stream.extend_from_slice(END_OF_STREAM);
    stream
}

#[must_use]
pub fn stored_block(contents: &[u8]) -> Vec<u8> {
    let mut block = STORED.to_vec();
    block.extend(four_bytes(contents.len()));
    block.extend_from_slice(contents);
    block
}

#[must_use]
pub fn lzvn_block(raw_bytes: usize, opcodes: &[u8]) -> Vec<u8> {
    let mut block = LZVN.to_vec();
    block.extend(four_bytes(raw_bytes));
    block.extend(four_bytes(opcodes.len()));
    block.extend_from_slice(opcodes);
    block
}

#[must_use]
pub fn bare_lzvn(contents: &[u8]) -> Vec<u8> {
    lzvn_opcodes(contents, 0, contents.len())
}

fn four_bytes(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes()
}

fn two_bytes(value: u32) -> [u8; 2] {
    let [low, high, ..] = value.to_le_bytes();
    [low, high]
}

fn matched_bytes(contents: &[u8], from: usize, at: usize, end: usize) -> usize {
    let later = contents.get(at..end).unwrap_or_default();
    let earlier = contents.get(from..).unwrap_or_default();
    later
        .iter()
        .zip(earlier)
        .take_while(|(one, other)| one == other)
        .count()
}

fn hash_at(contents: &[u8], at: usize) -> Option<usize> {
    let four = contents.get(at..)?.first_chunk::<SHORTEST_MATCH>()?;
    let mixed = u32::from_le_bytes(*four).wrapping_mul(0x9e37_79b1);
    usize::try_from(mixed.wrapping_shr(32u32.wrapping_sub(HASH_BITS))).ok()
}

fn commands_for(contents: &[u8], start: usize, end: usize, farthest: usize) -> Vec<Command> {
    let mut last_seen: Vec<Option<usize>> = vec![None; 1usize.wrapping_shl(HASH_BITS)];
    let mut commands = Vec::new();
    let mut literals_from = start;
    let mut covered = start;
    for at in 0..end {
        let seen = hash_at(contents, at)
            .and_then(|hash| last_seen.get_mut(hash))
            .and_then(|slot| slot.replace(at));
        if at < covered {
            continue;
        }
        let Some(from) = seen.filter(|from| at.saturating_sub(*from) <= farthest) else {
            continue;
        };
        let matched = matched_bytes(contents, from, at, end);
        if matched < SHORTEST_MATCH {
            continue;
        }
        commands.push(Command {
            literals: at.saturating_sub(literals_from),
            matched,
            distance: at.saturating_sub(from),
        });
        covered = at.saturating_add(matched);
        literals_from = covered;
    }
    if literals_from < end {
        commands.push(Command {
            literals: end.saturating_sub(literals_from),
            matched: 0,
            distance: 1,
        });
    }
    commands
}

fn within_the_longest_lengths(commands: &[Command]) -> Vec<Command> {
    let mut split = Vec::new();
    for command in commands {
        let mut left = *command;
        while left.literals > LONGEST_LITERAL_RUN {
            split.push(Command {
                literals: LONGEST_LITERAL_RUN,
                matched: 0,
                distance: 1,
            });
            left.literals = left.literals.saturating_sub(LONGEST_LITERAL_RUN);
        }
        while left.matched > LONGEST_MATCH {
            split.push(Command {
                matched: LONGEST_MATCH,
                ..left
            });
            left.literals = 0;
            left.matched = left.matched.saturating_sub(LONGEST_MATCH);
        }
        split.push(left);
    }
    split
}

fn match_blocks(contents: &[u8], start: usize, end: usize) -> Vec<MatchBlock> {
    let commands =
        within_the_longest_lengths(&commands_for(contents, start, end, FARTHEST_LZFSE_DISTANCE));
    let mut blocks = Vec::new();
    let mut block = MatchBlock::empty();
    let mut at = start;
    for command in commands {
        if block.commands.len() >= MATCHES_IN_A_BLOCK
            || block.literals.len().saturating_add(command.literals) > LITERALS_IN_A_BLOCK
        {
            blocks.push(std::mem::replace(&mut block, MatchBlock::empty()));
        }
        let literals_end = at.saturating_add(command.literals);
        block
            .literals
            .extend_from_slice(contents.get(at..literals_end).unwrap_or_default());
        block.commands.push(command);
        at = literals_end.saturating_add(command.matched);
        block.raw_bytes = block
            .raw_bytes
            .saturating_add(command.literals)
            .saturating_add(command.matched);
    }
    blocks.push(block);
    blocks
}

impl MatchBlock {
    const fn empty() -> Self {
        Self {
            raw_bytes: 0,
            literals: Vec::new(),
            commands: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_plain_weights(&self) -> Vec<u8> {
        let coded = CodedBlock::of(self);
        let mut block = PLAIN_WEIGHTS.to_vec();
        for value in [
            self.raw_bytes,
            coded.literals.len().saturating_add(coded.matches.len()),
            coded.literal_count,
            self.commands.len(),
            coded.literals.len(),
            coded.matches.len(),
        ] {
            block.extend(four_bytes(value));
        }
        block.extend(
            0i32.saturating_sub_unsigned(coded.literal_unused_bits)
                .to_le_bytes(),
        );
        for state in coded.literal_states {
            block.extend(two_bytes(state));
        }
        block.extend(
            0i32.saturating_sub_unsigned(coded.match_unused_bits)
                .to_le_bytes(),
        );
        for state in coded.match_states {
            block.extend(two_bytes(state));
        }
        for weight in &coded.weights {
            block.extend(two_bytes(*weight));
        }
        block.extend([0, 0]);
        block.extend(coded.literals);
        block.extend(coded.matches);
        block
    }

    #[must_use]
    pub fn with_packed_weights(&self) -> Vec<u8> {
        let coded = CodedBlock::of(self);
        let mut weights = BitWriter::default();
        for weight in &coded.weights {
            let (code, bits) = packed_weight(*weight);
            weights.put(code, bits);
        }
        let (weights, _) = weights.finished();
        let [first, second, third, fourth] = coded.literal_states;
        let [literal_run, matched, distance] = coded.match_states;
        let header_bytes = PACKED_HEADER_BYTES.saturating_add(weights.len());
        let words = [
            packed_fields(&[
                (coded.literal_count, 20),
                (coded.literals.len(), 20),
                (self.commands.len(), 20),
                (kept_bits(coded.literal_unused_bits), 3),
            ]),
            packed_fields(&[
                (as_size(first), 10),
                (as_size(second), 10),
                (as_size(third), 10),
                (as_size(fourth), 10),
                (coded.matches.len(), 20),
                (kept_bits(coded.match_unused_bits), 3),
            ]),
            packed_fields(&[
                (header_bytes, 32),
                (as_size(literal_run), 10),
                (as_size(matched), 10),
                (as_size(distance), 10),
            ]),
        ];
        let mut block = PACKED_WEIGHTS.to_vec();
        block.extend(four_bytes(self.raw_bytes));
        for word in words {
            block.extend(word.to_le_bytes());
        }
        block.extend(weights);
        block.extend(coded.literals);
        block.extend(coded.matches);
        block
    }
}

fn as_size(value: u32) -> usize {
    usize::try_from(value).unwrap_or(0)
}

fn kept_bits(unused: u32) -> usize {
    as_size(7u32.saturating_sub(unused))
}

fn packed_fields(fields: &[(usize, u32)]) -> u64 {
    let mut word = 0u64;
    let mut at = 0u32;
    for (value, bits) in fields {
        word |= u64::try_from(*value).unwrap_or(0).wrapping_shl(at);
        at = at.saturating_add(*bits);
    }
    word
}

fn packed_weight(weight: u32) -> (u64, u32) {
    let (marker, base, marker_bits, bits) = match weight {
        0..2 => (0b0, 0, 1, 2),
        2..4 => (0b01, 2, 2, 3),
        4..8 => (0b011, 4, 3, 5),
        8..24 => (0b0111, 8, 4, 8),
        _ => (0b1111, 24, 4, 14),
    };
    let above: u64 = u64::from(weight.saturating_sub(base)).wrapping_shl(marker_bits);
    (above | marker, bits)
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    held: u64,
    held_bits: u32,
}

impl BitWriter {
    fn put(&mut self, value: u64, bits: u32) {
        let mask = 1u64.wrapping_shl(bits).wrapping_sub(1);
        self.held |= (value & mask).wrapping_shl(self.held_bits);
        self.held_bits = self.held_bits.saturating_add(bits);
        while self.held_bits >= 8 {
            self.bytes.push(self.held.to_le_bytes()[0]);
            self.held = self.held.wrapping_shr(8);
            self.held_bits = self.held_bits.saturating_sub(8);
        }
    }

    fn finished(mut self) -> (Vec<u8>, u32) {
        if self.held_bits == 0 {
            return (self.bytes, 0);
        }
        self.bytes.push(self.held.to_le_bytes()[0]);
        (self.bytes, 8u32.saturating_sub(self.held_bits))
    }
}

struct SymbolCoder {
    states: u32,
    weights: Vec<u32>,
    starts: Vec<u32>,
    state: u32,
}

impl SymbolCoder {
    fn for_symbols(symbols: impl Iterator<Item = usize>, alphabet: usize, states: u32) -> Self {
        let mut counts = vec![0u32; alphabet];
        for symbol in symbols {
            if let Some(count) = counts.get_mut(symbol) {
                *count = count.saturating_add(1);
            }
        }
        let weights = weights_summing_to(states, &counts);
        let starts = weights
            .iter()
            .scan(0u32, |total, weight| {
                let start = *total;
                *total = total.saturating_add(*weight);
                Some(start)
            })
            .collect();
        Self {
            states,
            weights,
            starts,
            state: 0,
        }
    }

    fn put(&mut self, symbol: usize, into: &mut BitWriter) {
        let weight = self.weights.get(symbol).copied().unwrap_or(1).max(1);
        let start = self.starts.get(symbol).copied().unwrap_or(0);
        let mut reduced = self.state.saturating_add(self.states);
        let mut bits = 0u32;
        while reduced >= weight.saturating_mul(2) {
            reduced = reduced.wrapping_shr(1);
            bits = bits.saturating_add(1);
        }
        into.put(u64::from(self.state.saturating_add(self.states)), bits);
        self.state = start.saturating_add(reduced).saturating_sub(weight);
    }
}

fn weights_summing_to(states: u32, counts: &[u32]) -> Vec<u32> {
    let total: u32 = counts.iter().copied().fold(0, u32::saturating_add);
    let mut weights: Vec<u32> = counts
        .iter()
        .map(|count| {
            let share = u64::from(*count)
                .saturating_mul(u64::from(states))
                .checked_div(u64::from(total))
                .unwrap_or(0);
            u32::try_from(share).unwrap_or(0).max((*count).min(1))
        })
        .collect();
    loop {
        let sum = weights.iter().copied().fold(0, u32::saturating_add);
        let Some(largest) = weights.iter_mut().max_by_key(|weight| **weight) else {
            return weights;
        };
        if sum <= states {
            *largest = largest.saturating_add(states.saturating_sub(sum));
            return weights;
        }
        *largest = largest.saturating_sub(sum.saturating_sub(states).min(largest.div_ceil(4)));
    }
}

fn symbol_and_extra(value: usize, bases: &[usize]) -> (usize, u64) {
    let symbol = bases.iter().rposition(|base| *base <= value).unwrap_or(0);
    let extra = value.saturating_sub(bases.get(symbol).copied().unwrap_or(0));
    (symbol, u64::try_from(extra).unwrap_or(0))
}

fn distance_extra_bits(symbol: usize) -> u32 {
    u32::try_from(symbol.wrapping_shr(2)).unwrap_or(0)
}

fn distance_bases() -> [usize; DISTANCE_SYMBOLS] {
    let mut bases = [0usize; DISTANCE_SYMBOLS];
    let mut next = 0usize;
    for (symbol, base) in bases.iter_mut().enumerate() {
        *base = next;
        next = next.saturating_add(1usize.wrapping_shl(distance_extra_bits(symbol)));
    }
    bases
}

struct CodedBlock {
    literal_count: usize,
    literals: Vec<u8>,
    literal_unused_bits: u32,
    literal_states: [u32; LITERAL_STREAMS],
    matches: Vec<u8>,
    match_unused_bits: u32,
    match_states: [u32; 3],
    weights: Vec<u32>,
}

impl CodedBlock {
    fn of(block: &MatchBlock) -> Self {
        let mut literals = block.literals.clone();
        literals.resize(literals.len().next_multiple_of(LITERAL_STREAMS), 0);
        let mut literal_coder = SymbolCoder::for_symbols(
            literals.iter().map(|literal| usize::from(*literal)),
            256,
            LITERAL_STATES,
        );
        let mut literal_states = [0u32; LITERAL_STREAMS];
        let mut literal_bits = BitWriter::default();
        for (at, literal) in literals.iter().enumerate().rev() {
            let stream = at.checked_rem(LITERAL_STREAMS).unwrap_or(0);
            if let Some(state) = literal_states.get_mut(stream) {
                literal_coder.state = *state;
                literal_coder.put(usize::from(*literal), &mut literal_bits);
                *state = literal_coder.state;
            }
        }
        let coded_distances = with_repeats_as_zero(&block.commands);
        let distance_bases = distance_bases();
        let mut literal_runs = SymbolCoder::for_symbols(
            block
                .commands
                .iter()
                .map(|command| symbol_and_extra(command.literals, &LITERAL_RUN_BASES).0),
            LITERAL_RUN_BASES.len(),
            LENGTH_STATES,
        );
        let mut matched = SymbolCoder::for_symbols(
            block
                .commands
                .iter()
                .map(|command| symbol_and_extra(command.matched, &MATCH_BASES).0),
            MATCH_BASES.len(),
            LENGTH_STATES,
        );
        let mut distances = SymbolCoder::for_symbols(
            coded_distances
                .iter()
                .map(|distance| symbol_and_extra(*distance, &distance_bases).0),
            DISTANCE_SYMBOLS,
            DISTANCE_STATES,
        );
        let mut match_bits = BitWriter {
            bytes: vec![0; BYTES_BEFORE_THE_MATCHES],
            ..BitWriter::default()
        };
        for (command, distance) in block.commands.iter().zip(&coded_distances).rev() {
            let (symbol, extra) = symbol_and_extra(*distance, &distance_bases);
            match_bits.put(extra, distance_extra_bits(symbol));
            distances.put(symbol, &mut match_bits);
            let (symbol, extra) = symbol_and_extra(command.matched, &MATCH_BASES);
            match_bits.put(extra, MATCH_EXTRA_BITS.get(symbol).copied().unwrap_or(0));
            matched.put(symbol, &mut match_bits);
            let (symbol, extra) = symbol_and_extra(command.literals, &LITERAL_RUN_BASES);
            match_bits.put(
                extra,
                LITERAL_RUN_EXTRA_BITS.get(symbol).copied().unwrap_or(0),
            );
            literal_runs.put(symbol, &mut match_bits);
        }
        let match_states = [literal_runs.state, matched.state, distances.state];
        let (literal_bytes, literal_unused_bits) = literal_bits.finished();
        let (match_bytes, match_unused_bits) = match_bits.finished();
        Self {
            literal_count: literals.len(),
            literals: literal_bytes,
            literal_unused_bits,
            literal_states,
            matches: match_bytes,
            match_unused_bits,
            match_states,
            weights: [
                literal_runs.weights,
                matched.weights,
                distances.weights,
                literal_coder.weights,
            ]
            .concat(),
        }
    }
}

fn with_repeats_as_zero(commands: &[Command]) -> Vec<usize> {
    let mut previous = 0usize;
    commands
        .iter()
        .map(|command| {
            if command.distance == previous {
                return 0;
            }
            previous = command.distance;
            previous
        })
        .collect()
}

fn lzvn_opcodes(contents: &[u8], start: usize, end: usize) -> Vec<u8> {
    let mut opcodes = Vec::new();
    let mut at = start;
    let mut previous = 0usize;
    for command in commands_for(contents, start, end, FARTHEST_LZVN_DISTANCE) {
        let literals_end = at.saturating_add(command.literals);
        let literals = contents.get(at..literals_end).unwrap_or_default();
        at = literals_end.saturating_add(command.matched);
        if command.matched == 0 {
            put_lzvn_literals(literals, &mut opcodes);
            continue;
        }
        let with_the_match = literals.len() % 4;
        let (alone, beside) = literals.split_at(literals.len().saturating_sub(with_the_match));
        put_lzvn_literals(alone, &mut opcodes);
        put_lzvn_match(beside, command, previous, &mut opcodes);
        previous = command.distance;
    }
    opcodes.extend(LZVN_END);
    opcodes
}

fn low_byte(value: usize) -> u8 {
    value.to_le_bytes()[0]
}

fn put_lzvn_literals(literals: &[u8], opcodes: &mut Vec<u8>) {
    for run in literals.chunks(LZVN_LONGEST_RUN) {
        put_lzvn_length(0xe0, run.len(), opcodes);
        opcodes.extend_from_slice(run);
    }
}

fn put_lzvn_length(family: u8, length: usize, opcodes: &mut Vec<u8>) {
    if length > LZVN_LONGEST_SHORT_RUN {
        let beyond = length.saturating_sub(LZVN_LONGEST_SHORT_RUN);
        opcodes.extend([family, low_byte(beyond.saturating_sub(1))]);
    } else {
        opcodes.push(family | low_byte(length));
    }
}

fn put_lzvn_match(literals: &[u8], command: Command, previous: usize, opcodes: &mut Vec<u8>) {
    let distance = command.distance;
    let repeated = distance == previous;
    let mut left = command.matched;
    if !repeated || !literals.is_empty() {
        let medium = !repeated
            && left
                > LZVN_MOST_MATCHED_AFTER
                    .get(literals.len())
                    .copied()
                    .unwrap_or(0)
            && distance < LZVN_MEDIUM_DISTANCE;
        let most = if medium {
            LZVN_MEDIUM_MATCH
        } else {
            LZVN_MOST_MATCHED_AFTER
                .get(literals.len())
                .copied()
                .unwrap_or(0)
        };
        let matched = left.min(most);
        left = left.saturating_sub(matched);
        let beyond_three = matched.saturating_sub(3);
        if medium {
            opcodes.push(
                0xa0 | low_byte(literals.len()).wrapping_shl(3) | low_byte(beyond_three >> 2),
            );
            let word = distance.wrapping_shl(2) | (beyond_three & 3);
            opcodes.extend(two_bytes(u32::try_from(word).unwrap_or(0)));
        } else {
            let lengths =
                low_byte(literals.len()).wrapping_shl(6) | low_byte(beyond_three).wrapping_shl(3);
            if repeated {
                opcodes.push(lengths | 6);
            } else if distance < LZVN_NEAR_DISTANCE {
                opcodes.extend([lengths | low_byte(distance >> 8), low_byte(distance)]);
            } else {
                opcodes.push(lengths | 7);
                opcodes.extend(two_bytes(u32::try_from(distance).unwrap_or(0)));
            }
        }
        opcodes.extend_from_slice(literals);
    }
    while left > 0 {
        let matched = left.min(LZVN_LONGEST_RUN);
        put_lzvn_length(0xf0, matched, opcodes);
        left = left.saturating_sub(matched);
    }
}
