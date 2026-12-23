use std::collections::BTreeMap;

pub const STORED: &str = "-lh0-";
pub const FILE_NAME: u8 = 0x01;
pub const FOLDER: u8 = 0x02;
pub const LARGE_SIZES: u8 = 0x42;
pub const COMMON: u8 = 0x00;
const LEVEL_AT: usize = 20;

#[derive(Clone)]
pub struct Entry {
    method: String,
    level: u8,
    name: Vec<u8>,
    made_on: u8,
    size: u64,
    crc: u16,
    packed: Vec<u8>,
    packed_size: Option<u64>,
    beside_the_name: Vec<u8>,
    extensions: Vec<(u8, Vec<u8>)>,
    header_checked: bool,
}

impl Entry {
    #[must_use]
    pub fn packed_as(name: &str, method: &str, contents: &[u8], packed: Vec<u8>) -> Self {
        Self {
            method: method.to_owned(),
            level: 0,
            name: name.as_bytes().to_vec(),
            made_on: b'M',
            size: long(contents.len()),
            crc: crc16(contents),
            packed,
            packed_size: None,
            beside_the_name: Vec::new(),
            extensions: Vec::new(),
            header_checked: false,
        }
    }

    #[must_use]
    pub fn stored(name: &str, contents: &[u8]) -> Self {
        Self::packed_as(name, STORED, contents, contents.to_vec())
    }

    #[must_use]
    pub fn compressed(name: &str, method: &str, contents: &[u8]) -> Self {
        Self::packed_as(name, method, contents, compressed(method, contents))
    }

    #[must_use]
    pub fn by_lhark(name: &str, contents: &[u8]) -> Self {
        let packed = blocks(&BlockForm::OF_LHARK, contents);
        let mut entry = Self::packed_as(name, "-lh7-", contents, packed).at_level(1);
        entry.made_on = b' ';
        entry
    }

    #[must_use]
    pub fn directory(name: &str) -> Self {
        Self::packed_as(name, "-lhd-", b"", Vec::new())
    }

    #[must_use]
    pub fn at_level(mut self, level: u8) -> Self {
        self.level = level;
        self
    }

    #[must_use]
    pub fn made_on(mut self, system: u8) -> Self {
        self.made_on = system;
        self
    }

    #[must_use]
    pub fn extended_by(mut self, kind: u8, contents: &[u8]) -> Self {
        self.extensions.push((kind, contents.to_vec()));
        self
    }

    #[must_use]
    pub fn with_a_checked_header(mut self) -> Self {
        self.header_checked = true;
        self
    }

    #[must_use]
    pub fn with_bytes_beside_the_name(mut self, bytes: &[u8]) -> Self {
        self.beside_the_name = bytes.to_vec();
        self
    }

    #[must_use]
    pub fn declaring(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    #[must_use]
    pub fn declaring_packed(mut self, size: u64) -> Self {
        self.packed_size = Some(size);
        self
    }

    #[must_use]
    pub fn with_a_wrong_check(mut self) -> Self {
        self.crc ^= 1;
        self
    }

    #[must_use]
    pub fn without_its_last_packed_byte(mut self) -> Self {
        self.packed.pop();
        self
    }

    #[must_use]
    pub fn packed_size(&self) -> usize {
        self.packed.len()
    }

    #[must_use]
    pub fn header_length(&self) -> usize {
        self.header().len()
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [self.header(), self.packed.clone()].concat()
    }

    fn header(&self) -> Vec<u8> {
        let packed_size = self.packed_size.unwrap_or(long(self.packed.len()));
        let mut fixed = self.method.as_bytes().to_vec();
        let extensions = self.chain();
        let counted = if self.level == 1 {
            packed_size + long(extensions[2..].len())
        } else {
            packed_size
        };
        fixed.extend_from_slice(&u32::try_from(counted).unwrap_or(u32::MAX).to_le_bytes());
        fixed.extend_from_slice(&u32::try_from(self.size).unwrap_or(u32::MAX).to_le_bytes());
        fixed.extend_from_slice(&[0x21, 0x43, 0x65, 0x07, 0x20, self.level]);
        assert_eq!(fixed.len() + 1, LEVEL_AT);
        let crc = self.crc.to_le_bytes();
        match self.level {
            0 | 1 => {
                fixed.push(u8::try_from(self.name.len()).unwrap());
                fixed.extend_from_slice(&self.name);
                fixed.extend_from_slice(&crc);
                fixed.push(self.made_on);
                fixed.extend_from_slice(&self.beside_the_name);
                let first = if self.level == 1 { 2 } else { 0 };
                fixed.extend_from_slice(&extensions[..first]);
                let sum = fixed.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
                let mut header = vec![u8::try_from(fixed.len()).unwrap(), sum];
                header.extend_from_slice(&fixed);
                if self.level == 1 {
                    let check_at = header.len() + 1;
                    header.extend_from_slice(&extensions[first..]);
                    return self.check_put_in(header, check_at);
                }
                header
            }
            2 => {
                let mut whole = 2 + fixed.len() + 3 + extensions.len();
                let pad = usize::from(whole.is_multiple_of(256));
                whole += pad;
                let mut header = u16::try_from(whole).unwrap().to_le_bytes().to_vec();
                header.extend_from_slice(&fixed);
                header.extend_from_slice(&crc);
                header.push(self.made_on);
                header.extend_from_slice(&extensions);
                header.resize(whole, 0);
                self.check_put_in(header, 27)
            }
            _ => {
                let whole = 2 + fixed.len() + 3 + 4 + extensions.len();
                let mut header = vec![4, 0];
                header.extend_from_slice(&fixed);
                header.extend_from_slice(&crc);
                header.push(self.made_on);
                header.extend_from_slice(&u32::try_from(whole).unwrap().to_le_bytes());
                header.extend_from_slice(&extensions);
                self.check_put_in(header, 33)
            }
        }
    }

    fn chain(&self) -> Vec<u8> {
        let size = |contents: Option<&(u8, Vec<u8>)>| {
            let width = if self.level == 3 { 4 } else { 2 };
            let size = contents.map_or(0, |(_, contents)| 1 + contents.len() + width);
            u32::try_from(size).unwrap().to_le_bytes()[..width].to_vec()
        };
        let mut all = Vec::new();
        if self.header_checked {
            all.push((COMMON, vec![0, 0]));
        }
        if self.level >= 2 {
            all.push((FILE_NAME, self.name.clone()));
        }
        all.extend_from_slice(&self.extensions);
        let mut chain = size(all.first());
        for (place, (kind, contents)) in all.iter().enumerate() {
            chain.push(*kind);
            chain.extend_from_slice(contents);
            chain.extend_from_slice(&size(all.get(place + 1)));
        }
        chain
    }

    fn check_put_in(&self, mut header: Vec<u8>, check_at: usize) -> Vec<u8> {
        if self.header_checked {
            let check = crc16(&header).to_le_bytes();
            header[check_at..check_at + 2].copy_from_slice(&check);
        }
        header
    }
}

#[must_use]
pub fn lha_archive(entries: &[Entry]) -> Vec<u8> {
    let mut archive: Vec<u8> = entries.iter().flat_map(Entry::bytes).collect();
    archive.push(0);
    archive
}

fn crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0u16;
    for byte in bytes {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

pub fn reseal(from_a_header: &mut [u8]) {
    let level = from_a_header[LEVEL_AT];
    let base = usize::from(from_a_header[0]) + 2;
    if level < 2 {
        let summed = from_a_header.get(2..base).unwrap_or_default();
        from_a_header[1] = summed.iter().fold(0, |sum, byte| sum.wrapping_add(*byte));
    }
    let (check_at, whole) = match level {
        1 => (base + 1, header_with_extensions(from_a_header, base)),
        2 => (
            27,
            Some(usize::from(u16::from_le_bytes([
                from_a_header[0],
                from_a_header[1],
            ]))),
        ),
        3 => (
            33,
            from_a_header[24..28]
                .first_chunk::<4>()
                .and_then(|size| usize::try_from(u32::from_le_bytes(*size)).ok()),
        ),
        _ => return,
    };
    let is_the_check = from_a_header.get(check_at - 1) == Some(&COMMON);
    if let Some(header) = whole.and_then(|whole| from_a_header.get_mut(..whole))
        && is_the_check
        && let Some(check) = header.get_mut(check_at..check_at + 2)
    {
        check.fill(0);
        let sum = crc16(header).to_le_bytes();
        header[check_at..check_at + 2].copy_from_slice(&sum);
    }
}

fn header_with_extensions(from_a_header: &[u8], base: usize) -> Option<usize> {
    let mut end = base;
    loop {
        let next = from_a_header.get(end.checked_sub(2)?..end)?;
        match usize::from(u16::from_le_bytes([next[0], next[1]])) {
            0 => return Some(end),
            size => end += size,
        }
    }
}

fn compressed(method: &str, contents: &[u8]) -> Vec<u8> {
    match method {
        "-lh0-" | "-lz4-" | "-pm0-" => contents.to_vec(),
        "-lzs-" => lzs(contents),
        "-lz5-" => lz5(contents),
        "-lh1-" => lh1(contents),
        "-lh2-" => lh2(contents),
        "-lh3-" => lh3(contents),
        "-lh4-" | "-lh5-" => blocks(&BlockForm::LH5, contents),
        "-lh6-" | "-lh7-" => blocks(&BlockForm::LH7, contents),
        "-lhx-" => blocks(&BlockForm::LHX, contents),
        "-pm1-" => pm1(contents),
        "-pm2-" => pm2(contents),
        _ => panic!("{method} is not packed here"),
    }
}

#[derive(Default)]
struct Bits(Vec<bool>);

impl Bits {
    fn put(&mut self, value: usize, count: u32) {
        for bit in (0..count).rev() {
            self.0.push(value >> bit & 1 == 1);
        }
    }

    fn put_code(&mut self, (code, length): (usize, u32)) {
        self.put(code, length);
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0
            .chunks(8)
            .map(|bits| {
                bits.iter()
                    .enumerate()
                    .fold(0, |byte, (at, bit)| byte | u8::from(*bit) << (7 - at))
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
enum Command {
    Literal(u8),
    Copy { distance: usize, length: usize },
}

fn commands(text: &[u8], window: usize, longest: usize) -> Vec<Command> {
    const SHORTEST: usize = 3;
    let mut seen: BTreeMap<&[u8], usize> = BTreeMap::new();
    let mut commands = Vec::new();
    let mut at = 0;
    let mut noted = 0;
    while at < text.len() {
        for place in noted..at {
            if let Some(three) = text.get(place..place + SHORTEST) {
                seen.insert(three, place);
            }
        }
        noted = at;
        let earlier = text
            .get(at..at + SHORTEST)
            .and_then(|three| seen.get(three).copied())
            .filter(|earlier| at - earlier <= window);
        let Some(earlier) = earlier else {
            commands.push(Command::Literal(text[at]));
            at += 1;
            continue;
        };
        let length = text[at..]
            .iter()
            .zip(&text[earlier..])
            .take(longest)
            .take_while(|(one, other)| one == other)
            .count();
        commands.push(Command::Copy {
            distance: at - earlier,
            length,
        });
        at += length;
    }
    commands
}

fn nearly_equal_lengths(symbols: usize) -> Vec<u32> {
    let longest = symbols.next_power_of_two().trailing_zeros();
    let shorter = (1 << longest) - symbols;
    (0..symbols)
        .map(|symbol| {
            if symbol < shorter {
                longest - 1
            } else {
                longest
            }
        })
        .collect()
}

fn codes(lengths: &[u32]) -> Vec<(usize, u32)> {
    let mut codes = vec![(0, 0); lengths.len()];
    let mut code = 0;
    for length in 1..=lengths.iter().copied().max().unwrap() {
        code <<= 1;
        for (symbol, _) in lengths
            .iter()
            .enumerate()
            .filter(|(_, other)| **other == length)
        {
            codes[symbol] = (code, length);
            code += 1;
        }
    }
    codes
}

fn bits_in(value: usize) -> u32 {
    value.bit_width()
}

struct BlockForm {
    window: usize,
    commands: usize,
    longest: usize,
    position_count_bits: u32,
    positions: usize,
    of_lhark: bool,
}

impl BlockForm {
    const LH5: Self = Self {
        window: 0x2000,
        commands: 510,
        longest: 256,
        position_count_bits: 4,
        positions: 14,
        of_lhark: false,
    };
    const LH7: Self = Self {
        window: 0x1_0000,
        position_count_bits: 5,
        positions: 17,
        ..Self::LH5
    };
    const LHX: Self = Self {
        window: 0x8_0000,
        position_count_bits: 5,
        positions: 20,
        ..Self::LH5
    };
    const OF_LHARK: Self = Self {
        window: 0x1_0000,
        commands: 289,
        longest: 514,
        position_count_bits: 6,
        positions: 32,
        of_lhark: true,
    };

    fn length_code(&self, length: usize) -> (usize, usize, u32) {
        let over = length - 3;
        match (self.of_lhark, over) {
            (true, 511) => (288, 0, 0),
            (true, 8..) => {
                let bits = bits_in(over) - 3;
                (
                    260 + 4 * whole(bits) + (over >> bits & 3),
                    over & ((1 << bits) - 1),
                    bits,
                )
            }
            _ => (256 + over, 0, 0),
        }
    }

    fn distance_code(&self, distance: usize) -> (usize, usize, u32) {
        let over = distance - 1;
        if self.of_lhark {
            if over < 4 {
                return (over, 0, 0);
            }
            let bits = bits_in(over) - 2;
            return (
                2 + 2 * whole(bits) + (over >> bits & 1),
                over & ((1 << bits) - 1),
                bits,
            );
        }
        if over < 2 {
            return (over, 0, 0);
        }
        let bits = bits_in(over) - 1;
        (1 + whole(bits), over & ((1 << bits) - 1), bits)
    }
}

fn blocks(form: &BlockForm, text: &[u8]) -> Vec<u8> {
    const COMMANDS_IN_A_BLOCK: usize = 9_000;
    const LENGTHS_BEFORE_THE_SKIP: usize = 3;
    let command_lengths = nearly_equal_lengths(form.commands);
    let position_lengths = nearly_equal_lengths(form.positions);
    let command_codes = codes(&command_lengths);
    let position_codes = codes(&position_lengths);
    let mut bits = Bits::default();
    for block in commands(text, form.window, form.longest).chunks(COMMANDS_IN_A_BLOCK) {
        bits.put(block.len(), 16);
        bits.put(12, 5);
        for symbol in 0..12 {
            bits.put(usize::from(symbol >= 10), 3);
            if symbol + 1 == LENGTHS_BEFORE_THE_SKIP {
                bits.put(0, 2);
            }
        }
        bits.put(form.commands, 9);
        for length in &command_lengths {
            bits.put(usize::from(*length == 9), 1);
        }
        bits.put(form.positions, form.position_count_bits);
        for length in &position_lengths {
            bits.put(whole(*length), 3);
        }
        for command in block {
            match *command {
                Command::Literal(byte) => bits.put_code(command_codes[usize::from(byte)]),
                Command::Copy { distance, length } => {
                    let (code, more, count) = form.length_code(length);
                    bits.put_code(command_codes[code]);
                    bits.put(more, count);
                    let (code, more, count) = form.distance_code(distance);
                    bits.put_code(position_codes[code]);
                    bits.put(more, count);
                }
            }
        }
    }
    bits.into_bytes()
}

#[derive(Clone, Copy, PartialEq)]
enum Node {
    Leaf(usize),
    Over(usize),
}

struct Adaptive {
    nodes: Vec<(usize, Node)>,
    counted: usize,
}

impl Adaptive {
    fn of(symbols: usize) -> Self {
        let mut tree = Self {
            nodes: (0..symbols).map(|symbol| (1, Node::Leaf(symbol))).collect(),
            counted: 0,
        };
        tree.join();
        tree
    }

    fn join(&mut self) {
        let leaves = self.nodes.len();
        for pair in 0..leaves - 1 {
            let weight = self.nodes[2 * pair].0 + self.nodes[2 * pair + 1].0;
            let place = self.nodes.partition_point(|(other, _)| *other <= weight);
            self.nodes.insert(place, (weight, Node::Over(2 * pair)));
        }
        self.counted = self.nodes.last().unwrap().0;
    }

    fn above(&self, at: usize) -> Option<usize> {
        self.nodes[at..]
            .iter()
            .position(|(_, node)| *node == Node::Over(at & !1))
            .map(|further| at + further)
    }

    fn leaf(&self, symbol: usize) -> usize {
        self.nodes
            .iter()
            .position(|(_, node)| *node == Node::Leaf(symbol))
            .unwrap()
    }

    fn put(&mut self, symbol: usize, bits: &mut Bits) {
        let mut at = self.leaf(symbol);
        let mut path = Vec::new();
        while let Some(above) = self.above(at) {
            path.push(at & 1 == 1);
            at = above;
        }
        bits.0.extend(path.iter().rev());
        self.count(symbol);
    }

    fn count(&mut self, symbol: usize) {
        if self.counted == 0x8000 {
            self.nodes.retain(|(_, node)| matches!(node, Node::Leaf(_)));
            for (weight, _) in &mut self.nodes {
                *weight = weight.div_ceil(2);
            }
            self.join();
        }
        self.counted += 1;
        let mut at = Some(self.leaf(symbol));
        while let Some(place) = at {
            let Some(_) = self.above(place) else {
                break;
            };
            let weight = self.nodes[place].0;
            let last = place
                + self.nodes[place..self.nodes.len() - 1]
                    .partition_point(|(other, _)| *other == weight)
                - 1;
            let node = self.nodes[place].1;
            self.nodes[place].1 = self.nodes[last].1;
            self.nodes[last].1 = node;
            self.nodes[last].0 += 1;
            at = self.above(last);
        }
    }

    fn learn(&mut self, symbol: usize) {
        let (weight, lightest) = self.nodes[0];
        self.nodes[0].1 = Node::Over(0);
        for (_, node) in &mut self.nodes {
            if let Node::Over(lower) = node {
                *lower += 2;
            }
        }
        self.nodes[0].1 = Node::Over(0);
        self.nodes
            .splice(0..0, [(0, Node::Leaf(symbol)), (weight, lightest)]);
        self.count(symbol);
    }
}

fn runs(lengths: &[(u32, usize)]) -> Vec<u32> {
    lengths
        .iter()
        .flat_map(|(length, symbols)| std::iter::repeat_n(*length, *symbols))
        .collect()
}

fn put_long_length(bits: &mut Bits, length: usize) {
    if length >= 285 - 253 {
        bits.put(length + 253 - 285, 8);
    }
}

const fn command_of(length: usize) -> usize {
    if length >= 285 - 253 {
        285
    } else {
        length + 253
    }
}

fn lh1(text: &[u8]) -> Vec<u8> {
    let high = codes(&runs(&[(3, 1), (4, 3), (5, 8), (6, 12), (7, 24), (8, 16)]));
    let mut tree = Adaptive::of(314);
    let mut bits = Bits::default();
    for command in commands(text, 0x1000, 60) {
        match command {
            Command::Literal(byte) => tree.put(usize::from(byte), &mut bits),
            Command::Copy { distance, length } => {
                tree.put(length + 253, &mut bits);
                bits.put_code(high[(distance - 1) >> 6]);
                bits.put((distance - 1) & 0x3f, 6);
            }
        }
    }
    bits.into_bytes()
}

fn lh2(text: &[u8]) -> Vec<u8> {
    let mut tree = Adaptive::of(286);
    let mut high = Adaptive {
        nodes: vec![(1, Node::Leaf(0))],
        counted: 0,
    };
    let mut known = 1;
    let mut produced = 0;
    let mut bits = Bits::default();
    for command in commands(text, 0x2000, 256) {
        match command {
            Command::Literal(byte) => {
                tree.put(usize::from(byte), &mut bits);
                produced += 1;
            }
            Command::Copy { distance, length } => {
                tree.put(command_of(length), &mut bits);
                put_long_length(&mut bits, length);
                while known < 128 && produced > known << 6 {
                    high.learn(known);
                    known += 1;
                }
                high.put((distance - 1) >> 6, &mut bits);
                bits.put((distance - 1) & 0x3f, 6);
                produced += length;
            }
        }
    }
    bits.into_bytes()
}

fn lh3(text: &[u8]) -> Vec<u8> {
    let command_lengths = nearly_equal_lengths(286);
    let command_codes = codes(&command_lengths);
    let given = [(2, 1), (4, 2), (5, 3), (6, 7), (7, 18), (8, 47), (9, 50)];
    let mut bits = Bits::default();
    for (place, block) in commands(text, 0x2000, 256).chunks(700).enumerate() {
        bits.put(block.len(), 16);
        for length in &command_lengths {
            bits.put(1, 1);
            bits.put(whole(*length) - 1, 4);
        }
        let stated = place % 2 == 1;
        bits.put(usize::from(stated), 1);
        let high = if stated {
            let lengths = nearly_equal_lengths(128);
            for length in &lengths {
                bits.put(whole(*length), 4);
            }
            codes(&lengths)
        } else {
            codes(&runs(&given))
        };
        for command in block {
            match *command {
                Command::Literal(byte) => bits.put_code(command_codes[usize::from(byte)]),
                Command::Copy { distance, length } => {
                    bits.put_code(command_codes[command_of(length)]);
                    put_long_length(&mut bits, length);
                    bits.put_code(high[(distance - 1) >> 6]);
                    bits.put((distance - 1) & 0x3f, 6);
                }
            }
        }
    }
    bits.into_bytes()
}

fn lzs(text: &[u8]) -> Vec<u8> {
    let mut at = 2031;
    let mut bits = Bits::default();
    for command in commands(text, 2_000, 17) {
        match command {
            Command::Literal(byte) => {
                bits.put(1, 1);
                bits.put(usize::from(byte), 8);
                at += 1;
            }
            Command::Copy { distance, length } => {
                bits.put(0, 1);
                bits.put((at - distance) & 0x7ff, 11);
                bits.put(length - 2, 4);
                at += length;
            }
        }
    }
    bits.into_bytes()
}

fn lz5(text: &[u8]) -> Vec<u8> {
    let mut at = 4078;
    let mut packed = Vec::new();
    for eight in commands(text, 4_000, 18).chunks(8) {
        let flags = eight
            .iter()
            .enumerate()
            .filter(|(_, command)| matches!(command, Command::Literal(_)))
            .fold(0u8, |flags, (place, _)| flags | 1 << place);
        packed.push(flags);
        for command in eight {
            match *command {
                Command::Literal(byte) => {
                    packed.push(byte);
                    at += 1;
                }
                Command::Copy { distance, length } => {
                    let place = (at - distance) & 0xfff;
                    packed.push(u8::try_from(place & 0xff).unwrap());
                    packed.push(u8::try_from(place >> 8 << 4 | (length - 3)).unwrap());
                    at += length;
                }
            }
        }
    }
    packed
}

struct Recent(Vec<u8>);

impl Recent {
    fn new() -> Self {
        Self(
            (0x20..=0x7f)
                .chain(0x00..=0x1f)
                .chain(0xa0..=0xdf)
                .chain(0x80..=0x9f)
                .chain(0xe0..=0xff)
                .collect(),
        )
    }

    fn place_of(&mut self, byte: u8) -> usize {
        let place = self.0.iter().position(|other| *other == byte).unwrap();
        self.0.remove(place);
        self.0.insert(0, byte);
        place
    }
}

fn largest_not_over(classes: &[(usize, u32)], value: usize) -> usize {
    classes.partition_point(|(first, _)| *first <= value) - 1
}

fn pm1(text: &[u8]) -> Vec<u8> {
    const CLASSES: [(usize, u32); 6] = [(0, 4), (16, 4), (32, 5), (64, 6), (128, 6), (192, 6)];
    const CLASS_CODES: [(usize, u32); 6] = [(0, 4), (1, 4), (1, 3), (1, 2), (2, 2), (3, 2)];
    let all = commands(text, 0x2000, 244);
    let mut recent = Recent::new();
    let mut bits = Bits::default();
    bits.put(0, 5);
    let mut at = 0;
    let mut place = 0;
    while place < all.len() {
        let literals = all[place..]
            .iter()
            .take(216)
            .take_while(|command| matches!(command, Command::Literal(_)))
            .count();
        bits.put(usize::from(literals > 0), 1);
        if literals > 0 {
            match literals {
                1..4 => bits.put(literals - 1, 2),
                4..11 => bits.put(0b1_1000 | (literals - 4), 5),
                11..25 => bits.put(0b1_1111_0000 | (literals - 11), 9),
                25..89 => bits.put(0b1_1111_1110 << 6 | (literals - 25), 15),
                _ => bits.put(0b1_1111_1111 << 7 | (literals - 89), 16),
            }
            for byte in &text[at..at + literals] {
                let rank = recent.place_of(*byte);
                let class = largest_not_over(&CLASSES, rank);
                bits.put_code(CLASS_CODES[class]);
                bits.put(rank - CLASSES[class].0, CLASSES[class].1);
            }
            at += literals;
            place += literals;
            if literals == 216 {
                continue;
            }
        }
        if let Some(Command::Copy { distance, length }) = all.get(place).copied() {
            put_pm1_copy(&mut bits, at, distance - 1, length);
            for byte in &text[at..at + length] {
                recent.place_of(*byte);
            }
            at += length;
            place += 1;
        }
    }
    bits.into_bytes()
}

fn put_pm1_copy(bits: &mut Bits, produced: usize, over: usize, length: usize) {
    let fewer = |steps: &[(usize, u32)], most: u32| {
        steps
            .iter()
            .find(|(below, _)| produced < *below)
            .map_or(most, |(_, bits)| *bits)
    };
    let (first, count) = match over {
        0..64 => {
            bits.put(1, 1);
            if produced >= 64 {
                bits.put(1, 1);
            }
            if produced >= 2624 {
                bits.put(1, 1);
            }
            (0, 6)
        }
        64..576 => {
            bits.put(0b10, 2);
            (64, fewer(&[(320, 8)], 9))
        }
        576..2624 => {
            bits.put(0b01, 2);
            (576, fewer(&[(832, 8), (1088, 9), (1600, 10)], 11))
        }
        _ => {
            bits.put(0b110, 3);
            let steps = [(2880, 8), (3136, 9), (3648, 10), (4672, 11), (6720, 12)];
            (2624, fewer(&steps, 13))
        }
    };
    match length {
        3..6 => bits.put(length - 3, 2),
        6..11 => bits.put(0b1_1000 | (length - 6), 5),
        11..15 => bits.put(0b1_1101 << 2 | (length - 11), 7),
        15..23 => bits.put(0b1_1110 << 3 | (length - 15), 8),
        23..85 => bits.put(0b1_1111 << 6 | (length - 23), 11),
        85..117 => bits.put(0b111_1111_1110 << 5 | (length - 85), 16),
        _ => bits.put(0b111_1111_1111 << 7 | (length - 117), 18),
    }
    bits.put(over - first, count);
}

fn pm2(text: &[u8]) -> Vec<u8> {
    const LITERALS: [(usize, u32); 8] = [
        (0, 3),
        (8, 3),
        (16, 4),
        (32, 5),
        (64, 5),
        (96, 5),
        (128, 6),
        (192, 6),
    ];
    const LONG_COPIES: [(usize, u32); 6] = [(17, 3), (25, 3), (33, 5), (65, 6), (129, 7), (256, 0)];
    let command_lengths = nearly_equal_lengths(29);
    let command_codes = codes(&command_lengths);
    let mut position_codes = Vec::new();
    let mut recent = Recent::new();
    let mut bits = Bits::default();
    let mut next_tables = 0;
    let mut at = 0;
    let put_command_table = |bits: &mut Bits| {
        bits.put(29, 5);
        bits.put(4, 3);
        bits.put(2, 3);
        for length in &command_lengths {
            bits.put(whole(*length) - 3, 2);
        }
    };
    bits.put(0, 1);
    for command in commands(text, 0x2000, 255) {
        if at >= next_tables {
            let positions = match next_tables {
                0 => {
                    put_command_table(&mut bits);
                    next_tables = 1024;
                    5
                }
                1024 => {
                    next_tables = 2048;
                    6
                }
                2048 => {
                    next_tables = 4096;
                    7
                }
                step => {
                    let again = step % 8192 == 0;
                    bits.put(usize::from(again), 1);
                    if again {
                        put_command_table(&mut bits);
                    }
                    next_tables += 4096;
                    if again || step == 4096 { 8 } else { 0 }
                }
            };
            if positions > 0 {
                let lengths = nearly_equal_lengths(positions);
                for length in &lengths {
                    bits.put(whole(*length), 3);
                }
                position_codes = codes(&lengths);
            }
        }
        match command {
            Command::Literal(byte) => {
                let rank = recent.place_of(byte);
                let class = largest_not_over(&LITERALS, rank);
                bits.put_code(command_codes[class]);
                bits.put(rank - LITERALS[class].0, LITERALS[class].1);
                at += 1;
            }
            Command::Copy { distance, length } => {
                if length < 17 {
                    bits.put_code(command_codes[length + 6]);
                } else {
                    let class = largest_not_over(&LONG_COPIES, length);
                    bits.put_code(command_codes[class + 23]);
                    bits.put(length - LONG_COPIES[class].0, LONG_COPIES[class].1);
                }
                let over = distance - 1;
                let position = bits_in(over).saturating_sub(6);
                bits.put_code(position_codes[whole(position)]);
                let (first, count) = if position == 0 {
                    (0, 6)
                } else {
                    (1 << (position + 5), position + 5)
                };
                bits.put(over - first, count);
                for byte in &text[at..at + length] {
                    recent.place_of(*byte);
                }
                at += length;
            }
        }
    }
    bits.into_bytes()
}

fn whole(bits: u32) -> usize {
    usize::try_from(bits).unwrap()
}

fn long(length: usize) -> u64 {
    u64::try_from(length).unwrap()
}
