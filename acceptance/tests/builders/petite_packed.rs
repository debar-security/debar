use std::collections::HashMap;

pub const IMAGE_BASE: u32 = 0x40_0000;
pub const MARKER: &[u8] = b"DEBARPETITEMARKER";
pub const ENTRY_ADDRESS: u32 = 0x2042;
pub const LEVEL_ZERO: u32 = 0x163c_988d;
const CODE_MAGIC: [u32; 2] = [0x645e_c033, 0x1b8b_188b];
const TEST_KEYS: [u32; 2] = [0x9d66_61aa, 0xe908_c483];
const MOVE_FLAG: u32 = 0x8000_0000;

pub fn marked_text() -> Vec<u8> {
    let mut text = MARKER.to_vec();
    text.extend_from_slice(
        &b" Petite case: the quick brown fox jumps over the lazy dog. ".repeat(3),
    );
    text.extend_from_slice(&[0; 40]);
    text.extend_from_slice(b"abcabcabcabcabcabc");
    for _ in 0..2 {
        text.extend(0..64u8);
    }
    text.extend_from_slice(MARKER);
    text.extend_from_slice(b" end.");
    text
}

pub fn payload() -> Vec<u8> {
    let mut payload = marked_text();
    payload.extend_from_slice(&[0; 0x100]);
    payload.extend_from_slice(&marked_text());
    payload
}

pub fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

pub fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|value| word(*value)).collect()
}

fn rounded_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

#[derive(Default)]
pub struct Writer {
    pub out: Vec<u8>,
    flag_at: usize,
    used: u32,
    pub last_is_flag: bool,
}

impl Writer {
    pub fn new() -> Self {
        Self {
            used: 8,
            ..Self::default()
        }
    }

    pub fn bit(&mut self, bit: u32) {
        if self.used == 8 {
            self.flag_at = self.out.len();
            self.out.push(0);
            self.used = 0;
            self.last_is_flag = true;
        }
        if bit != 0 {
            self.out[self.flag_at] |= 0x80 >> self.used;
        }
        self.used += 1;
    }

    pub fn bits(&mut self, bits: &[u32]) {
        for bit in bits {
            self.bit(*bit);
        }
    }

    pub fn byte(&mut self, value: u8) {
        self.out.push(value);
        self.last_is_flag = false;
    }

    pub fn gamma(&mut self, value: u32) {
        assert!(value >= 2);
        let digits = value.ilog2();
        for digit in (0..digits).rev() {
            self.bit((value >> digit) & 1);
            self.bit(u32::from(digit > 0));
        }
    }

    pub fn literal(&mut self, byte: u8, left: usize) {
        self.bit(0);
        self.byte(byte ^ u8::try_from(left & 0xff).unwrap());
    }
}

fn size_class(size: usize) -> (usize, usize, u32) {
    if size < 0x1_0000 {
        (0x3a0, 0x3fa0, 5)
    } else if size < 0x4_0000 {
        (0x680, 0x7e80, 7)
    } else {
        (0x500, 0x7d00, 8)
    }
}

struct Encoder<'p> {
    plain: &'p [u8],
    writer: Writer,
    left: usize,
    at: usize,
    last: Option<usize>,
    chains: HashMap<[u8; 3], Vec<usize>>,
    class: (usize, usize, u32),
}

impl Encoder<'_> {
    fn add(&mut self, at: usize) {
        if at + 3 <= self.plain.len() {
            let key = [self.plain[at], self.plain[at + 1], self.plain[at + 2]];
            self.chains.entry(key).or_default().push(at);
        }
    }

    fn extra_length(&self, distance: usize) -> usize {
        let code = distance - 1;
        1 + usize::from(code >= self.class.0) + usize::from(code >= self.class.1)
    }

    fn literal(&mut self) {
        self.writer.literal(self.plain[self.at], self.left);
        self.add(self.at);
        self.left -= 1;
        self.at += 1;
    }

    fn matched(&mut self, distance: usize, length: usize) {
        self.writer.bit(1);
        let base = if Some(distance) == self.last {
            self.writer.gamma(2);
            length
        } else {
            let code = distance - 1;
            let bits = self.class.2;
            self.writer
                .gamma(u32::try_from((code >> bits) + 3).unwrap());
            for bit in (0..bits).rev() {
                self.writer.bit(u32::try_from((code >> bit) & 1).unwrap());
            }
            self.last = Some(distance);
            length - self.extra_length(distance)
        };
        assert!(base >= 1);
        if base <= 3 {
            self.writer.bit(u32::try_from((base >> 1) & 1).unwrap());
            self.writer.bit(u32::try_from(base & 1).unwrap());
        } else {
            self.writer.bits(&[0, 0]);
            self.writer.gamma(u32::try_from(base - 2).unwrap());
        }
        for step in 0..length {
            self.add(self.at + step);
        }
        self.left -= length;
        self.at += length;
    }

    fn matching(&self, from: usize) -> usize {
        let mut length = 0;
        while self.at + length < self.plain.len()
            && self.plain[self.at + length] == self.plain[from + length]
        {
            length += 1;
        }
        length
    }

    fn best(&self) -> (usize, Option<usize>) {
        let mut best = (0, None);
        if let Some(last) = self.last {
            best = (self.matching(self.at - last), Some(last));
        }
        if self.at + 3 > self.plain.len() {
            return best;
        }
        let key = [
            self.plain[self.at],
            self.plain[self.at + 1],
            self.plain[self.at + 2],
        ];
        if let Some(chain) = self.chains.get(&key) {
            for &from in chain.iter().skip(chain.len().saturating_sub(24)).rev() {
                let distance = self.at - from;
                let length = self.matching(from);
                if length > self.extra_length(distance) && length > best.0 {
                    best = (length, Some(distance));
                }
            }
        }
        best
    }
}

pub fn encoded(plain: &[u8], size: usize) -> Vec<u8> {
    let mut encoder = Encoder {
        plain,
        writer: Writer::new(),
        left: size - 1,
        at: 1,
        last: None,
        chains: HashMap::new(),
        class: size_class(size),
    };
    encoder.writer.byte(plain[0]);
    encoder.add(0);
    while encoder.at < plain.len() {
        match encoder.best() {
            (length, Some(distance)) if length >= 2 => encoder.matched(distance, length),
            _ => encoder.literal(),
        }
    }
    encoder.writer.out
}

pub struct Code {
    pub encrypted: u32,
    pub imports: u32,
    pub mangled: bool,
    pub length: usize,
    pub test: u32,
    pub magic: bool,
    pub tests_equal: bool,
}

impl Code {
    pub fn of(encrypted: u32, imports: u32) -> Self {
        Self {
            encrypted,
            imports,
            mangled: true,
            length: 0x355,
            test: 0x1234_5678,
            magic: true,
            tests_equal: true,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut code = vec![0xcc; self.length];
        if self.magic {
            put(&mut code, 0x54, &words(&CODE_MAGIC));
        }
        put(&mut code, 0x07, &word(self.test ^ TEST_KEYS[0]));
        let second = if self.tests_equal {
            self.test
        } else {
            self.test + 1
        };
        put(&mut code, 0x0b, &word(second ^ TEST_KEYS[1]));
        put(&mut code, 0x0f, &word(self.encrypted ^ self.test));
        put(&mut code, 0x121, &word(self.imports));
        let mangled = if self.mangled {
            0xc3c3_c3c3
        } else {
            0x9090_9090
        };
        put(&mut code, 0x1c0, &word(mangled));
        code
    }
}

pub fn encrypted_entry(original: u32, entry: u32) -> u32 {
    original.wrapping_sub(entry).wrapping_sub(5)
}

#[derive(Clone)]
pub struct Target {
    pub name: &'static [u8],
    pub address: u32,
    pub memory: u32,
    pub data: Option<Vec<u8>>,
    pub raw_at: Option<usize>,
    pub raw_size: Option<u32>,
}

impl Target {
    pub fn of(name: &'static [u8], address: u32, memory: u32, data: Vec<u8>) -> Self {
        Self {
            name,
            address,
            memory,
            data: Some(data),
            raw_at: None,
            raw_size: None,
        }
    }

    pub fn empty(name: &'static [u8], address: u32, memory: u32) -> Self {
        Self {
            name,
            address,
            memory,
            data: None,
            raw_at: None,
            raw_size: None,
        }
    }

    pub fn text() -> Self {
        Self::of(b".text", 0x1000, 0x1000, vec![0; 0x200])
    }
}

#[derive(Clone, Copy)]
pub struct Directories {
    pub count: u32,
    pub resources: (u32, u32),
}

impl Default for Directories {
    fn default() -> Self {
        Self {
            count: 16,
            resources: (0, 0),
        }
    }
}

fn headers(
    length: usize,
    table: &[(&[u8], u32, u32, usize, u32)],
    entry: u32,
    directories: Directories,
) -> Vec<u8> {
    let mut file = vec![0u8; length];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &word(0x80));
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x14c_u16.to_le_bytes());
    put(
        &mut file,
        0x86,
        &u16::try_from(table.len()).unwrap().to_le_bytes(),
    );
    put(&mut file, 0x94, &0xe0_u16.to_le_bytes());
    put(&mut file, 0x96, &0x10f_u16.to_le_bytes());
    let optional = 0x98;
    put(&mut file, optional, &0x10b_u16.to_le_bytes());
    put(&mut file, optional + 16, &word(entry));
    put(
        &mut file,
        optional + 28,
        &words(&[IMAGE_BASE, 0x1000, 0x200]),
    );
    put(&mut file, optional + 40, &4_u16.to_le_bytes());
    put(&mut file, optional + 48, &4_u16.to_le_bytes());
    let image = table
        .iter()
        .map(|(_, address, memory, _, _)| address + memory)
        .max()
        .unwrap();
    let image = u32::try_from(rounded_up(usize::try_from(image).unwrap(), 0x1000)).unwrap();
    put(&mut file, optional + 56, &words(&[image, 0x400, 0]));
    put(&mut file, optional + 68, &2_u16.to_le_bytes());
    put(
        &mut file,
        optional + 72,
        &words(&[0x1_0000, 0x1000, 0x1_0000, 0x1000]),
    );
    put(&mut file, optional + 92, &word(directories.count));
    put(
        &mut file,
        optional + 112,
        &words(&[directories.resources.0, directories.resources.1]),
    );
    assert!(0x178 + 40 * table.len() <= 0x400);
    for (index, (name, address, memory, raw_at, raw_size)) in table.iter().enumerate() {
        let at = 0x178 + 40 * index;
        put(&mut file, at, name);
        put(
            &mut file,
            at + 8,
            &words(&[
                *memory,
                *address,
                *raw_size,
                u32::try_from(*raw_at).unwrap(),
            ]),
        );
        put(&mut file, at + 36, &word(0xe000_0060));
    }
    file
}

pub fn laid_out(
    sections: &[Target],
    entry: u32,
    trim: Option<usize>,
    directories: Directories,
) -> Vec<u8> {
    let mut at = 0x400;
    let mut table = Vec::new();
    let mut placed = Vec::new();
    for section in sections {
        let Some(data) = &section.data else {
            table.push((
                section.name,
                section.address,
                section.memory,
                section.raw_at.unwrap_or(0),
                section.raw_size.unwrap_or(0),
            ));
            continue;
        };
        let section_at = section.raw_at.unwrap_or(at);
        table.push((
            section.name,
            section.address,
            section.memory,
            section_at,
            section
                .raw_size
                .unwrap_or_else(|| u32::try_from(rounded_up(data.len(), 0x200)).unwrap()),
        ));
        placed.push((section_at, data));
        at = at.max(rounded_up(section_at + data.len(), 0x200));
    }
    let mut file = headers(at, &table, entry, directories);
    for (section_at, data) in placed {
        put(&mut file, section_at, data);
    }
    if let Some(trim) = trim {
        file.truncate(trim);
    }
    file
}

#[derive(Clone)]
pub enum Descriptor {
    Section {
        plain: Vec<u8>,
        address: u32,
        size: Option<u32>,
    },
    Stream {
        stream: Vec<u8>,
        address: u32,
        size: u32,
    },
    Empty(u32),
    Move {
        count: u32,
        source_end: u32,
        destination_end: u32,
    },
    Raw(Vec<u8>),
    Put(usize, Vec<u8>),
}

pub fn section(plain: &[u8], address: u32) -> Descriptor {
    Descriptor::Section {
        plain: plain.to_vec(),
        address,
        size: None,
    }
}

pub fn stream(stream: &[u8], address: u32, size: usize) -> Descriptor {
    Descriptor::Stream {
        stream: stream.to_vec(),
        address,
        size: u32::try_from(size).unwrap(),
    }
}

pub fn raw_section(source: u32, size: u32, address: u32) -> Descriptor {
    Descriptor::Raw(words(&[source, size, address, 0]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Version {
    TwoPointOne,
    TwoPointTwo,
}

#[derive(Clone)]
pub struct Petite {
    pub descriptors: Vec<Descriptor>,
    pub targets: Vec<Target>,
    pub version: Version,
    pub entry_offset: usize,
    pub entry_immediate: Option<u32>,
    pub level_zero: bool,
    pub after: Option<Target>,
    pub extra: Vec<Target>,
    pub packer_size: Option<usize>,
    pub packer_memory: Option<u32>,
    pub trim: Option<usize>,
    pub directories: Directories,
}

impl Petite {
    pub fn of(descriptors: Vec<Descriptor>) -> Self {
        Self {
            descriptors,
            targets: vec![Target::text()],
            version: Version::TwoPointTwo,
            entry_offset: 0x42,
            entry_immediate: None,
            level_zero: false,
            after: None,
            extra: Vec::new(),
            packer_size: None,
            packer_memory: None,
            trim: None,
            directories: Directories::default(),
        }
    }

    pub fn address(&self) -> u32 {
        self.targets
            .iter()
            .map(|target| target.address + target.memory)
            .max()
            .unwrap()
    }

    pub fn bytes(&self) -> Vec<u8> {
        let address = self.address();
        let table_at = match self.version {
            Version::TwoPointTwo => 0x1b8,
            Version::TwoPointOne => 0x178,
        };
        let entries: usize = self
            .descriptors
            .iter()
            .map(|descriptor| match descriptor {
                Descriptor::Section { .. } | Descriptor::Stream { .. } | Descriptor::Empty(_) => {
                    0x10
                }
                Descriptor::Move { .. } => 0x0c,
                Descriptor::Raw(bytes) => bytes.len(),
                Descriptor::Put(..) => 0,
            })
            .sum::<usize>()
            + 4;
        let streams_at = table_at + entries;
        let mut table = Vec::new();
        let mut streams = Vec::new();
        let mut puts = Vec::new();
        for descriptor in &self.descriptors {
            match descriptor {
                Descriptor::Section {
                    plain,
                    address: to,
                    size,
                } => {
                    let size = size.unwrap_or_else(|| u32::try_from(plain.len()).unwrap());
                    let stream = encoded(plain, usize::try_from(size).unwrap());
                    let source = address + u32::try_from(streams_at + streams.len()).unwrap();
                    streams.extend_from_slice(&stream);
                    streams.extend_from_slice(&[0; 16]);
                    table.extend_from_slice(&words(&[source, size, *to, 0]));
                }
                Descriptor::Stream {
                    stream,
                    address: to,
                    size,
                } => {
                    let source = address + u32::try_from(streams_at + streams.len()).unwrap();
                    streams.extend_from_slice(stream);
                    streams.extend_from_slice(&[0; 16]);
                    table.extend_from_slice(&words(&[source, *size, *to, 0]));
                }
                Descriptor::Empty(to) => {
                    table.extend_from_slice(&words(&[address + 0x100, 0, *to, 0]));
                }
                Descriptor::Move {
                    count,
                    source_end,
                    destination_end,
                } => {
                    table.extend_from_slice(&words(&[
                        MOVE_FLAG | count,
                        *source_end,
                        *destination_end,
                    ]));
                }
                Descriptor::Raw(bytes) => table.extend_from_slice(bytes),
                Descriptor::Put(at, bytes) => puts.push((*at, bytes.clone())),
            }
        }
        table.extend_from_slice(&word(0));
        let size = puts
            .iter()
            .map(|(at, bytes)| rounded_up(at + bytes.len(), 0x200))
            .chain([
                rounded_up(streams_at + streams.len(), 0x200),
                self.packer_size.unwrap_or(0),
            ])
            .max()
            .unwrap();
        let mut data = vec![0u8; size];
        let mut entry = vec![0x90u8; 0x100];
        entry[0] = 0xb8;
        put(
            &mut entry,
            1,
            &word(self.entry_immediate.unwrap_or(address + IMAGE_BASE)),
        );
        if self.level_zero {
            put(&mut entry, 0x80, &word(LEVEL_ZERO));
        }
        let entry_bytes = 0x100.min(size - self.entry_offset);
        put(&mut data, self.entry_offset, &entry[..entry_bytes]);
        put(&mut data, table_at, &table);
        put(&mut data, streams_at, &streams);
        for (at, bytes) in &puts {
            put(&mut data, *at, bytes);
        }
        let mut sections = self.targets.clone();
        sections.push(Target::of(
            b".petite",
            address,
            self.packer_memory
                .unwrap_or_else(|| u32::try_from(rounded_up(size, 0x1000)).unwrap()),
            data,
        ));
        sections.extend(self.after.clone());
        sections.extend(self.extra.clone());
        laid_out(
            &sections,
            address + u32::try_from(self.entry_offset).unwrap(),
            self.trim,
            self.directories,
        )
    }
}

struct Twister {
    state: [u32; 624],
    index: usize,
}

impl Twister {
    fn seeded(seed: u32) -> Self {
        let mut state = [0u32; 624];
        state[0] = 19_650_218;
        for index in 1..624 {
            let previous = state[index - 1];
            state[index] = 1_812_433_253_u32
                .wrapping_mul(previous ^ (previous >> 30))
                .wrapping_add(u32::try_from(index).unwrap());
        }
        let mut index = 1;
        for _ in 0..624 {
            let previous = state[index - 1];
            state[index] = (state[index] ^ (previous ^ (previous >> 30)).wrapping_mul(1_664_525))
                .wrapping_add(seed);
            index += 1;
            if index >= 624 {
                state[0] = state[623];
                index = 1;
            }
        }
        for _ in 0..623 {
            let previous = state[index - 1];
            state[index] = (state[index]
                ^ (previous ^ (previous >> 30)).wrapping_mul(1_566_083_941))
            .wrapping_sub(u32::try_from(index).unwrap());
            index += 1;
            if index >= 624 {
                state[0] = state[623];
                index = 1;
            }
        }
        state[0] = 0x8000_0000;
        Self { state, index: 624 }
    }

    fn next(&mut self) -> u32 {
        if self.index >= 624 {
            for at in 0..624 {
                let joined =
                    (self.state[at] & 0x8000_0000) | (self.state[(at + 1) % 624] & 0x7fff_ffff);
                let mut next = self.state[(at + 397) % 624] ^ (joined >> 1);
                if joined & 1 == 1 {
                    next ^= 0x9908_b0df;
                }
                self.state[at] = next;
            }
            self.index = 0;
        }
        let mut value = self.state[self.index];
        self.index += 1;
        value ^= value >> 11;
        value ^= (value << 7) & 0x9d2c_5680;
        value ^= (value << 15) & 0xefc6_0000;
        value ^ (value >> 18)
    }

    fn byte(&mut self) -> u8 {
        loop {
            let value = self.next() >> 23;
            if value < 256 {
                return u8::try_from(value).unwrap();
            }
        }
    }
}

fn random_bytes(length: usize, seed: u32) -> Vec<u8> {
    let mut twister = Twister::seeded(seed);
    (0..length).map(|_| twister.byte()).collect()
}

pub fn large_payload(length: usize, seed: u32) -> Vec<u8> {
    let block = random_bytes(0x800, seed);
    let text = marked_text();
    let mut out = Vec::new();
    let mut step = 0usize;
    while out.len() < length {
        if step.is_multiple_of(3) {
            out.extend_from_slice(&text);
        } else {
            let start = step % 7 * 0x100;
            out.extend_from_slice(&block[start..(start + 0x500).min(block.len())]);
        }
        if out.len() > 0x9000 && step.is_multiple_of(5) {
            let repeated = out[out.len() - 0x8800..out.len() - 0x8000].to_vec();
            out.extend_from_slice(&repeated);
        }
        step += 1;
    }
    out.truncate(length);
    out
}

fn with_code(code: &Code) -> Vec<u8> {
    let mut plain = payload();
    plain.extend_from_slice(&code.bytes());
    plain
}

fn import_walk() -> Vec<u8> {
    words(&[0x8000_0010, 0x2010, 0x0040_2000, 0x8000_0002, 0x1111, 0])
}

pub fn successes() -> Vec<(&'static str, Vec<u8>)> {
    let payload = payload();
    let encrypted = encrypted_entry(0x1234, ENTRY_ADDRESS);
    let one = |descriptors| Petite::of(descriptors).bytes();
    let with = |descriptors, change: &dyn Fn(&mut Petite)| {
        let mut petite = Petite::of(descriptors);
        change(&mut petite);
        petite.bytes()
    };
    let mut cases = vec![
        ("s-min", one(vec![section(&payload, 0x1000)])),
        (
            "s-ep",
            one(vec![
                section(&with_code(&Code::of(encrypted, 0x2f00)), 0x1000),
                Descriptor::Put(0xf00, word(0).to_vec()),
            ]),
        ),
        (
            "s-ep-walk",
            one(vec![
                section(&with_code(&Code::of(encrypted, 0x2f00)), 0x1000),
                Descriptor::Put(0xf00, words(&[0x2f40, 0])),
                Descriptor::Put(0xf40, import_walk()),
            ]),
        ),
        (
            "s-ep-walk-plain",
            one(vec![
                section(
                    &with_code(&Code {
                        mangled: false,
                        ..Code::of(encrypted, 0x2f00)
                    }),
                    0x1000,
                ),
                Descriptor::Put(0xf00, words(&[0x2f40, 0])),
                Descriptor::Put(0xf40, import_walk()),
            ]),
        ),
        (
            "s-ep-trouble",
            one(vec![section(
                &with_code(&Code::of(encrypted, 0x900_0000)),
                0x1000,
            )]),
        ),
        (
            "s-ep-trouble-list",
            one(vec![
                section(&with_code(&Code::of(encrypted, 0x2f00)), 0x1000),
                Descriptor::Put(0xf00, words(&[0x700_0000, 0])),
            ]),
        ),
        ("s-reloc-skew", {
            let mut plain = with_code(&Code::of(encrypted, 0x2f00));
            plain.extend_from_slice(&[0x11; 0x35]);
            one(vec![
                section(&plain, 0x1000),
                Descriptor::Put(0xf00, word(0).to_vec()),
            ])
        }),
        (
            "s-stub-bad-test",
            one(vec![section(
                &with_code(&Code {
                    tests_equal: false,
                    ..Code::of(encrypted, 0x2f00)
                }),
                0x1000,
            )]),
        ),
        (
            "s-stub-no-magic",
            one(vec![section(
                &with_code(&Code {
                    magic: false,
                    ..Code::of(encrypted, 0x2f00)
                }),
                0x1000,
            )]),
        ),
        (
            "s-v21",
            with(
                vec![section(
                    &with_code(&Code {
                        length: 0x323,
                        ..Code::of(encrypted_entry(0x1300, ENTRY_ADDRESS), 0)
                    }),
                    0x1000,
                )],
                &|petite| {
                    petite.version = Version::TwoPointOne;
                    petite.after = Some(Target::of(b".rsrc", 0x4000, 0x1000, b"RSRC".repeat(0x80)));
                },
            ),
        ),
        ("s-multi", several_sections_moved()),
        (
            "s-adjust",
            with(vec![section(&payload, 0x3100)], &|petite| {
                petite.targets = vec![
                    Target::of(b".text", 0x1000, 0x2000, vec![0; 0x200]),
                    Target::of(b".data", 0x3000, 0x1000, b"OLDDATA!".repeat(0x40)),
                ];
            }),
        ),
        (
            "s-res-dir",
            with(vec![section(&payload, 0x1000)], &|petite| {
                petite.directories.resources = (0x5000, 0x123);
            }),
        ),
        (
            "s-res-ndirs",
            with(vec![section(&payload, 0x1000)], &|petite| {
                petite.directories = Directories {
                    count: 2,
                    resources: (0x5000, 0x123),
                };
            }),
        ),
        ("s-reuse-zero", repeat_before_any_offset()),
        ("s-match-before", match_before_the_section()),
        ("s-overwrite-table", table_overwritten()),
    ];
    for (name, length) in [("s-class-64k", 0x1_0000), ("s-class-256k", 0x4_0000)] {
        let plain = large_payload(length, u32::try_from(length).unwrap());
        cases.push((
            name,
            with(vec![section(&plain, 0x1000)], &|petite| {
                petite.targets = vec![Target::of(
                    b".text",
                    0x1000,
                    u32::try_from(rounded_up(length, 0x1000)).unwrap(),
                    vec![0; 0x200],
                )];
            }),
        ));
    }
    let far = large_payload(0xf000, 7);
    cases.push((
        "s-class-small-far",
        with(vec![section(&far, 0x1000)], &|petite| {
            petite.targets = vec![Target::of(b".text", 0x1000, 0x1_0000, vec![0; 0x200])];
        }),
    ));
    cases.push((
        "s-ghost",
        with(vec![section(&payload, 0x2000)], &|petite| {
            petite.targets = vec![Target::of(b".text", 0x2000, 0x1000, vec![0; 0x200])];
        }),
    ));
    let blob = marked_text().repeat(4);
    cases.push((
        "s-skip",
        with(
            (0..4).map(|_| section(&blob, 0x1000)).collect(),
            &|petite| petite.packer_size = Some(0x400),
        ),
    ));
    cases.push(("s-96", one(with_empty_sections(0x1000, 95))));
    cases.push(("s-200", entry_near_the_end(200)));
    cases.push(("s-flag-before-last", flag_byte_ending_at(0x1ff)));
    cases.push((
        "s-upx-first",
        with(vec![section(&payload, 0x1000)], &|petite| {
            petite.targets = vec![Target::text(), Target::empty(b".bss", 0x2000, 0x1000)];
        }),
    ));
    cases
}

pub fn with_empty_sections(address: u32, empty: u32) -> Vec<Descriptor> {
    let mut descriptors = vec![section(&payload(), address)];
    descriptors.extend((1..=empty).map(|step| Descriptor::Empty(address + 0x10 * step)));
    descriptors
}

fn several_sections_moved() -> Vec<u8> {
    let second = {
        let mut second = marked_text();
        second.extend_from_slice(&b"second".repeat(30));
        second
    };
    let mut third = b"third:".to_vec();
    third.extend_from_slice(&marked_text());
    let second_stream = encoded(&second, second.len());
    let address = 0x6000;
    let second_at = 0x1b8 + 0x10 + 0x0c + 0x10 + 0x10 + 0x10 + 4;
    let count = u32::try_from(second_stream.len().div_ceil(4)).unwrap();
    let moved_end = 0x4000 - 4;
    let moved_start = moved_end - (count - 1) * 4;
    let mut petite = Petite::of(vec![
        section(&third, 0x4800),
        Descriptor::Move {
            count,
            source_end: address + u32::try_from(second_at).unwrap() + (count - 1) * 4,
            destination_end: moved_end,
        },
        Descriptor::Empty(0x5000),
        section(&payload(), 0x1000),
        raw_section(moved_start, u32::try_from(second.len()).unwrap(), 0x3100),
        Descriptor::Put(second_at, second_stream),
    ]);
    petite.targets = vec![
        Target::of(b".text", 0x1000, 0x3000, vec![0; 0x200]),
        Target::of(b".bss", 0x4000, 0x2000, b"OLDBSS!!".repeat(0x40)),
    ];
    petite.packer_size = Some(0x1000);
    petite.bytes()
}

fn file_bytes_target() -> Target {
    Target::of(b".text", 0x1000, 0x1000, b"FILEBYTES-".repeat(0x33))
}

fn repeat_before_any_offset() -> Vec<u8> {
    let mut plain = b"F".to_vec();
    plain.extend_from_slice(&[b'I'; 9]);
    plain.extend_from_slice(MARKER);
    let mut writer = Writer::new();
    writer.byte(b'F');
    let mut left = plain.len() - 1;
    writer.bit(1);
    writer.gamma(2);
    writer.bits(&[0, 0]);
    writer.gamma(9 - 2);
    left -= 9;
    for &byte in MARKER {
        writer.literal(byte, left);
        left -= 1;
    }
    let mut petite = Petite::of(vec![stream(&writer.out, 0x1000, plain.len())]);
    petite.targets = vec![file_bytes_target()];
    petite.bytes()
}

fn match_before_the_section() -> Vec<u8> {
    let mut writer = Writer::new();
    writer.byte(b'X');
    let mut left = 10 + MARKER.len();
    let code = 0x101 - 1;
    writer.bit(1);
    writer.gamma((code >> 5) + 3);
    for bit in (0..5).rev() {
        writer.bit((code >> bit) & 1);
    }
    writer.bits(&[0, 0]);
    writer.gamma(10 - 1 - 2);
    left -= 10;
    for &byte in MARKER {
        writer.literal(byte, left);
        left -= 1;
    }
    let mut petite = Petite::of(vec![stream(&writer.out, 0x1100, 11 + MARKER.len())]);
    petite.targets = vec![file_bytes_target()];
    petite.bytes()
}

fn table_overwritten() -> Vec<u8> {
    let address = 0x2000;
    let payload = payload();
    let good = encoded(&payload, payload.len());
    let good_at = 0x600;
    let mut new_descriptor = words(&[
        address + good_at,
        u32::try_from(payload.len()).unwrap(),
        0x1000,
        0,
    ]);
    new_descriptor.extend_from_slice(&word(0));
    let mut petite = Petite::of(vec![
        section(&new_descriptor, address + 0x1b8 + 0x10),
        raw_section(0x90_0000, 0x100, 0x1000),
        Descriptor::Put(usize::try_from(good_at).unwrap(), good),
    ]);
    petite.packer_size = Some(0x800);
    petite.bytes()
}

pub fn entry_near_the_end(entry_bytes: usize) -> Vec<u8> {
    let mut petite = Petite::of(vec![section(&payload(), 0x1000)]);
    petite.entry_offset = 0x400;
    petite.packer_size = Some(0x600);
    let mut file = petite.bytes();
    file.truncate(0x600 + 0x400 + entry_bytes);
    file
}

fn flag_byte_ending_at(end: u32) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.byte(b'A');
    let mut left = 10;
    for _ in 0..8 {
        writer.literal(b'B', left);
        left -= 1;
    }
    writer.bit(1);
    writer.gamma(3);
    writer.bits(&[0, 0, 0, 0, 0, 0, 1]);
    assert!(writer.last_is_flag);
    let ending = writer.out;
    let length = u32::try_from(ending.len()).unwrap();
    let mut petite = Petite::of(vec![
        raw_section(0x2000 + end - length, 11, 0x1000),
        Descriptor::Put(usize::try_from(end - length).unwrap(), ending),
    ]);
    petite.packer_size = Some(0x200);
    petite.bytes()
}

pub fn failures() -> Vec<(&'static str, Vec<u8>)> {
    let payload = payload();
    let one = |descriptors| Petite::of(descriptors).bytes();
    let mut match_out = Writer::new();
    match_out.byte(1);
    match_out.bit(1);
    match_out.gamma(3 + 1);
    match_out.bits(&[1, 1, 1, 1, 1, 1, 1]);
    match_out.out.extend_from_slice(&[0; 8]);
    let mut overshoot = Writer::new();
    overshoot.byte(1);
    overshoot.bit(1);
    overshoot.gamma(3);
    overshoot.bits(&[0, 0, 0, 0, 0, 0, 0]);
    overshoot.gamma(20);
    overshoot.out.extend_from_slice(&[0; 64]);
    let mut offset_huge = vec![1u8];
    offset_huge.extend_from_slice(&[0xff; 16]);
    let literal_out = encoded(&payload, payload.len());
    vec![
        ("f-flag-last", flag_byte_ending_at(0x200)),
        ("f-no-sections", one(Vec::new())),
        ("f-in-no-section", one(vec![section(&payload, 0x8000)])),
        (
            "f-stream-out",
            one(vec![raw_section(0x90_0000, 0x100, 0x1000)]),
        ),
        ("f-desc-out", {
            let mut petite = Petite::of(vec![section(&payload, 0x1000)]);
            petite.trim = Some(0x600 + 0x1b0);
            petite.bytes()
        }),
        ("f-literal-out", {
            let mut petite = Petite::of(vec![stream(&literal_out[..40], 0x1000, payload.len())]);
            petite.packer_size = Some(0x200);
            petite.bytes()
        }),
        ("f-match-out", one(vec![stream(&match_out.out, 0x1000, 10)])),
        ("f-overshoot", {
            let mut petite = Petite::of(vec![stream(&overshoot.out, 0x1000, 10)]);
            petite.packer_size = Some(0x400);
            petite.bytes()
        }),
        ("f-offset-huge", one(vec![stream(&offset_huge, 0x1000, 10)])),
        (
            "f-move-out",
            one(vec![
                Descriptor::Move {
                    count: 4,
                    source_end: 0x90_0000,
                    destination_end: 0x2400,
                },
                section(&payload, 0x1000),
            ]),
        ),
        (
            "f-bottom",
            one(vec![
                Descriptor::Move {
                    count: 1,
                    source_end: 0x2400,
                    destination_end: 0xffff_fffc,
                },
                section(&payload, 0x1000),
            ]),
        ),
        ("f-97", one(with_empty_sections(0x1000, 96))),
        ("f-96-ghost", {
            let mut petite = Petite::of(with_empty_sections(0x3000, 95));
            petite.targets = vec![Target::of(b".text", 0x3000, 0x1000, vec![0; 0x200])];
            petite.bytes()
        }),
    ]
}

pub fn not_taken() -> Vec<(&'static str, Vec<u8>)> {
    let payload = payload();
    let with = |change: &dyn Fn(&mut Petite)| {
        let mut petite = Petite::of(vec![section(&payload, 0x1000)]);
        change(&mut petite);
        petite.bytes()
    };
    vec![
        (
            "n-entry",
            with(&|petite| petite.entry_immediate = Some(0x40_1000 + 0x10)),
        ),
        ("n-level-zero", with(&|petite| petite.level_zero = true)),
        ("n-switch-off", with(&|_| ())),
    ]
}

pub fn scan_ends() -> Vec<(&'static str, Vec<u8>)> {
    let payload = payload();
    let with = |change: &dyn Fn(&mut Petite)| {
        let mut petite = Petite::of(vec![section(&payload, 0x1000)]);
        change(&mut petite);
        petite.bytes()
    };
    vec![
        ("e-199", entry_near_the_end(199)),
        (
            "e-raw-no-rsz",
            with(&|petite| {
                petite.extra = vec![Target {
                    raw_at: Some(0x400),
                    raw_size: Some(0),
                    ..Target::empty(b".bss", 0x8000, 0x1000)
                }];
            }),
        ),
        ("e-empty-image", empty_image()),
        (
            "e-upx-mismatch",
            with(&|petite| {
                petite.targets = vec![Target::text(), Target::empty(b".bss", 0x2000, 0x1000)];
                petite.packer_size = Some(0x2200);
                petite.packer_memory = Some(0x1000);
            }),
        ),
    ]
}

fn empty_image() -> Vec<u8> {
    let mut file = laid_out(
        &[Target::empty(b".petite", 0x2000, 0x1000)],
        0x200,
        None,
        Directories::default(),
    );
    file.extend_from_slice(&[0; 0x400]);
    file[0x200] = 0xb8;
    put(&mut file, 0x201, &word(0x40_2000));
    file
}

pub fn sparse() -> Vec<u8> {
    let mut petite = Petite::of(vec![section(&payload(), 0x1000)]);
    petite.targets = vec![
        Target::text(),
        Target::of(b".far", 0x2_0000, 0x1000, vec![0; 0x200]),
    ];
    petite.bytes()
}

pub fn every_case() -> Vec<(&'static str, Vec<u8>)> {
    let mut cases = successes();
    cases.extend(failures());
    cases.extend(not_taken());
    cases.extend(scan_ends());
    cases.push(("z-limits", sparse()));
    cases
}

pub fn moves_over_half_the_section(length: usize) -> Vec<u8> {
    let table_at = 0x1b8;
    let count = (length / 2) / 12;
    let region = table_at + count * 12 + 4 + 0x10;
    let moved = (length - region - 8) / 4 * 4;
    let dwords = u32::try_from(moved / 4).unwrap();
    let address = 0x1000;
    let region = u32::try_from(region).unwrap();
    let one_move = words(&[
        MOVE_FLAG | dwords,
        address + region + (dwords - 1) * 4,
        address + region + 4 + (dwords - 1) * 4,
    ]);
    let mut table = one_move.repeat(count);
    table.extend_from_slice(&word(0));
    let mut data = vec![0u8; length];
    let mut entry = vec![0xb8];
    entry.extend_from_slice(&word(address + IMAGE_BASE));
    entry.extend_from_slice(&[0x90; 0xfb]);
    put(&mut data, 0x42, &entry);
    put(&mut data, table_at, &table);
    laid_out(
        &[Target::of(
            b".petite",
            address,
            u32::try_from(rounded_up(length, 0x1000)).unwrap(),
            data,
        )],
        address + 0x42,
        None,
        Directories::default(),
    )
}

pub fn import_walk_over(length: usize) -> Vec<u8> {
    let thunks_count = (length / 2) / 4 - 64;
    let address = 0x1000 + 0x2000;
    let table_at = 0x1b8;
    let streams_at = table_at + 0x14;
    let entry = address + 0x42;
    let first = {
        let mut plain = payload();
        plain.extend_from_slice(&Code::of(encrypted_entry(0x1234, entry), 0).bytes());
        encoded(&plain, plain.len())
    };
    let region = rounded_up(streams_at + first.len() + 0x200, 0x10);
    let thunks = region;
    let imports = region + 4 * thunks_count + 4;
    let size = rounded_up(imports + 4 * thunks_count + 4, 0x200);
    let mut plain = payload();
    plain.extend_from_slice(
        &Code::of(
            encrypted_entry(0x1234, entry),
            address + u32::try_from(thunks).unwrap(),
        )
        .bytes(),
    );
    let second = encoded(&plain, plain.len());
    assert!(streams_at + second.len() + 0x10 <= region);
    let mut data = vec![0u8; size];
    let mut entry_bytes = vec![0xb8];
    entry_bytes.extend_from_slice(&word(address + IMAGE_BASE));
    entry_bytes.extend_from_slice(&[0x90; 0xfb]);
    put(&mut data, 0x42, &entry_bytes);
    let mut table = words(&[
        address + u32::try_from(streams_at).unwrap(),
        u32::try_from(plain.len()).unwrap(),
        0x1000,
        0,
    ]);
    table.extend_from_slice(&word(0));
    put(&mut data, table_at, &table);
    put(&mut data, streams_at, &first);
    put(&mut data, streams_at, &second);
    let mut thunk_list = word(address + u32::try_from(imports).unwrap()).repeat(thunks_count);
    thunk_list.extend_from_slice(&word(0));
    put(&mut data, thunks, &thunk_list);
    let mut import_list = word(0x8000_0001).repeat(thunks_count);
    import_list.extend_from_slice(&word(0));
    put(&mut data, imports, &import_list);
    laid_out(
        &[
            Target::of(b".text", 0x1000, 0x2000, vec![0; 0x200]),
            Target::of(
                b".petite",
                address,
                u32::try_from(rounded_up(size, 0x1000)).unwrap(),
                data,
            ),
        ],
        entry,
        None,
        Directories::default(),
    )
}

pub fn one_section_widened_over(room: u32) -> Vec<u8> {
    let mut petite = Petite::of(vec![section(&payload(), room)]);
    petite.targets = vec![Target::of(b".text", 0x1000, room, vec![0; 0x200])];
    petite.bytes()
}
