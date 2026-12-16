pub const IMAGE_BASE: u32 = 0x40_0000;
pub const MARKER: &[u8] = b"DEBARFSGMARKER";
const LARGEST_MATCH_DISTANCE: usize = 0x7cff;
const LONGEST_MATCH: usize = 255;
const FILLER: u8 = 0x90;

#[derive(Clone, Copy)]
pub enum Token {
    Literal(u8),
    Zero,
    Near(u32),
    Short { distance: u32, length: u32 },
    Long { distance: u32, length: u32 },
    Repeat(u32),
    End,
}

pub fn marked_text() -> Vec<u8> {
    let mut text = MARKER.to_vec();
    text.extend_from_slice(&b" FSG case: the quick brown fox jumps over the lazy dog. ".repeat(3));
    text.extend_from_slice(&[0; 40]);
    text.extend_from_slice(b"abcabcabcabcabcabc");
    for _ in 0..2 {
        text.extend(0..64u8);
    }
    text.extend_from_slice(MARKER);
    text.extend_from_slice(b" end.");
    text
}

pub fn far_matches() -> Vec<u8> {
    let mut data: Vec<u8> = (0..=255u8).cycle().take(256 * 6).collect();
    data.extend_from_slice(MARKER);
    data.extend_from_slice(&[0; 0x600]);
    data.extend(0..=255u8);
    data.extend_from_slice(MARKER);
    data
}

pub fn parts(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut part = MARKER.to_vec();
            part.extend_from_slice(format!(" part {index:02} ").as_bytes());
            part.extend_from_slice(&[0x41 + u8::try_from(index % 26).unwrap(); 10]);
            part
        })
        .collect()
}

struct TagBits {
    out: Vec<u8>,
    tag_at: usize,
    left: u32,
}

impl TagBits {
    fn bit(&mut self, bit: u32) {
        if self.left == 0 {
            self.tag_at = self.out.len();
            self.out.push(0);
            self.left = 8;
        }
        self.left -= 1;
        if bit != 0 {
            self.out[self.tag_at] |= 1 << self.left;
        }
    }

    fn bits(&mut self, bits: &[u32]) {
        for &bit in bits {
            self.bit(bit);
        }
    }

    fn byte(&mut self, value: u32) {
        self.out.push(u8::try_from(value & 0xff).unwrap());
    }

    fn gamma(&mut self, value: u32) {
        assert!(value >= 2);
        let width = 32 - value.leading_zeros();
        for shift in (0..width - 1).rev() {
            self.bit((value >> shift) & 1);
            self.bit(u32::from(shift != 0));
        }
    }
}

fn length_adjustment(distance: u32) -> u32 {
    u32::from(distance >= 0x7d00) + u32::from(distance >= 0x500) + 2 * u32::from(distance <= 0x7f)
}

pub fn encoded(first: u8, tokens: &[Token]) -> Vec<u8> {
    let mut bits = TagBits {
        out: vec![first],
        tag_at: 0,
        left: 0,
    };
    let mut lost_bit = 1;
    for &token in tokens {
        match token {
            Token::Literal(byte) => {
                bits.bit(0);
                bits.byte(u32::from(byte));
                lost_bit = 1;
            }
            Token::Zero | Token::Near(_) => {
                let distance = match token {
                    Token::Near(distance) => distance,
                    _ => 0,
                };
                bits.bits(&[1, 1, 1]);
                for shift in (0..4).rev() {
                    bits.bit((distance >> shift) & 1);
                }
                lost_bit = 1;
            }
            Token::Short { distance, length } => {
                bits.bits(&[1, 1, 0]);
                bits.byte((distance << 1) | (length - 2));
                lost_bit = 0;
            }
            Token::End => {
                bits.bits(&[1, 1, 0]);
                bits.byte(0);
            }
            Token::Repeat(length) => {
                bits.bits(&[1, 0]);
                bits.gamma(2);
                bits.gamma(length);
                lost_bit = 0;
            }
            Token::Long { distance, length } => {
                bits.bits(&[1, 0]);
                bits.gamma((distance >> 8) + 2 + lost_bit);
                bits.byte(distance & 0xff);
                bits.gamma(length - length_adjustment(distance));
                lost_bit = 0;
            }
        }
    }
    bits.out
}

fn run_at(data: &[u8], at: usize, distance: usize) -> usize {
    let mut length = 0;
    while at + length < data.len()
        && data[at + length] == data[at + length - distance]
        && length < LONGEST_MATCH
    {
        length += 1;
    }
    length
}

pub fn greedy_tokens(data: &[u8]) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut at = 1;
    let mut lost_bit = true;
    let mut last_distance = 0;
    let as_u32 = |value: usize| u32::try_from(value).unwrap();
    while at < data.len() {
        let (mut best_length, mut best_distance) = (0, 0);
        for distance in 1..=at.min(LARGEST_MATCH_DISTANCE) {
            let length = run_at(data, at, distance);
            if length > best_length {
                (best_length, best_distance) = (length, distance);
            }
        }
        if lost_bit && last_distance != 0 && best_length >= 2 {
            let length = run_at(data, at, last_distance);
            if length >= 2 {
                tokens.push(Token::Repeat(as_u32(length)));
                at += length;
                lost_bit = false;
                continue;
            }
        }
        let adjustment = usize::try_from(length_adjustment(as_u32(best_distance))).unwrap();
        if best_length >= 2 && best_distance <= 127 && best_length <= 3 {
            tokens.push(Token::Short {
                distance: as_u32(best_distance),
                length: as_u32(best_length),
            });
            at += best_length;
            (last_distance, lost_bit) = (best_distance, false);
        } else if best_length >= 2 && best_length >= adjustment + 2 {
            tokens.push(Token::Long {
                distance: as_u32(best_distance),
                length: as_u32(best_length),
            });
            at += best_length;
            (last_distance, lost_bit) = (best_distance, false);
        } else if best_length >= 2 && best_distance <= 127 {
            let length = if best_length >= 3 { 3 } else { 2 };
            tokens.push(Token::Short {
                distance: as_u32(best_distance),
                length: as_u32(length),
            });
            at += length;
            (last_distance, lost_bit) = (best_distance, false);
        } else if data[at] == 0 {
            tokens.push(Token::Zero);
            at += 1;
            lost_bit = true;
        } else if let Some(distance) =
            (1..16).find(|&distance| at >= distance && data[at - distance] == data[at])
        {
            tokens.push(Token::Near(as_u32(distance)));
            at += 1;
            lost_bit = true;
        } else {
            tokens.push(Token::Literal(data[at]));
            at += 1;
            lost_bit = true;
        }
    }
    tokens
}

pub fn stream(data: &[u8]) -> Vec<u8> {
    let mut tokens = greedy_tokens(data);
    tokens.push(Token::End);
    encoded(data[0], &tokens)
}

pub fn literal_stream(data: &[u8]) -> Vec<u8> {
    let mut tokens: Vec<Token> = data[1..].iter().map(|&byte| Token::Literal(byte)).collect();
    tokens.push(Token::End);
    encoded(data[0], &tokens)
}

fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn put(file: &mut [u8], at: usize, bytes: &[u8]) {
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

fn rounded_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn padded_code(code: &[u8], length: usize) -> Vec<u8> {
    let mut padded = code.to_vec();
    padded.resize(length, FILLER);
    padded
}

struct Section {
    address: u32,
    memory: u32,
    file_offset: u32,
    file_bytes: u32,
}

fn executable(sections: &[Section], entry_point: u32, length: usize, image_base: u32) -> Vec<u8> {
    let mut file = vec![0; length];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &word(0x80));
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x14c_u16.to_le_bytes());
    put(
        &mut file,
        0x86,
        &u16::try_from(sections.len()).unwrap().to_le_bytes(),
    );
    put(&mut file, 0x94, &0xe0_u16.to_le_bytes());
    put(&mut file, 0x96, &0x10f_u16.to_le_bytes());
    let optional = 0x98;
    put(&mut file, optional, &0x10b_u16.to_le_bytes());
    put(&mut file, optional + 16, &word(entry_point));
    put(&mut file, optional + 28, &word(image_base));
    put(&mut file, optional + 32, &word(0x1000));
    put(&mut file, optional + 36, &word(0x200));
    put(&mut file, optional + 40, &4_u16.to_le_bytes());
    put(&mut file, optional + 48, &4_u16.to_le_bytes());
    let image_end = sections
        .iter()
        .map(|section| u64::from(section.address) + u64::from(section.memory))
        .max()
        .unwrap();
    put(
        &mut file,
        optional + 56,
        &word(u32::try_from(image_end.div_ceil(0x1000) * 0x1000).unwrap()),
    );
    put(&mut file, optional + 60, &word(0x400));
    put(&mut file, optional + 68, &2_u16.to_le_bytes());
    for (index, value) in [0x10_0000, 0x1000, 0x10_0000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put(&mut file, optional + 72 + 4 * index, &word(value));
    }
    put(&mut file, optional + 92, &word(16));
    let table = optional + 0xe0;
    for (index, section) in sections.iter().enumerate() {
        let entry = table + 40 * index;
        put(&mut file, entry, format!(".fsg{index}").as_bytes());
        for (field, value) in [
            section.memory,
            section.address,
            section.file_bytes,
            section.file_offset,
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut file, entry + 8 + 4 * field, &word(value));
        }
        put(&mut file, entry + 36, &word(0xe000_0060));
    }
    file
}

fn as_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

pub struct Fsg20 {
    pub stream: Vec<u8>,
    pub first_address: u32,
    pub first_memory: u32,
    pub original_entry: u32,
    pub destination: Option<u32>,
    pub exchanged_at: Option<u32>,
    pub stack_at: Option<u32>,
    pub stream_offset: usize,
    pub functions_offset: usize,
    pub cut_to: Option<usize>,
    pub file_bytes: Option<usize>,
    pub functions_address: Option<u32>,
}

impl Fsg20 {
    pub fn of(stream: Vec<u8>) -> Self {
        Self {
            stream,
            first_address: 0x1000,
            first_memory: 0x4000,
            original_entry: 0x1234,
            destination: None,
            exchanged_at: None,
            stack_at: None,
            stream_offset: 0x100,
            functions_offset: 0x40,
            cut_to: None,
            file_bytes: None,
            functions_address: None,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let second_address = self.first_address + self.first_memory;
        let mut stream = self.stream.clone();
        if let Some(cut) = self.cut_to {
            stream.truncate(cut);
        }
        let file_bytes = self
            .file_bytes
            .unwrap_or_else(|| rounded_up(self.stream_offset + stream.len() + 0x40, 0x200));
        let second_memory = if file_bytes <= 0x1000 {
            0x1000
        } else {
            as_u32(rounded_up(file_bytes, 0x1000))
        };
        let mut file = executable(
            &[
                Section {
                    address: self.first_address,
                    memory: self.first_memory,
                    file_offset: 0,
                    file_bytes: 0,
                },
                Section {
                    address: second_address,
                    memory: second_memory,
                    file_offset: 0x400,
                    file_bytes: as_u32(file_bytes),
                },
            ],
            second_address + 0x60,
            0x400 + file_bytes.max(0x200),
            IMAGE_BASE,
        );
        let start = 0x400;
        put(
            &mut file,
            start,
            &word(IMAGE_BASE + self.stack_at.unwrap_or(second_address + 0x10)),
        );
        let mut stack = Vec::new();
        stack.extend_from_slice(&word(
            IMAGE_BASE + self.destination.unwrap_or(self.first_address),
        ));
        stack.extend_from_slice(&word(
            IMAGE_BASE + second_address + as_u32(self.stream_offset),
        ));
        stack.extend_from_slice(&[0; 8]);
        stack.extend_from_slice(&word(
            self.functions_address
                .unwrap_or(IMAGE_BASE + second_address + as_u32(self.functions_offset)),
        ));
        stack.extend_from_slice(&word(0x1122_3344));
        stack.extend_from_slice(&[0; 8]);
        put(&mut file, start + 0x10, &stack);
        let mut functions = vec![0; 12];
        functions.extend_from_slice(&word(IMAGE_BASE + self.original_entry));
        put(&mut file, start + self.functions_offset, &functions);
        let mut code = vec![0x87, 0x25];
        code.extend_from_slice(&word(
            IMAGE_BASE + self.exchanged_at.unwrap_or(second_address),
        ));
        put(&mut file, start + 0x60, &padded_code(&code, 0xc0));
        let room = file.len() - start - self.stream_offset;
        put(
            &mut file,
            start + self.stream_offset,
            &stream[..stream.len().min(room)],
        );
        file
    }
}

pub struct Fsg133 {
    pub streams: Vec<Vec<u8>>,
    pub addresses: Option<Vec<u32>>,
    pub first_address: u32,
    pub first_memory: u32,
    pub original_entry: u32,
    pub support_at: u32,
    pub entries: Option<Vec<u8>>,
    pub destination: Option<u32>,
    pub stream_offset: usize,
    pub after_the_move: Vec<u8>,
    pub support_address: Option<u32>,
    pub tail: usize,
}

impl Fsg133 {
    pub fn of(payloads: &[Vec<u8>]) -> Self {
        Self::of_streams(payloads.iter().map(|payload| stream(payload)).collect())
    }

    pub fn of_streams(streams: Vec<Vec<u8>>) -> Self {
        Self {
            streams,
            addresses: None,
            first_address: 0x1000,
            first_memory: 0x4000,
            original_entry: 0x1234,
            support_at: 0x200,
            entries: None,
            destination: None,
            stream_offset: 0x100,
            after_the_move: Vec::new(),
            support_address: None,
            tail: 0x40,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let second_address = self.first_address + self.first_memory;
        let data = self.streams.concat();
        let file_bytes = rounded_up(self.stream_offset + data.len() + self.tail, 0x200);
        let entry_point = second_address + 0x20;
        let second_start = 0x400;
        let mut file = executable(
            &[
                Section {
                    address: self.first_address,
                    memory: self.first_memory,
                    file_offset: 0,
                    file_bytes: 0,
                },
                Section {
                    address: second_address,
                    memory: as_u32(rounded_up(file_bytes, 0x1000)),
                    file_offset: as_u32(second_start),
                    file_bytes: as_u32(file_bytes),
                },
            ],
            entry_point,
            second_start + file_bytes,
            IMAGE_BASE,
        );
        let addresses = self.addresses.clone().unwrap_or_else(|| {
            (1..as_u32(self.streams.len()))
                .map(|index| self.first_address + 0x1000 * index)
                .collect()
        });
        let entries = self.entries.clone().unwrap_or_else(|| {
            let mut entries: Vec<u8> = addresses
                .iter()
                .flat_map(|address| word(IMAGE_BASE + address + 1))
                .collect();
            entries.extend_from_slice(&word(0));
            entries
        });
        let mut support = word(0).to_vec();
        support.extend_from_slice(&word(
            IMAGE_BASE + self.destination.unwrap_or(self.first_address),
        ));
        support.extend_from_slice(&word(
            IMAGE_BASE + second_address + as_u32(self.stream_offset),
        ));
        support.extend_from_slice(&entries);
        put(
            &mut file,
            usize::try_from(self.support_at).unwrap(),
            &support,
        );
        let mut code = vec![0xbe];
        code.extend_from_slice(&word(
            self.support_address.unwrap_or(IMAGE_BASE + self.support_at),
        ));
        code.extend_from_slice(&self.after_the_move);
        let mut code = padded_code(&code, 0xb0);
        code[162] = 0xe9;
        code[163..167].copy_from_slice(&word(self.original_entry.wrapping_sub(entry_point + 167)));
        put(&mut file, second_start + 0x20, &code);
        put(&mut file, second_start + self.stream_offset, &data);
        file
    }
}

pub fn support_two_bytes_before_the_second_section() -> Vec<u8> {
    let mut packed = Fsg133::of(&parts(2));
    packed.addresses = Some(vec![0x2000]);
    let mut file = packed.bytes();
    let mut support = word(0).to_vec();
    for value in [
        IMAGE_BASE + 0x1000,
        IMAGE_BASE + 0x5000 + 0x100,
        IMAGE_BASE + 0x2000 + 1,
        0,
    ] {
        support.extend_from_slice(&word(value));
    }
    put(&mut file, 0x3fe, &support);
    put(&mut file, 0x420 + 1, &word(IMAGE_BASE + 0x3fe));
    file
}

pub struct Fsg131 {
    pub payloads: Vec<Vec<u8>>,
    pub addresses: Option<Vec<u32>>,
    pub image_base: u32,
    pub original_entry: u32,
    pub words: Option<Vec<u8>>,
    pub calls_first: bool,
    pub stream_offset: usize,
}

impl Fsg131 {
    pub fn of(payloads: &[Vec<u8>]) -> Self {
        Self {
            payloads: payloads.to_vec(),
            addresses: None,
            image_base: IMAGE_BASE,
            original_entry: 0x1234,
            words: None,
            calls_first: false,
            stream_offset: 0x10,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let first_address = 0x1000;
        let second_address = first_address + 0x3000;
        let data: Vec<u8> = self
            .payloads
            .iter()
            .flat_map(|payload| stream(payload))
            .collect();
        assert!(self.stream_offset + data.len() <= 0x600);
        let entry_point = second_address + 0x4000;
        let third_start = 0x400 + 0x4000;
        let mut file = executable(
            &[
                Section {
                    address: first_address,
                    memory: 0x3000,
                    file_offset: 0,
                    file_bytes: 0,
                },
                Section {
                    address: second_address,
                    memory: 0x4000,
                    file_offset: 0x400,
                    file_bytes: 0x600,
                },
                Section {
                    address: entry_point,
                    memory: 0x1000,
                    file_offset: as_u32(third_start),
                    file_bytes: 0x200,
                },
            ],
            entry_point,
            third_start + 0x200,
            self.image_base,
        );
        let addresses = self.addresses.clone().unwrap_or_else(|| {
            (1..as_u32(self.payloads.len()))
                .map(|index| first_address + 0x1000 * index)
                .collect()
        });
        let words = self.words.clone().unwrap_or_else(|| {
            let mut words: Vec<u8> = addresses
                .iter()
                .flat_map(|address| {
                    u16::try_from(((self.image_base + address) >> 12) + 2)
                        .unwrap()
                        .to_le_bytes()
                })
                .collect();
            words.extend_from_slice(&[1, 0, 0xaa, 0xaa, 0xaa, 0xaa]);
            words.extend_from_slice(&word(2));
            words
        });
        put(&mut file, 0x200, &words);
        let mut code = vec![0xbb];
        code.extend_from_slice(&word(self.image_base + 0x200));
        code.push(0xbf);
        code.extend_from_slice(&word(self.image_base + first_address));
        code.push(0xbe);
        code.extend_from_slice(&word(
            self.image_base + second_address + as_u32(self.stream_offset),
        ));
        let mut code = padded_code(&code, 0x100);
        if self.calls_first {
            code[16] = 0xe8;
        }
        let jump = 0xda + 6 * usize::from(self.calls_first);
        code[jump + 1] = 0xe9;
        code[jump + 2..jump + 6].copy_from_slice(&word(
            self.original_entry
                .wrapping_sub(entry_point + as_u32(jump) + 6),
        ));
        put(&mut file, third_start, &code);
        put(&mut file, 0x400 + self.stream_offset, &data);
        file
    }
}
