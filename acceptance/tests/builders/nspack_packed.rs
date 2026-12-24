use std::collections::{BTreeMap, BTreeSet};

use crate::lzma_symbols::LzmaSymbols;

pub const IMAGE_BASE: u32 = 0x40_0000;
pub const MARKER: &[u8] = b"DEBARNSPACKMARKER";
pub const STUB: [u8; 13] = [
    0x9c, 0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xb8, 0x07, 0x00, 0x00, 0x00,
];
pub const FIRST_UNPACKED_LENGTH: u32 = 0x4000;
pub const HEADERS_BYTES: usize = 0x400;
const DISTANCE_WORD_AT: usize = 0x80;
const STUB_AT: usize = 0x100;
const PACKER_DATA_AT: usize = 0x400;
const JUMP_FROM: usize = 0x40;
const ORIGINAL_ENTRY_JUMP_FROM_THE_STUB: usize = 0x27a;
const LONGEST_MATCH: usize = 273;
const CANDIDATES_TRIED: usize = 48;

pub fn marked_text() -> Vec<u8> {
    let mut text = MARKER.to_vec();
    text.extend_from_slice(
        &b" NsPack case: the quick brown fox jumps over the lazy dog. ".repeat(3),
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

pub fn padded(data: &[u8], length: u32) -> Vec<u8> {
    let mut padded = data.to_vec();
    padded.resize(usize::try_from(length).unwrap(), 0);
    padded
}

pub fn every_kind_of_symbol() -> Vec<u8> {
    let records: Vec<Vec<u8>> = (0..40)
        .map(|index| format!("<{index:04}:alpha>").into_bytes())
        .collect();
    let mut data = marked_text();
    for index in 0..60_usize {
        data.extend_from_slice(&records[index % 3]);
        data.extend_from_slice(&records[index % 5]);
        data.push(b'A' + u8::try_from(index % 7).unwrap());
    }
    data.extend_from_slice(&[b'x'; 40]);
    data.extend_from_slice(b"yzyzyzy");
    let far: Vec<u8> = (0..0x900_u32)
        .map(|index| u8::try_from((index * 7 + index / 13) & 0xff).unwrap())
        .collect();
    data.extend_from_slice(&far);
    data.extend_from_slice(&[0; 0x600]);
    data.extend_from_slice(&far[..0x300]);
    data.extend_from_slice(MARKER);
    let length = data.len().div_ceil(0x1000) * 0x1000;
    data.resize(length, 0);
    data
}

#[derive(Clone)]
pub struct Coded {
    pub properties: u8,
    pub stream: Vec<u8>,
    pub kinds: BTreeSet<&'static str>,
}

pub fn coded(data: &[u8], properties: (u32, u32, u32), end_mark: bool) -> Coded {
    let (literal_context, literal_position, position) = properties;
    let mut symbols = LzmaSymbols::with_properties(literal_context, literal_position, position);
    let mut seen: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    let mut remembered = 0;
    let mut at = 0;
    let mut kinds = BTreeSet::new();
    while at < data.len() {
        let longest = LONGEST_MATCH.min(data.len() - at);
        let (repeat, repeat_length) = longest_repeat(&symbols, data, at, longest);
        let (back, match_length) = longest_match(&seen, data, at, longest);
        let rep0 = symbols.distances()[0];
        let after_a_match = symbols.after_a_match();
        if repeat_length >= 2 && repeat_length + 1 >= match_length {
            kinds.insert(["repeat 0", "repeat 1", "repeat 2", "repeat 3"][repeat]);
            symbols.copied_repeat(repeat, repeat_length);
            at += repeat_length;
        } else if match_length >= 3 {
            kinds.insert(if back - 1 < 0x80 {
                "near match"
            } else {
                "far match"
            });
            symbols.copied_match(back - 1, match_length);
            at += match_length;
        } else if at > 0 && rep0 <= at && data[at - rep0] == data[at] {
            kinds.insert("short repeat");
            symbols.copied_short_rep();
            at += 1;
        } else {
            kinds.insert(if after_a_match {
                "matched literal"
            } else {
                "literal"
            });
            symbols.literal(data[at]);
            at += 1;
        }
        while remembered < at.min(data.len().saturating_sub(2)) {
            seen.entry(&data[remembered..remembered + 3])
                .or_default()
                .push(remembered);
            remembered += 1;
        }
    }
    if end_mark {
        symbols.end_marker();
    }
    assert_eq!(symbols.decoded(), data, "the stream decodes to its data");
    Coded {
        properties: symbols.properties(),
        stream: symbols.finish(),
        kinds,
    }
}

fn common(data: &[u8], at: usize, from: usize, longest: usize) -> usize {
    (0..longest)
        .take_while(|&step| data[at + step] == data[from + step])
        .count()
}

fn longest_repeat(symbols: &LzmaSymbols, data: &[u8], at: usize, longest: usize) -> (usize, usize) {
    let mut best = (0, 0);
    for (index, &back) in symbols.distances().iter().enumerate() {
        if back <= at {
            let length = common(data, at, at - back, longest);
            if length > best.1 {
                best = (index, length);
            }
        }
    }
    best
}

fn longest_match(
    seen: &BTreeMap<&[u8], Vec<usize>>,
    data: &[u8],
    at: usize,
    longest: usize,
) -> (usize, usize) {
    let mut best = (0, 0);
    if at + 3 > data.len() {
        return best;
    }
    if let Some(earlier) = seen.get(&data[at..at + 3]) {
        for &from in earlier.iter().rev().take(CANDIDATES_TRIED) {
            let length = common(data, at, from, longest);
            if length > best.1 {
                best = (at - from, length);
            }
        }
    }
    best
}

pub fn symbols_of(script: impl FnOnce(&mut LzmaSymbols)) -> Coded {
    let mut symbols = LzmaSymbols::new();
    script(&mut symbols);
    Coded {
        properties: symbols.properties(),
        stream: symbols.finish(),
        kinds: BTreeSet::new(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    AtTheLoader,
    ThroughAJump,
    ThroughAJumpNearTheEnd,
}

pub struct Nspack {
    pub coded: Coded,
    pub unpacked_length: u32,
    pub declared_first_length: Option<u32>,
    pub first_address: u32,
    pub image_base: u32,
    pub second_memory: u32,
    pub original_entry_point: u32,
    pub entry: Entry,
    pub zero_word_before_the_data: bool,
    pub first_section_has_bytes: bool,
    pub source_end: Option<u32>,
    pub declared_unpacked_length: Option<u32>,
    pub properties: Option<u8>,
    pub first_stream_byte: Option<u8>,
    pub jump_opcode: u8,
    pub stub: [u8; 13],
    pub data_distance: Option<u32>,
    pub stub_at: usize,
    pub second_bytes: Option<usize>,
    pub file_bytes: Option<usize>,
}

impl Nspack {
    pub fn of(data: &[u8]) -> Self {
        let unpacked_length = u32::try_from(data.len()).unwrap();
        Self::of_coded(coded(data, (3, 0, 2), false), unpacked_length)
    }

    pub fn of_coded(coded: Coded, unpacked_length: u32) -> Self {
        Self {
            coded,
            unpacked_length,
            declared_first_length: None,
            first_address: 0x1000,
            image_base: IMAGE_BASE,
            second_memory: 0x1_0000,
            original_entry_point: 0x1234,
            entry: Entry::AtTheLoader,
            zero_word_before_the_data: false,
            first_section_has_bytes: false,
            source_end: None,
            declared_unpacked_length: None,
            properties: None,
            first_stream_byte: None,
            jump_opcode: 0xe9,
            stub: STUB,
            data_distance: None,
            stub_at: STUB_AT,
            second_bytes: None,
            file_bytes: None,
        }
    }

    pub fn source_end(&self) -> u32 {
        self.source_end
            .unwrap_or_else(|| 13 + u32::try_from(self.coded.stream.len()).unwrap())
    }

    pub fn bytes(&self) -> Vec<u8> {
        let packer_data = self.packer_data();
        let skipped = if self.zero_word_before_the_data { 4 } else { 0 };
        let mapped = PACKER_DATA_AT + skipped + usize::try_from(self.source_end() | 0xff).unwrap();
        let mut second_bytes = self.second_bytes.unwrap_or_else(|| {
            mapped
                .max(PACKER_DATA_AT + packer_data.len())
                .max(self.stub_at + 0x300)
                .div_ceil(0x200)
                * 0x200
        });
        if self.entry == Entry::ThroughAJumpNearTheEnd {
            second_bytes += 0x200;
        }
        let second_address = self.first_address + self.unpacked_length;
        let second_at = HEADERS_BYTES
            + if self.first_section_has_bytes {
                0x200
            } else {
                0
            };
        let entry_from = if self.entry == Entry::ThroughAJump {
            JUMP_FROM
        } else {
            self.stub_at
        };
        let mut file = headers(
            [
                (
                    *b".nsp0\0\0\0",
                    self.first_address,
                    self.declared_first_length.unwrap_or(self.unpacked_length),
                    if self.first_section_has_bytes {
                        HEADERS_BYTES
                    } else {
                        0
                    },
                    if self.first_section_has_bytes {
                        0x200
                    } else {
                        0
                    },
                ),
                (
                    *b".nsp1\0\0\0",
                    second_address,
                    self.second_memory,
                    second_at,
                    second_bytes,
                ),
            ],
            second_address + u32::try_from(entry_from).unwrap(),
            second_at + second_bytes,
            self.image_base,
        );
        if self.first_section_has_bytes {
            let filler: Vec<u8> = (0..=255u8).cycle().take(0x200).collect();
            put(&mut file, HEADERS_BYTES, &filler);
        }
        let stub_address = second_address + u32::try_from(self.stub_at).unwrap();
        put(
            &mut file,
            second_at + self.stub_at,
            &self.stub_bytes(stub_address, second_bytes),
        );
        let stub_at = u32::try_from(second_at + self.stub_at).unwrap();
        let distance = self.data_distance.unwrap_or(
            u32::try_from(second_at + PACKER_DATA_AT)
                .unwrap()
                .wrapping_sub(stub_at),
        );
        put(
            &mut file,
            second_at + DISTANCE_WORD_AT,
            &distance.to_le_bytes(),
        );
        let mut placed = Vec::new();
        if self.zero_word_before_the_data {
            placed.extend_from_slice(&[0; 4]);
        }
        placed.extend_from_slice(&packer_data);
        put(&mut file, second_at + PACKER_DATA_AT, &placed);
        if self.entry == Entry::ThroughAJump {
            let jump = jump_to(
                second_address + u32::try_from(JUMP_FROM).unwrap(),
                stub_address,
            );
            put(&mut file, second_at + JUMP_FROM, &jump);
        }
        if self.entry == Entry::ThroughAJumpNearTheEnd {
            let at = file.len() - 180;
            let address = second_address + u32::try_from(at - second_at).unwrap();
            put(&mut file, at, &jump_to(address, stub_address));
            put(&mut file, 0x98 + 16, &address.to_le_bytes());
        }
        if let Some(length) = self.file_bytes {
            file.truncate(length);
        }
        file
    }

    fn packer_data(&self) -> Vec<u8> {
        let mut stream = self.coded.stream.clone();
        if let Some(first) = self.first_stream_byte {
            stream[0] = first;
        }
        let mut data = vec![self.properties.unwrap_or(self.coded.properties)];
        data.extend_from_slice(&0x10_0000_u32.to_le_bytes());
        data.extend_from_slice(&self.source_end().to_le_bytes());
        data.extend_from_slice(
            &self
                .declared_unpacked_length
                .unwrap_or(self.unpacked_length)
                .to_le_bytes(),
        );
        data.extend_from_slice(&stream);
        data
    }

    fn stub_bytes(&self, stub_address: u32, second_bytes: usize) -> Vec<u8> {
        let mut stub = self.stub.to_vec();
        stub.extend_from_slice(&[0x2b, 0xe8, 0x8d, 0xb5]);
        let loader_distance =
            0x54_u32.wrapping_sub(u32::try_from(self.stub_at - DISTANCE_WORD_AT).unwrap());
        stub.extend_from_slice(&loader_distance.to_le_bytes());
        stub.resize(ORIGINAL_ENTRY_JUMP_FROM_THE_STUB, 0x90);
        let jump_address = stub_address + u32::try_from(ORIGINAL_ENTRY_JUMP_FROM_THE_STUB).unwrap();
        stub.push(self.jump_opcode);
        stub.extend_from_slice(
            &self
                .original_entry_point
                .wrapping_sub(jump_address + 5)
                .to_le_bytes(),
        );
        stub.truncate(second_bytes - self.stub_at);
        stub
    }
}

fn jump_to(from: u32, to: u32) -> Vec<u8> {
    let mut jump = vec![0xe9];
    jump.extend_from_slice(&to.wrapping_sub(from + 5).to_le_bytes());
    jump
}

fn put(file: &mut [u8], at: usize, bytes: &[u8]) {
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

fn headers(
    sections: [([u8; 8], u32, u32, usize, usize); 2],
    entry: u32,
    length: usize,
    image_base: u32,
) -> Vec<u8> {
    let mut file = vec![0; length];
    file[..2].copy_from_slice(b"MZ");
    put(&mut file, 0x3c, &0x80_u32.to_le_bytes());
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x14c_u16.to_le_bytes());
    put(&mut file, 0x86, &2_u16.to_le_bytes());
    put(&mut file, 0x94, &0xe0_u16.to_le_bytes());
    put(&mut file, 0x96, &0x10f_u16.to_le_bytes());
    let optional = 0x98;
    put(&mut file, optional, &0x10b_u16.to_le_bytes());
    put(&mut file, optional + 16, &entry.to_le_bytes());
    put(&mut file, optional + 28, &image_base.to_le_bytes());
    put(&mut file, optional + 32, &0x1000_u32.to_le_bytes());
    put(&mut file, optional + 36, &0x200_u32.to_le_bytes());
    put(&mut file, optional + 40, &4_u16.to_le_bytes());
    put(&mut file, optional + 48, &4_u16.to_le_bytes());
    let image = sections
        .iter()
        .map(|&(_, address, memory, _, _)| address + memory)
        .max()
        .unwrap();
    put(
        &mut file,
        optional + 56,
        &image.next_multiple_of(0x1000).to_le_bytes(),
    );
    put(
        &mut file,
        optional + 60,
        &u32::try_from(HEADERS_BYTES).unwrap().to_le_bytes(),
    );
    put(&mut file, optional + 68, &2_u16.to_le_bytes());
    for (at, value) in [
        (72, 0x10_0000_u32),
        (76, 0x1000),
        (80, 0x10_0000),
        (84, 0x1000),
    ] {
        put(&mut file, optional + at, &value.to_le_bytes());
    }
    put(&mut file, optional + 92, &16_u32.to_le_bytes());
    let table = optional + 0xe0;
    for (index, &(name, address, memory, at, bytes)) in sections.iter().enumerate() {
        let entry = table + 40 * index;
        put(&mut file, entry, &name);
        put(&mut file, entry + 8, &memory.to_le_bytes());
        put(&mut file, entry + 12, &address.to_le_bytes());
        put(
            &mut file,
            entry + 16,
            &u32::try_from(bytes).unwrap().to_le_bytes(),
        );
        put(
            &mut file,
            entry + 20,
            &u32::try_from(at).unwrap().to_le_bytes(),
        );
        put(&mut file, entry + 36, &0xe000_0060_u32.to_le_bytes());
    }
    file
}
