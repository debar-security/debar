use crate::fsg_packed::stream;
use crate::lzma_symbols::LzmaSymbols;
use crate::nspack_packed::coded;

pub const IMAGE_BASE: u32 = 0x40_0000;
pub const MARKER: &[u8] = b"DEBARMEWMARKER";
pub const UNPACKED_LENGTH: u32 = 0x4000;
pub const IMAGE_ADDRESS: u32 = 0x1000;
pub const LZMA_PROCEDURE_AT: u32 = 0x8000;
pub const LZMA_TABLE_AT: i64 = 0x9000;
const PACKED_ROOM: u32 = 0x10000;
const PACKED_AT: u32 = 0x200;
const HEADER_OFFSET: u32 = 0x1c;
const LOADER_AT: u32 = 0x154;
const LOADER_BYTES: usize = 0xb0;
const LZMA_CALL_AT: usize = 0x7b;
const LZMA_CALL_RETURNS_TO: u32 = 0x80;
const ENTRY_TAIL: usize = 200;
const SECTION_TABLE_AT: usize = 0x104;
const OPTIONAL_HEADER_AT: usize = 0x24;
const SPECIAL_TAG: u8 = 0x50;
const NORMAL_TAG: u8 = 0x90;

pub fn marked_text() -> Vec<u8> {
    let mut text = MARKER.to_vec();
    text.extend_from_slice(&b" MEW case: the quick brown fox jumps over the lazy dog. ".repeat(3));
    text.extend_from_slice(&[0; 40]);
    text.extend_from_slice(b"abcabcabcabcabcabc");
    for _ in 0..2 {
        text.extend(0..64u8);
    }
    text.extend_from_slice(MARKER);
    text.extend_from_slice(b" end.");
    text
}

#[derive(Clone)]
pub struct Section {
    pub name: &'static [u8],
    pub address: u32,
    pub room: u32,
    pub at: u32,
    pub length: u32,
}

#[derive(Clone)]
pub struct Mew {
    pub passes: Vec<(u32, Vec<u8>)>,
    pub lzma_data: Option<Vec<u8>>,
    pub call: Option<u32>,
    pub unpacked_length: u32,
    pub packed_room: u32,
    pub declared_packed_room: Option<u32>,
    pub image_address: u32,
    pub header_offset: u32,
    pub original_entry: u32,
    pub loader_at: u32,
    pub header_address: Option<u32>,
    pub packed_at: u32,
    pub packed_length: Option<u32>,
    pub section_alignment: u32,
    pub entry_tail: usize,
    pub file_length: Option<usize>,
    pub before: Option<Section>,
    pub image_base: u32,
    pub entry_first: bool,
}

impl Mew {
    pub fn of(passes: &[(u32, &[u8])]) -> Self {
        Self::of_streams(
            passes
                .iter()
                .map(|&(destination, payload)| (destination, stream(payload)))
                .collect(),
        )
    }

    pub fn of_streams(passes: Vec<(u32, Vec<u8>)>) -> Self {
        Self {
            passes,
            lzma_data: None,
            call: None,
            unpacked_length: UNPACKED_LENGTH,
            packed_room: PACKED_ROOM,
            declared_packed_room: None,
            image_address: IMAGE_ADDRESS,
            header_offset: HEADER_OFFSET,
            original_entry: IMAGE_BASE + 0x1234,
            loader_at: LOADER_AT,
            header_address: None,
            packed_at: PACKED_AT,
            packed_length: None,
            section_alignment: 0x1000,
            entry_tail: ENTRY_TAIL,
            file_length: None,
            before: None,
            image_base: IMAGE_BASE,
            entry_first: false,
        }
    }

    pub fn lzma(blocks: &[Vec<u8>], variant: Variant) -> Self {
        Self::lzma_with(
            blocks,
            variant,
            UNPACKED_LENGTH,
            LZMA_TABLE_AT,
            LZMA_PROCEDURE_AT,
        )
    }

    pub fn lzma_with(
        blocks: &[Vec<u8>],
        variant: Variant,
        unpacked_length: u32,
        table_at: i64,
        procedure_past_the_room: u32,
    ) -> Self {
        let tag = match variant {
            Variant::Special(_) => SPECIAL_TAG,
            Variant::Normal => NORMAL_TAG,
        };
        let procedure_at = unpacked_length + procedure_past_the_room;
        let mut procedure = b"MEWPROC!".to_vec();
        procedure.push(tag);
        procedure.extend_from_slice(b"LZMA-DECODER-STAND-IN");
        let table_address = i64::from(IMAGE_BASE + IMAGE_ADDRESS + unpacked_length) + table_at;
        let mut packed = Self::of(&[(procedure_at, &procedure)]);
        packed.unpacked_length = unpacked_length;
        packed.lzma_data = Some(lzma_data(
            blocks,
            u32::try_from(table_address).unwrap(),
            variant,
        ));
        packed.call = Some(call_to(IMAGE_ADDRESS + procedure_at, LOADER_AT));
        packed
    }

    pub fn packed_address(&self) -> u32 {
        self.image_address + self.unpacked_length
    }

    pub fn bytes(&self) -> Vec<u8> {
        let packed_address = self.packed_address();
        let mut body = vec![0u8; usize::try_from(self.header_offset).unwrap()];
        body.extend_from_slice(&0x1234_5678_u32.to_le_bytes());
        body.extend_from_slice(&self.original_entry.to_le_bytes());
        for (destination, stream) in &self.passes {
            body.extend_from_slice(
                &(self.image_base + self.image_address + destination).to_le_bytes(),
            );
            body.extend_from_slice(stream);
        }
        body.extend_from_slice(&0u32.to_le_bytes());
        if let Some(data) = &self.lzma_data {
            body.extend_from_slice(data);
        }
        let entry_at = if self.entry_first {
            body[0] = 0xe9;
            0
        } else {
            let at = body.len() + 0x10;
            body.extend_from_slice(&[0; 0x10]);
            body.push(0xe9);
            body.extend_from_slice(&[0; 4]);
            body.extend(std::iter::repeat_n(0xcc, self.entry_tail));
            at
        };
        let entry_address = packed_address + u32::try_from(entry_at).unwrap();
        let displacement = self.loader_at.wrapping_sub(entry_address + 5);
        body[entry_at + 1..entry_at + 5].copy_from_slice(&displacement.to_le_bytes());
        let packed_length = self
            .packed_length
            .unwrap_or_else(|| round_up(u32::try_from(body.len()).unwrap(), 0x200));
        let mut sections = Vec::new();
        sections.extend(self.before.clone());
        sections.push(Section {
            name: b"MEW",
            address: self.image_address,
            room: self.unpacked_length,
            at: 0,
            length: 0,
        });
        sections.push(Section {
            name: b"\x02\xd2u\xdb\x8a\x16\xeb\xd4",
            address: packed_address,
            room: self.declared_packed_room.unwrap_or(self.packed_room),
            at: self.packed_at,
            length: packed_length,
        });
        let packed_at = usize::try_from(self.packed_at).unwrap();
        let length = self.file_length.unwrap_or(
            packed_at
                + usize::try_from(round_up(u32::try_from(body.len()).unwrap(), 0x200)).unwrap(),
        );
        let mut file = pe_headers(
            length.max(packed_at + body.len()),
            &sections,
            entry_address,
            self.image_base,
            self.section_alignment,
        );
        file[packed_at..packed_at + body.len()].copy_from_slice(&body);
        file.truncate(length);
        self.loader_written(&mut file, packed_address);
        file
    }

    fn loader_written(&self, file: &mut [u8], packed_address: u32) {
        let mut loader = [0u8; LOADER_BYTES];
        loader[0] = 0xbe;
        let header_address = self
            .header_address
            .unwrap_or(self.image_base + packed_address + self.header_offset);
        loader[1..5].copy_from_slice(&header_address.to_le_bytes());
        if let Some(call) = self.call {
            loader[LZMA_CALL_AT] = 0xe8;
            loader[LZMA_CALL_AT + 1..LZMA_CALL_AT + 5].copy_from_slice(&call.to_le_bytes());
        }
        let loader_at = usize::try_from(self.loader_at).unwrap();
        for (offset, &byte) in loader.iter().enumerate() {
            let read =
                (1..5).contains(&offset) || (LZMA_CALL_AT..LZMA_CALL_AT + 5).contains(&offset);
            if read && loader_at + offset < file.len() {
                file[loader_at + offset] = byte;
            }
        }
    }
}

pub fn pe_headers(
    length: usize,
    sections: &[Section],
    entry_address: u32,
    image_base: u32,
    section_alignment: u32,
) -> Vec<u8> {
    let mut file = vec![0u8; length];
    file[0..2].copy_from_slice(b"MZ");
    file[0x0c..0x10].copy_from_slice(b"PE\0\0");
    put16(&mut file, 0x10, 0x14c);
    put16(&mut file, 0x12, u16::try_from(sections.len()).unwrap());
    put16(&mut file, 0x20, 0xe0);
    put16(&mut file, 0x22, 0x10f);
    let optional = OPTIONAL_HEADER_AT;
    put16(&mut file, optional, 0x10b);
    put32(&mut file, optional + 16, entry_address);
    put32(&mut file, optional + 24, 0x0c);
    put32(&mut file, optional + 28, image_base);
    put32(&mut file, optional + 32, section_alignment);
    put32(&mut file, optional + 36, 0x200);
    put16(&mut file, optional + 40, 4);
    put16(&mut file, optional + 48, 4);
    let image_end = sections
        .iter()
        .map(|section| section.address + section.room)
        .max()
        .unwrap();
    put32(&mut file, optional + 56, round_up(image_end, 0x1000));
    put32(&mut file, optional + 60, 0x200);
    put16(&mut file, optional + 68, 2);
    for (index, value) in [0x10_0000, 0x1000, 0x10_0000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put32(&mut file, optional + 72 + 4 * index, value);
    }
    put32(&mut file, optional + 92, 16);
    for (index, section) in sections.iter().enumerate() {
        let at = SECTION_TABLE_AT + 40 * index;
        file[at..at + section.name.len()].copy_from_slice(section.name);
        put32(&mut file, at + 8, section.room);
        put32(&mut file, at + 12, section.address);
        put32(&mut file, at + 16, section.length);
        put32(&mut file, at + 20, section.at);
        put32(&mut file, at + 36, 0xe000_0060);
    }
    file
}

#[derive(Clone, Copy)]
pub enum Variant {
    Normal,
    Special(u32),
}

pub fn call_to(procedure_address: u32, loader_at: u32) -> u32 {
    procedure_address.wrapping_sub(loader_at + LZMA_CALL_RETURNS_TO)
}

pub fn lzma_data(blocks: &[Vec<u8>], table_address: u32, variant: Variant) -> Vec<u8> {
    let mut data = Vec::new();
    if let Variant::Special(call_fix_length) = variant {
        data.extend_from_slice(&call_fix_length.to_le_bytes());
    }
    data.extend_from_slice(&table_address.to_le_bytes());
    for block in blocks {
        data.extend_from_slice(block);
    }
    if matches!(variant, Variant::Normal) {
        data.extend_from_slice(&[0; 16]);
    }
    data
}

pub fn block(
    length: u32,
    destination_offset: u32,
    stream: &[u8],
    stream_length: Option<u32>,
) -> Vec<u8> {
    let mut block = length.to_le_bytes().to_vec();
    block.extend_from_slice(&(IMAGE_BASE + IMAGE_ADDRESS + destination_offset).to_le_bytes());
    block.extend_from_slice(
        &stream_length
            .unwrap_or_else(|| u32::try_from(stream.len()).unwrap())
            .to_le_bytes(),
    );
    block.push(0x5d);
    block.extend_from_slice(stream);
    block
}

pub fn lzma_stream(data: &[u8]) -> Vec<u8> {
    coded(data, (4, 0, 2), false).stream
}

pub fn lzma_symbols(script: impl FnOnce(&mut LzmaSymbols)) -> Vec<u8> {
    let mut symbols = LzmaSymbols::with_properties(4, 0, 2);
    script(&mut symbols);
    symbols.finish()
}

pub fn calls_stored(data: &[u8]) -> Vec<u8> {
    let mut stored = data.to_vec();
    let mut at = 0;
    while at + 5 < data.len() {
        if stored[at] == 0xe8 || stored[at] == 0xe9 {
            let operand = u32::from_le_bytes(stored[at + 1..at + 5].try_into().unwrap());
            let position = u32::try_from(at + 1).unwrap();
            stored[at + 1..at + 5].copy_from_slice(&operand.wrapping_add(position).to_be_bytes());
            at += 4;
        }
        at += 1;
    }
    stored
}

pub fn calls() -> Vec<u8> {
    let mut data = marked_text();
    for index in 0..40u32 {
        data.extend_from_slice(&[0x55, 0x8b, 0xec, 0xe8]);
        data.extend_from_slice(&(0x100 * index + 7).to_le_bytes());
        data.extend_from_slice(&[0x5d, 0xc3, 0xe9]);
        data.extend_from_slice(&(0x10000 - index).to_le_bytes());
        data.push(0x90);
    }
    data.extend_from_slice(MARKER);
    data
}

pub fn round_up(value: u32, alignment: u32) -> u32 {
    value.div_ceil(alignment) * alignment
}

fn put16(file: &mut [u8], at: usize, value: u16) {
    file[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(file: &mut [u8], at: usize, value: u32) {
    file[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
