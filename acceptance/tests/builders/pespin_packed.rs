use std::collections::HashMap;

use crate::fsg_packed;

pub const MARKER: &[u8] = b"DEBARSPINMARKER";
pub const ENTRY_BYTES: [u8; 10] = [0xe8, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x1c, 0x24, 0x83, 0xc3];
pub const PROGRAM_LENGTH: usize = 0x24;
pub const PROGRAM_END: u8 = 0xaa;
pub const LOADER_BYTES: u32 = 0x321b;
pub const ENTRY_OFFSET: u32 = 0x87;
pub const SECTIONS_ALIGNMENT: u32 = 0x1000;
pub const FILE_ALIGNMENT: usize = 0x200;

pub const MOVES_TO_EBX_AT: usize = 0xdb;
pub const FIRST_KEY_AT: usize = 0xdc;
pub const MOVES_TO_ECX_AT: usize = 0xe0;
pub const FIRST_LENGTH_AT: usize = 0xe1;
pub const FIRST_LENGTH: u32 = 0x11fe;
pub const FIRST_LAYER_AT: usize = 0x1fe5;
pub const STARTS_UNSPINNED_AT: usize = 0x1e0;
pub const PASSWORD_WORD_AT: usize = 0x1e1;
pub const SECOND_KEY_AT: usize = 0x26eb;
pub const SECOND_LENGTH_AT: usize = 0x26f0;
pub const SECOND_LENGTH: u32 = 0x5a0;
pub const SECOND_LAYER_AT: usize = 0x2d5;
const SECOND_MIXED_IN: u32 = 0x8c32_8834;
pub const CHECKED_LENGTH_COMPLEMENT_AT: usize = 0x429;
pub const CHECKSUMMED_KEY_AT: usize = 0x3217;
pub const SECTION_KEY_BITMAP_AT: usize = 0x3207;
const SECTION_MIXED_IN: u32 = 0xed43_af31;
pub const FOURTH_LENGTH_AT: usize = 0x644;
pub const FOURTH_LENGTH: u32 = 0x180;
pub const FOURTH_KEY_AT: usize = 0x650;
pub const FOURTH_LAYER_AT: usize = 0x28d3;
const FOURTH_MIXED_IN: u32 = 0xed43_af32;
pub const LOADER_PROGRAM_LENGTH_AT: usize = 0x28dd;
pub const LOADER_PROGRAM_LENGTH: u32 = 0x1a1;
pub const LOADER_PROGRAM_AT: usize = 0x28ec;
pub const LOADER_PROGRAMMED_AT: usize = 0x6d4;
pub const SECTION_PROGRAM_BITMAP_AT: usize = 0x6f1;
pub const SECTION_PROGRAM_AT: usize = 0x755;
pub const COMPRESSION_BITMAP_AT: usize = 0x3061;
pub const RESOURCES_AT: usize = 0x2fee;
const CHECKSUM_ADDEND: u32 = 0x7801_a108;

pub fn marked_text() -> Vec<u8> {
    let mut text = MARKER.to_vec();
    text.extend_from_slice(
        &b" PESpin case: the quick brown fox jumps over the lazy dog. ".repeat(3),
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

pub fn unmarked_text() -> Vec<u8> {
    b"plain section bytes, no marker here. ".repeat(8)
}

pub fn fsg_stream(payload: &[u8]) -> Vec<u8> {
    fsg_packed::stream(payload)
}

pub fn program(instructions: &[&[u8]]) -> Vec<u8> {
    let mut code: Vec<u8> = instructions.concat();
    assert!(code.len() <= PROGRAM_LENGTH, "{}", code.len());
    code.resize(PROGRAM_LENGTH, 0x90);
    code.push(PROGRAM_END);
    code
}

pub fn loader_program() -> Vec<u8> {
    program(&[
        &[0x34, 0x5a],
        &[0x02, 0xc1],
        &[0xc0, 0xc0, 0x03],
        &[0xfe, 0xc8],
        &[0xeb, 0x11, 0x22],
        &[0x2c, 0x07],
        &[0xf8],
    ])
}

pub fn section_program() -> Vec<u8> {
    program(&[
        &[0x2a, 0xc1],
        &[0x04, 0x33],
        &[0xc0, 0xc8, 0x05],
        &[0xfe, 0xc0],
        &[0x0a, 0x99],
        &[0x32, 0xc1],
        &[0xf9],
        &[0x34, 0xa5],
    ])
}

pub fn no_operations() -> Vec<u8> {
    program(&[])
}

pub fn executed(mut value: u8, count: u8, program: &[u8]) -> Option<u8> {
    let mut index = 0;
    while index < PROGRAM_LENGTH {
        let opcode = program[index];
        index += 1;
        let operand = program.get(index).copied();
        match opcode {
            0x90 | 0xf8 | 0xf9 => {}
            0x0a => index += 1,
            0xeb => index += 2,
            0x02 => {
                value = value.wrapping_add(count);
                index += 1;
            }
            0x2a => {
                value = value.wrapping_sub(count);
                index += 1;
            }
            0x32 => {
                value ^= count;
                index += 1;
            }
            0x04 => {
                value = value.wrapping_add(operand?);
                index += 1;
            }
            0x2c => {
                value = value.wrapping_sub(operand?);
                index += 1;
            }
            0x34 => {
                value ^= operand?;
                index += 1;
            }
            0xfe => {
                value = if operand? == 0xc0 {
                    value.wrapping_add(1)
                } else {
                    value.wrapping_sub(1)
                };
                index += 1;
            }
            0xc0 => {
                let left = operand? == 0xc0;
                let turns = u32::from(*program.get(index + 1)? & 7);
                value = if left {
                    value.rotate_left(turns)
                } else {
                    value.rotate_right(turns)
                };
                index += 2;
            }
            _ => return None,
        }
    }
    (index == PROGRAM_LENGTH && program.get(PROGRAM_LENGTH) == Some(&PROGRAM_END)).then_some(value)
}

fn inverse_of(program: &[u8], count: u8) -> [u8; 256] {
    let mut inverse = [0u8; 256];
    let mut seen = [false; 256];
    for value in 0..=255u8 {
        let made = executed(value, count, program).unwrap();
        assert!(!seen[usize::from(made)], "the program is not a bijection");
        seen[usize::from(made)] = true;
        inverse[usize::from(made)] = value;
    }
    inverse
}

pub fn programmed_in_reverse(plain: &[u8], program: &[u8]) -> Vec<u8> {
    let mut inverses: HashMap<u8, [u8; 256]> = HashMap::new();
    let length = plain.len();
    plain
        .iter()
        .enumerate()
        .map(|(step, &byte)| {
            let count = u8::try_from((length - step) & 0xff).unwrap();
            inverses
                .entry(count)
                .or_insert_with(|| inverse_of(program, count))[usize::from(byte)]
        })
        .collect()
}

pub fn key_stream(mut key: u32, length: usize, mixed_in: u32, mixes_on_odd: bool) -> Vec<u8> {
    (0..length)
        .map(|_| {
            let odd = key & 1 == 1;
            key >>= 1;
            if odd == mixes_on_odd {
                key ^= mixed_in;
            }
            key.to_le_bytes()[0]
        })
        .collect()
}

pub fn xored(bytes: &mut [u8], at: usize, stream: &[u8]) {
    for (byte, key) in bytes[at..at + stream.len()].iter_mut().zip(stream) {
        *byte ^= key;
    }
}

pub fn checksum(bytes: &[u8]) -> u32 {
    let (mut low, mut high) = (u32::MAX, u32::MAX);
    for &byte in bytes {
        low ^= u32::from(byte) << 8;
        low = (low >> 3) & 0x1fff_ffff;
        for _ in 0..4 {
            low ^= (high >> 8) & 0xff;
            low = low.wrapping_add(CHECKSUM_ADDEND);
            low ^= high;
            low = low.rotate_right(high & 31);
            std::mem::swap(&mut low, &mut high);
        }
    }
    high
}

pub fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

pub fn put(file: &mut [u8], at: usize, bytes: &[u8]) {
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

fn rounded_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn as_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

pub struct TableEntry {
    pub name: Vec<u8>,
    pub address: u32,
    pub memory: u32,
    pub at: usize,
    pub bytes: usize,
}

pub fn executable(
    length: usize,
    table: &[TableEntry],
    entry_point: u32,
    image_base: u32,
    headers: usize,
) -> Vec<u8> {
    let mut file = vec![0; length];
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
    put(&mut file, optional + 16, &word(entry_point));
    put(&mut file, optional + 28, &word(image_base));
    put(&mut file, optional + 32, &word(SECTIONS_ALIGNMENT));
    put(&mut file, optional + 36, &word(as_u32(FILE_ALIGNMENT)));
    put(&mut file, optional + 40, &4_u16.to_le_bytes());
    put(&mut file, optional + 48, &4_u16.to_le_bytes());
    let image_end = table
        .iter()
        .map(|entry| u64::from(entry.address) + u64::from(entry.memory))
        .max()
        .unwrap();
    put(
        &mut file,
        optional + 56,
        &word(u32::try_from(image_end.next_multiple_of(0x1000)).unwrap()),
    );
    put(&mut file, optional + 60, &word(as_u32(headers)));
    put(&mut file, optional + 68, &2_u16.to_le_bytes());
    for (index, value) in [0x1_0000, 0x1000, 0x1_0000, 0x1000].into_iter().enumerate() {
        put(&mut file, optional + 72 + 4 * index, &word(value));
    }
    put(&mut file, optional + 92, &word(16));
    let first_entry = optional + 0xe0;
    assert!(first_entry + 40 * table.len() <= headers);
    for (index, entry) in table.iter().enumerate() {
        let at = first_entry + 40 * index;
        let mut name = entry.name.clone();
        name.resize(8, 0);
        put(&mut file, at, &name);
        for (field, value) in [
            entry.memory,
            entry.address,
            as_u32(entry.bytes),
            as_u32(entry.at),
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut file, at + 8 + 4 * field, &word(value));
        }
        put(&mut file, at + 36, &word(0x6000_0020));
    }
    file
}

#[derive(Clone, Default)]
pub struct SpinSection {
    pub plain: Vec<u8>,
    pub address: Option<u32>,
    pub memory: Option<u32>,
    pub at: Option<usize>,
    pub bytes: Option<usize>,
    pub keyed: bool,
    pub programmed: bool,
    pub compressed: bool,
    pub stored: Option<Vec<u8>>,
    pub name: Option<Vec<u8>>,
}

impl SpinSection {
    pub fn of(plain: &[u8]) -> Self {
        Self {
            plain: plain.to_vec(),
            ..Self::default()
        }
    }

    pub fn keyed(plain: &[u8]) -> Self {
        Self {
            keyed: true,
            ..Self::of(plain)
        }
    }

    pub fn compressed(payload: &[u8], memory: u32) -> Self {
        Self {
            compressed: true,
            memory: Some(memory),
            ..Self::of(&fsg_stream(payload))
        }
    }

    pub fn empty(memory: u32) -> Self {
        Self {
            memory: Some(memory),
            bytes: Some(0),
            ..Self::default()
        }
    }

    pub fn stored_at(at: usize, stored: &[u8], bytes: usize, memory: u32) -> Self {
        Self {
            at: Some(at),
            bytes: Some(bytes),
            memory: Some(memory),
            stored: Some(stored.to_vec()),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy)]
pub enum Checksummed {
    UpToTheKey,
    Over(usize),
    ComplementOnly(u32),
}

pub struct Spin {
    pub sections: Vec<SpinSection>,
    pub entry_offset: u32,
    pub first_key: u8,
    pub second_key: u32,
    pub section_key: u32,
    pub fourth_key: u32,
    pub loader_program: Vec<u8>,
    pub section_program: Vec<u8>,
    pub keyed_bitmap: Option<u32>,
    pub programmed_bitmap: Option<u32>,
    pub compressed_bitmap: Option<u32>,
    pub resources: u32,
    pub checksummed: Checksummed,
    pub fields: Vec<(usize, Vec<u8>)>,
    pub raw_fields: Vec<(usize, Vec<u8>)>,
    pub headers: usize,
    pub first_address: u32,
    pub loader_address: Option<u32>,
    pub loader_bytes: Option<usize>,
    pub loader_at: Option<usize>,
    pub entry_point: Option<u32>,
    pub entry: Option<Vec<u8>>,
    pub loader_program_inverted: bool,
    pub image_base: u32,
}

struct Placed {
    section: SpinSection,
    address: u32,
    memory: u32,
    at: usize,
    bytes: usize,
}

impl Spin {
    pub fn of(sections: Vec<SpinSection>) -> Self {
        Self {
            sections,
            entry_offset: ENTRY_OFFSET,
            first_key: 0x91,
            second_key: 0x47b3_f061,
            section_key: 0x3523_a0f5,
            fourth_key: 0x43a8_06db,
            loader_program: loader_program(),
            section_program: section_program(),
            keyed_bitmap: None,
            programmed_bitmap: None,
            compressed_bitmap: None,
            resources: 0,
            checksummed: Checksummed::UpToTheKey,
            fields: Vec::new(),
            raw_fields: Vec::new(),
            headers: 0x400,
            first_address: 0x1000,
            loader_address: None,
            loader_bytes: None,
            loader_at: None,
            entry_point: None,
            entry: None,
            loader_program_inverted: true,
            image_base: 0x40_0000,
        }
    }

    fn placed(&self) -> (Vec<Placed>, usize, u32) {
        let mut placed = Vec::new();
        let mut at = self.headers;
        let mut address = self.first_address;
        for section in &self.sections {
            let bytes = section
                .bytes
                .unwrap_or_else(|| rounded_up(section.plain.len(), FILE_ALIGNMENT));
            let section_at = section.at.unwrap_or(at);
            let memory = section
                .memory
                .unwrap_or_else(|| as_u32(rounded_up(bytes.max(1), 0x1000)));
            let section_address = section.address.unwrap_or(address);
            at = at.max(section_at + bytes);
            address = address.max(section_address + memory.next_multiple_of(0x1000));
            placed.push(Placed {
                section: section.clone(),
                address: section_address,
                memory,
                at: section_at,
                bytes,
            });
        }
        (placed, at, address)
    }

    fn bitmap(placed: &[Placed], chosen: Option<u32>, named: fn(&SpinSection) -> bool) -> u32 {
        chosen.unwrap_or_else(|| {
            placed
                .iter()
                .take(32)
                .enumerate()
                .filter(|(_, placed)| named(&placed.section))
                .map(|(index, _)| 1 << index)
                .sum()
        })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let (placed, sections_end, next_address) = self.placed();
        let loader_at = self
            .loader_at
            .unwrap_or_else(|| rounded_up(sections_end, FILE_ALIGNMENT));
        let loader_address = self.loader_address.unwrap_or(next_address);
        let offset = usize::try_from(self.entry_offset).unwrap();
        let loader_bytes = self.loader_bytes.unwrap_or_else(|| {
            rounded_up(
                offset + usize::try_from(LOADER_BYTES).unwrap() + 1 + 0x40,
                FILE_ALIGNMENT,
            )
        });
        let length = loader_at + loader_bytes;
        let checksum_length = match self.checksummed {
            Checksummed::UpToTheKey => Some(loader_at + offset + CHECKSUMMED_KEY_AT - 1),
            Checksummed::Over(length) => Some(length),
            Checksummed::ComplementOnly(_) => None,
        };
        let complement = match self.checksummed {
            Checksummed::ComplementOnly(complement) => complement,
            Checksummed::UpToTheKey | Checksummed::Over(_) => {
                as_u32(length - checksum_length.unwrap())
            }
        };

        let mut loader = vec![0; loader_bytes];
        let mut entry = vec![0x90; 4];
        entry.extend_from_slice(&ENTRY_BYTES);
        put(&mut loader, offset, self.entry.as_ref().unwrap_or(&entry));
        let at = |field: usize| offset + field;
        loader[at(MOVES_TO_EBX_AT)] = 0xbb;
        loader[at(FIRST_KEY_AT)] = self.first_key;
        loader[at(MOVES_TO_ECX_AT)] = 0xb9;
        put(&mut loader, at(FIRST_LENGTH_AT), &word(FIRST_LENGTH));
        loader[at(STARTS_UNSPINNED_AT)] = 0xb8;
        put(&mut loader, at(SECOND_KEY_AT), &word(self.second_key));
        put(&mut loader, at(SECOND_LENGTH_AT), &word(SECOND_LENGTH));
        put(
            &mut loader,
            at(CHECKED_LENGTH_COMPLEMENT_AT),
            &word(complement),
        );
        let keyed = Self::bitmap(&placed, self.keyed_bitmap, |section| section.keyed);
        let programmed = Self::bitmap(&placed, self.programmed_bitmap, |section| {
            section.programmed
        });
        let compressed = Self::bitmap(&placed, self.compressed_bitmap, |section| {
            section.compressed
        });
        put(&mut loader, at(SECTION_KEY_BITMAP_AT), &word(keyed));
        put(&mut loader, at(FOURTH_LENGTH_AT), &word(FOURTH_LENGTH));
        put(&mut loader, at(FOURTH_KEY_AT), &word(self.fourth_key));
        put(
            &mut loader,
            at(LOADER_PROGRAM_LENGTH_AT),
            &word(LOADER_PROGRAM_LENGTH),
        );
        put(&mut loader, at(LOADER_PROGRAM_AT), &self.loader_program);
        put(
            &mut loader,
            at(SECTION_PROGRAM_BITMAP_AT),
            &word(programmed),
        );
        put(&mut loader, at(SECTION_PROGRAM_AT), &self.section_program);
        put(&mut loader, at(COMPRESSION_BITMAP_AT), &word(compressed));
        put(&mut loader, at(RESOURCES_AT), &word(self.resources));
        for (field, bytes) in &self.fields {
            put(&mut loader, at(*field), bytes);
        }
        if self.loader_program_inverted {
            let start = at(LOADER_PROGRAMMED_AT);
            let end = start + usize::try_from(LOADER_PROGRAM_LENGTH).unwrap();
            let program =
                loader[at(LOADER_PROGRAM_AT)..=at(LOADER_PROGRAM_AT) + PROGRAM_LENGTH].to_vec();
            let inverted = programmed_in_reverse(&loader[start..end], &program);
            put(&mut loader, start, &inverted);
        }
        let fourth = key_stream(
            self.fourth_key,
            usize::try_from(FOURTH_LENGTH).unwrap(),
            FOURTH_MIXED_IN,
            true,
        );
        xored(&mut loader, at(FOURTH_LAYER_AT), &fourth);
        let second = key_stream(
            self.second_key,
            usize::try_from(SECOND_LENGTH).unwrap(),
            SECOND_MIXED_IN,
            true,
        );
        xored(&mut loader, at(SECOND_LAYER_AT), &second);
        let first_length = usize::try_from(FIRST_LENGTH).unwrap();
        let top = at(FIRST_LAYER_AT) + first_length - 1;
        let mut key = self.first_key;
        for below in 0..first_length {
            loader[top - below] ^= key;
            key = key.wrapping_sub(1);
        }
        for (field, bytes) in &self.raw_fields {
            put(&mut loader, at(*field), bytes);
        }

        let entry_point = self
            .entry_point
            .unwrap_or(loader_address + self.entry_offset);
        let mut table: Vec<TableEntry> = placed
            .iter()
            .enumerate()
            .map(|(index, placed)| TableEntry {
                name: placed
                    .section
                    .name
                    .clone()
                    .unwrap_or_else(|| format!(".sec{index}").into_bytes()),
                address: placed.address,
                memory: placed.memory,
                at: placed.at,
                bytes: placed.bytes,
            })
            .collect();
        table.push(TableEntry {
            name: b".spin".to_vec(),
            address: loader_address,
            memory: as_u32(rounded_up(loader_bytes, 0x1000)),
            at: loader_at,
            bytes: loader_bytes,
        });
        let mut file = executable(length, &table, entry_point, self.image_base, self.headers);
        for placed in &placed {
            if let Some(stored) = &placed.section.stored {
                put(&mut file, placed.at, stored);
                continue;
            }
            let mut data = placed.section.plain.clone();
            data.resize(placed.bytes, 0);
            if placed.section.programmed {
                data = programmed_in_reverse(&data, &self.section_program);
            }
            if placed.section.keyed {
                let stream = key_stream(self.section_key, data.len(), SECTION_MIXED_IN, false);
                xored(&mut data, 0, &stream);
            }
            put(&mut file, placed.at, &data);
        }
        put(&mut file, loader_at, &loader);
        let key_at = loader_at + at(CHECKSUMMED_KEY_AT);
        let stored_key = match checksum_length {
            Some(checked) if checked < length => {
                assert!(checked <= key_at);
                self.section_key.wrapping_add(checksum(&file[..checked]))
            }
            Some(_) | None => self.section_key,
        };
        put(&mut file, key_at, &word(stored_key));
        file
    }
}

pub fn section_key_stream(length: usize) -> Vec<u8> {
    key_stream(0x3523_a0f5, length, SECTION_MIXED_IN, false)
}

pub fn numbered_sections(count: usize) -> Vec<SpinSection> {
    (0..count)
        .map(|index| {
            let mut plain = index.to_string().into_bytes();
            plain.extend_from_slice(&[b'.'; 30]);
            SpinSection {
                memory: Some(0x1000),
                ..SpinSection::of(&plain)
            }
        })
        .collect()
}

pub fn one_section(file: &[u8]) -> Vec<u8> {
    let mut file = file.to_vec();
    put(&mut file, 0x86, &1_u16.to_le_bytes());
    let table = 0x178;
    let second: Vec<u8> = file[table + 40..table + 80].to_vec();
    put(&mut file, table, &second);
    put(&mut file, table + 40, &[0; 40]);
    file
}

pub fn wrapping_entry_test(entry_offset: u32, with_fixed_fields: bool) -> Vec<u8> {
    let table = [
        TableEntry {
            name: b".sec0".to_vec(),
            address: 0x1000,
            memory: 0x1000,
            at: 0x400,
            bytes: 0x200,
        },
        TableEntry {
            name: b".spin".to_vec(),
            address: 0x3000,
            memory: 0x1000,
            at: 0x600,
            bytes: 0x400,
        },
    ];
    let mut file = executable(
        0x600 + 0x213,
        &table,
        0x3000 + entry_offset,
        0x40_0000,
        0x400,
    );
    let entry = 0x600 + usize::try_from(entry_offset).unwrap();
    put(&mut file, entry, &[0x90; 4]);
    put(&mut file, entry + 4, &ENTRY_BYTES);
    if with_fixed_fields {
        file[entry + MOVES_TO_EBX_AT] = 0xbb;
        file[entry + MOVES_TO_ECX_AT] = 0xb9;
        put(&mut file, entry + FIRST_LENGTH_AT, &word(FIRST_LENGTH));
    }
    file
}

pub fn sections_programmed_over_the_whole_file(filler: usize) -> Spin {
    let loader_at = 0x800 + filler;
    let length = loader_at + 0x3400;
    let mut sections = vec![SpinSection::empty(0)];
    for _ in 0..31 {
        sections.push(SpinSection::stored_at(
            0,
            &[],
            length,
            as_u32(rounded_up(length, 0x1000)),
        ));
    }
    sections.push(SpinSection {
        at: Some(0x800),
        bytes: Some(filler),
        stored: Some(vec![0; filler]),
        ..SpinSection::default()
    });
    let mut spin = Spin::of(sections);
    spin.headers = 0x800;
    spin.section_program = no_operations();
    spin.keyed_bitmap = Some(0);
    spin.programmed_bitmap = Some(0xffff_fffe);
    spin.compressed_bitmap = Some(1);
    spin.checksummed = Checksummed::Over(0);
    spin.loader_at = Some(loader_at);
    spin
}
