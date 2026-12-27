pub const PARITE: &str = "Heuristics.W32.Parite.B";
pub const KRIZ: &str = "Heuristics.W32.Kriz";
pub const MAGISTR_A: &str = "Heuristics.W32.Magistr.A";
pub const MAGISTR_A_DAMAGED: &str = "Heuristics.W32.Magistr.A.dam";
pub const MAGISTR_B: &str = "Heuristics.W32.Magistr.B";
pub const MAGISTR_B_DAMAGED: &str = "Heuristics.W32.Magistr.B.dam";
pub const POLIPOS: &str = "Heuristics.W32.Polipos.A";

const NEW_HEADER_AT: usize = 0x80;
const OPTIONAL_HEADER_AT: usize = NEW_HEADER_AT + 24;
const SECTION_TABLE_AT: usize = OPTIONAL_HEADER_AT + 0xe0;
const PROGRAM: u16 = 0x0102;
const LIBRARY: u16 = 0x2102;
const CODE: u32 = 0x6000_0020;
const WRITABLE: u32 = 0xe000_0020;
const FLAGS_OF_POLIPOS: u32 = 0xe000_0060;
const CALL_OF_MAGISTR_A: [u8; 5] = [0xe8, 0x2c, 0x61, 0, 0];
const CALL_OF_MAGISTR_B: [u8; 5] = [0xe8, 0x04, 0x72, 0, 0];
const SEARCHED_FOR_MAGISTR: usize = 4096;
const POLIPOS_AT: u32 = 0x20_0000;
const POLIPOS_IN_THE_FILE: usize = 0x1600;
const PROLOGUE_OF_POLIPOS: [u8; 4] = [0x55, 0x8b, 0xec, 0x60];
const ALIGNMENT_WRAPPING_A_SIZE: u32 = 0x8000_0001;

#[derive(Clone)]
struct Section {
    address: u32,
    in_memory: u32,
    at: u32,
    bytes: u32,
    flags: u32,
}

const fn section(address: u32, in_memory: u32, at: u32, bytes: u32, flags: u32) -> Section {
    Section {
        address,
        in_memory,
        at,
        bytes,
        flags,
    }
}

#[derive(Clone)]
pub struct Marked {
    sections: Vec<Section>,
    entry_point: u32,
    file_alignment: u32,
    characteristics: u16,
    wide: bool,
    stack: u32,
    length: usize,
    planted: Vec<(usize, Vec<u8>)>,
}

impl Marked {
    fn of(sections: Vec<Section>, entry_point: u32) -> Self {
        let length = sections.iter().map(|it| it.at + it.bytes).max().unwrap();
        Self {
            sections,
            entry_point,
            file_alignment: 0x200,
            characteristics: PROGRAM,
            wide: false,
            stack: 0x10_0000,
            length: usize::try_from(length).unwrap(),
            planted: Vec::new(),
        }
    }

    fn planting(mut self, at: usize, bytes: &[u8]) -> Self {
        self.planted.push((at, bytes.to_vec()));
        self
    }

    pub const fn made_a_library(mut self) -> Self {
        self.characteristics = LIBRARY;
        self
    }

    pub const fn made_64_bit(mut self) -> Self {
        self.wide = true;
        self
    }

    pub const fn cut_to(mut self, length: usize) -> Self {
        self.length = length;
        self
    }

    pub fn with_its_last_section_read_only(mut self) -> Self {
        self.sections.last_mut().unwrap().flags = 0x4000_0040;
        self
    }

    pub const fn with_a_stack_of(mut self, stack: u32) -> Self {
        self.stack = stack;
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0; self.length];
        let mut put = |at: usize, field: &[u8]| bytes[at..at + field.len()].copy_from_slice(field);
        put(0, b"MZ");
        put(0x3c, &u32::try_from(NEW_HEADER_AT).unwrap().to_le_bytes());
        put(NEW_HEADER_AT, b"PE\0\0\x4c\x01");
        let sections = u16::try_from(self.sections.len()).unwrap();
        put(NEW_HEADER_AT + 6, &sections.to_le_bytes());
        put(NEW_HEADER_AT + 20, &0xe0_u16.to_le_bytes());
        put(NEW_HEADER_AT + 22, &self.characteristics.to_le_bytes());
        let magic: u16 = if self.wide { 0x20b } else { 0x10b };
        put(OPTIONAL_HEADER_AT, &magic.to_le_bytes());
        for (at, field) in [
            (16, self.entry_point),
            (28, 0x40_0000),
            (32, 0x1000),
            (36, self.file_alignment),
            (56, 0x100_0000),
            (60, 0x400),
            (68, 2),
            (72, self.stack),
        ] {
            put(OPTIONAL_HEADER_AT + at, &field.to_le_bytes());
        }
        for (number, section) in self.sections.iter().enumerate() {
            let entry = SECTION_TABLE_AT + number * 40;
            for (at, field) in [
                (8, section.in_memory),
                (12, section.address),
                (16, section.bytes),
                (20, section.at),
                (36, section.flags),
            ] {
                put(entry + at, &field.to_le_bytes());
            }
        }
        for (at, planted) in &self.planted {
            put(*at, planted);
        }
        bytes
    }
}

fn import_name_and_keys() -> Vec<u8> {
    let pairs: [(u32, u32); 3] = [
        (0x1122_3344, 0x0050_5a4f),
        (0x5566_7788, 0x000f_fffb),
        (0x99aa_bbcc, 0xb8),
    ];
    let mut bytes = b"GetProcAddress\0".to_vec();
    for (key, hidden) in pairs {
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&(key ^ hidden).to_le_bytes());
    }
    bytes
}

fn decryptor_of_kriz() -> Vec<u8> {
    [
        &[0x90, 0x9c, 0x60][..],
        &[0x48, 0xe8, 0, 0, 0, 0, 0x5d],
        &[0x81, 0xc0, 1, 2, 3, 4, 0xb9, 0xd2, 0x0f, 0, 0],
        &[0x4e, 0x3e, 0x80, 0xb5, 1, 2, 3, 4, 0x55],
        &[0x4d, 0x49, 0x75, 0xf4],
    ]
    .concat()
}

fn two_sections_entered_at_the_last(bytes: u32) -> Marked {
    Marked::of(
        vec![
            section(0x1000, 0x1000, 0x400, 0x200, CODE),
            section(0x2000, 0x2000, 0x600, bytes, WRITABLE),
        ],
        0x2000,
    )
}

pub fn parite() -> Marked {
    two_sections_entered_at_the_last(0x1000).planting(0x800, &import_name_and_keys())
}

pub fn kriz() -> Marked {
    two_sections_entered_at_the_last(0x1200).planting(0x600, &decryptor_of_kriz())
}

fn magistr(in_memory: u32, bytes: u32, looked_at_from_the_end: usize, call: [u8; 5]) -> Marked {
    let marked = Marked::of(
        vec![
            section(0x1000, 0x1000, 0x400, 0x200, CODE),
            section(0x2000, in_memory, 0x600, bytes, 0xc000_0040),
        ],
        0x1000,
    );
    let at = marked.length - looked_at_from_the_end;
    marked.planting(at + SEARCHED_FOR_MAGISTR - 10, &call)
}

pub fn magistr_a() -> Marked {
    magistr(0x81ec, 0x8000, 0x7000, CALL_OF_MAGISTR_A)
}

pub fn magistr_b() -> Marked {
    magistr(0x81ed, 0x9000, 0x8000, CALL_OF_MAGISTR_B)
}

fn declared_larger_than_aligned(whole: &Marked, call: [u8; 5], from_the_end: usize) -> Marked {
    let in_memory = whole.sections[1].in_memory;
    let mut marked = Marked::of(
        vec![
            section(0x1000, 0x1000, 0x401, 0x200, CODE),
            section(0x2000, in_memory, 0x601, 0x9000, 0xc000_0040),
        ],
        0,
    );
    marked.sections[1].bytes = ALIGNMENT_WRAPPING_A_SIZE + 1;
    marked.file_alignment = ALIGNMENT_WRAPPING_A_SIZE;
    marked.planting(0x9000 - from_the_end, &call)
}

pub fn magistr_a_damaged() -> Marked {
    declared_larger_than_aligned(&magistr_a(), CALL_OF_MAGISTR_A, 0x7000)
}

pub fn magistr_b_damaged() -> Marked {
    declared_larger_than_aligned(&magistr_b(), CALL_OF_MAGISTR_B, 0x8000)
}

fn call_into_polipos(at: u32, to: u32) -> Vec<u8> {
    let next = 0x1000 + at + 5;
    [
        &[0xe8][..],
        &(POLIPOS_AT + to).wrapping_sub(next).to_le_bytes(),
    ]
    .concat()
}

pub fn polipos() -> Marked {
    polipos_called_from(&[(0x100, 0x7000)], 0x1000).planting(0x1600 + 0x7000, &PROLOGUE_OF_POLIPOS)
}

pub fn polipos_called_from(calls: &[(u32, u32)], code_bytes: u32) -> Marked {
    let worm_at = 0x600 + code_bytes;
    let marked = Marked::of(
        vec![
            section(0x1000, code_bytes, 0x400, code_bytes, CODE),
            section(0x10_0000, 0x1000, 0x400 + code_bytes, 0x200, CODE),
            section(POLIPOS_AT, 0xa1ec, worm_at, 0x9000, FLAGS_OF_POLIPOS),
        ],
        0x1000,
    );
    calls.iter().fold(marked, |marked, &(at, to)| {
        marked.planting(
            0x400 + usize::try_from(at).unwrap(),
            &call_into_polipos(at, to),
        )
    })
}

pub fn all_of_them() -> Marked {
    let mut marked = polipos()
        .planting(POLIPOS_IN_THE_FILE, &decryptor_of_kriz())
        .planting(POLIPOS_IN_THE_FILE + 0x300, &import_name_and_keys())
        .planting(POLIPOS_IN_THE_FILE + 0x2020, &CALL_OF_MAGISTR_A);
    marked.entry_point = POLIPOS_AT;
    marked
}
