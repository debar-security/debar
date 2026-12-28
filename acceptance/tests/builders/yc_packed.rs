use std::collections::BTreeMap;

pub const MARKER: &[u8] = b"DEBARYCMARKER";
const CLEAR_MARKER: &[u8] = b"DEBARYCCLEAR!";
const IMAGE_BASE: u32 = 0x40_0000;
const WINDOW: usize = 0x30;
const FIRST_DECRYPTOR: &str = "2ac1c0c0f5c0c8ecfec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec8fec89090f8f8";
const SECOND_DECRYPTOR: &str = "345a02c12c11c0c00332c10407";
const EVERY_OPCODE: &str =
    "2c052ac1341032c1fec8041002c1c0c006c0c805d2c8fed2c0fe90f8f9eb01ccc0e003fec0";
const SELF_MODIFYING_WINDOW: &str = "f82cc92ac1349c32c1f92cf6f8c0c8d62cb202c1c0c8092cda2cd4fec8340c32c1c0c861c0c05d2ca7f902c1347232c10000";
const TWENTY_THREE_JUMPS: usize = 23;

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2).unwrap(), 16).unwrap())
        .collect()
}

fn padded_with_no_operations(mut program: Vec<u8>) -> Vec<u8> {
    program.resize(WINDOW, 0x90);
    program
}

pub fn first_decryptor() -> Vec<u8> {
    hex(FIRST_DECRYPTOR)
}

pub fn second_decryptor() -> Vec<u8> {
    padded_with_no_operations(hex(SECOND_DECRYPTOR))
}

pub fn every_opcode() -> Vec<u8> {
    padded_with_no_operations(hex(EVERY_OPCODE))
}

fn jumping_decryptor() -> Vec<u8> {
    let mut program = [0xeb, 0x00].repeat(TWENTY_THREE_JUMPS);
    program.extend_from_slice(&[0x34, 0x5a]);
    program
}

fn word(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

fn run_window(program: &[u8], mut value: u8, counter: u8) -> Option<u8> {
    let mut at = 0usize;
    let mut seen = [false; WINDOW];
    while at < WINDOW {
        if seen[at] {
            return None;
        }
        seen[at] = true;
        let operand = move |after: usize| program[at + after];
        let next = match program[at] {
            0xeb => {
                let target = at + 2 + usize::from(operand(1));
                at = target;
                continue;
            }
            0xfe => {
                value = value.wrapping_sub(1);
                2
            }
            0x2a => {
                value = value.wrapping_sub(counter);
                2
            }
            0x02 => {
                value = value.wrapping_add(counter);
                2
            }
            0x32 => {
                value ^= counter;
                2
            }
            0x04 => {
                value = value.wrapping_add(operand(1));
                2
            }
            0x34 => {
                value ^= operand(1);
                2
            }
            0x2c => {
                value = value.wrapping_sub(operand(1));
                2
            }
            0xc0 => {
                let count = u32::from(operand(2) & 7);
                value = if operand(1) == 0xc0 {
                    value.rotate_left(count)
                } else {
                    value.rotate_right(count)
                };
                3
            }
            0xd2 => {
                let count = u32::from(counter & 7);
                value = if operand(1) == 0xc8 {
                    value.rotate_right(count)
                } else {
                    value.rotate_left(count)
                };
                3
            }
            0x90 | 0xf8 | 0xf9 => 1,
            _ => return None,
        };
        at += next;
    }
    Some(value)
}

fn program_window(program: &[u8]) -> Vec<u8> {
    let mut window = program[..program.len().min(WINDOW + 2)].to_vec();
    window.resize(WINDOW + 2, 0x90);
    window
}

fn decrypted_by_window(program: &[u8], value: u8, counter: u8) -> u8 {
    run_window(&program_window(program), value, counter).unwrap()
}

type Inverse = Vec<[u8; 256]>;

fn inverse_of(program: &[u8]) -> Inverse {
    let window = program_window(program);
    (0..=255u8)
        .map(|counter| {
            let mut inverse = [0u8; 256];
            let mut seen = [false; 256];
            for value in 0..=255u8 {
                let decrypted = run_window(&window, value, counter).unwrap();
                assert!(!seen[usize::from(decrypted)], "not a bijection");
                seen[usize::from(decrypted)] = true;
                inverse[usize::from(decrypted)] = value;
            }
            inverse
        })
        .collect()
}

pub struct Encrypter {
    inverses: BTreeMap<Vec<u8>, Inverse>,
}

impl Encrypter {
    pub fn new() -> Self {
        Self {
            inverses: BTreeMap::new(),
        }
    }

    pub fn encrypted(&mut self, plain: &[u8], program: &[u8], count: usize) -> Vec<u8> {
        let inverse = self
            .inverses
            .entry(program.to_vec())
            .or_insert_with(|| inverse_of(program));
        plain
            .iter()
            .enumerate()
            .map(|(step, &byte)| inverse[count.wrapping_sub(step) & 0xff][usize::from(byte)])
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Form {
    One,
    Two,
    Three,
}

impl Form {
    const fn offset(self) -> isize {
        match self {
            Self::One => 0,
            Self::Two => 0x10,
            Self::Three => -0x18,
        }
    }

    const fn second_decryptor_at(self) -> isize {
        self.offset()
            + match self {
                Self::Three => 0x3ea,
                Self::One | Self::Two => 0x457,
            }
    }
}

fn at(base: isize, offset: isize) -> usize {
    usize::try_from(base + offset).unwrap()
}

pub fn stub(form: Form, count: u32, first: &[u8], address: u32) -> Vec<u8> {
    match form {
        Form::One => {
            let mut entry = vec![0u8; 0x66];
            put(&mut entry, 0, &hex("558bec53565760e8000000005d81ed"));
            put(&mut entry, 0xf, &word(address));
            entry[0x13] = 0xb9;
            put(&mut entry, 0x14, &word(0x40_21e6 + count));
            put(&mut entry, 0x18, &[0x81, 0xe9]);
            put(&mut entry, 0x1a, &word(0x40_21e6));
            put(&mut entry, 0x1e, &[0x8b, 0xd5, 0x81, 0xc2]);
            put(&mut entry, 0x22, &word(address.wrapping_add(0x5a)));
            put(&mut entry, 0x26, &hex("8d3a8bf733c0eb0490eb01c2ac"));
            put(&mut entry, 0x33, first);
            put(&mut entry, 0x63, &[0xaa, 0xe2, 0xcc]);
            entry
        }
        Form::Two => {
            let mut entry = vec![0x90u8; 0x76];
            put(&mut entry, 0, &hex("558bec83ec40535657"));
            put(&mut entry, 0x17, &hex("e8000000005d81ed"));
            put(&mut entry, 0x1f, &word(address));
            entry[0x23] = 0xb9;
            put(&mut entry, 0x24, &word(0x40_21e6 + count));
            put(&mut entry, 0x28, &[0x81, 0xe9]);
            put(&mut entry, 0x2a, &word(0x40_21e6));
            put(&mut entry, 0x2e, &[0x8b, 0xd5, 0x81, 0xc2]);
            put(&mut entry, 0x32, &word(address.wrapping_add(0x5a)));
            put(&mut entry, 0x43, first);
            put(&mut entry, 0x73, &[0xaa, 0xe2, 0xcc]);
            entry
        }
        Form::Three => {
            let mut entry = vec![0u8; 0x4e];
            put(&mut entry, 0, &hex("60e8000000005d81ed"));
            put(&mut entry, 0x9, &word(address));
            entry[0xd] = 0xb9;
            put(&mut entry, 0xe, &word(count));
            put(&mut entry, 0x12, &[0x8d, 0xbd]);
            put(&mut entry, 0x14, &word(address.wrapping_add(0x48)));
            put(&mut entry, 0x18, &[0x8b, 0xf7, 0xac]);
            put(&mut entry, 0x1b, first);
            put(&mut entry, 0x4b, &[0xaa, 0xe2, 0xcc]);
            entry
        }
    }
}

const STUB_ADDRESS: u32 = 0x40_218c;

pub struct Packer {
    pub form: Form,
    pub count: u32,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub original_entry_point: u32,
    pub size: usize,
    pub region: Option<Vec<u8>>,
    pub stub: Option<Vec<u8>>,
}

impl Packer {
    pub fn of(form: Form) -> Self {
        Self {
            form,
            count: 0xb00,
            first: first_decryptor(),
            second: second_decryptor(),
            original_entry_point: 0x1000,
            size: 0xc00,
            region: None,
            stub: None,
        }
    }

    pub fn bytes(&self, encrypter: &mut Encrypter) -> Vec<u8> {
        let offset = self.form.offset();
        let count = usize::try_from(self.count).unwrap();
        let region_at = at(offset, 0xc6);
        let mut section = vec![0u8; self.size.max(region_at + count).max(at(offset, 0xa13))];
        let stub = self
            .stub
            .clone()
            .unwrap_or_else(|| stub(self.form, self.count, &self.first, STUB_ADDRESS));
        put(&mut section, 0x60, &stub);
        let plain = self.region.clone().unwrap_or_else(|| {
            let mut plain = section[region_at..region_at + count].to_vec();
            put(
                &mut plain,
                at(self.form.second_decryptor_at(), -offset - 0xc6),
                &self.second,
            );
            if 0xa0f - 0xc6 + 4 <= count {
                put(&mut plain, 0xa0f - 0xc6, &word(self.original_entry_point));
            } else {
                put(
                    &mut section,
                    at(offset, 0xa0f),
                    &word(self.original_entry_point),
                );
            }
            plain
        });
        let first_layer = encrypter.encrypted(&plain, &self.first, count);
        put(&mut section, region_at, &first_layer);
        section.truncate(self.size);
        section
    }
}

pub struct Section {
    pub name: &'static [u8],
    pub address: u32,
    pub room: u32,
    pub raw_at: u32,
    pub raw_size: u32,
    pub data: Vec<u8>,
}

pub fn section(
    name: &'static [u8],
    address: u32,
    room: u32,
    raw_at: u32,
    raw_size: u32,
    data: Vec<u8>,
) -> Section {
    Section {
        name,
        address,
        room,
        raw_at,
        raw_size,
        data,
    }
}

pub struct Layout {
    pub new_header_at: usize,
    pub directories: u32,
    pub header_bytes: u32,
    pub file_bytes: Option<usize>,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            new_header_at: 0x80,
            directories: 16,
            header_bytes: 0x400,
            file_bytes: None,
        }
    }
}

pub fn built(sections: &[Section], entry_point: u32, layout: &Layout) -> Vec<u8> {
    let optional_bytes = 0x60 + 8 * usize::try_from(layout.directories).unwrap();
    let headers_end = layout.new_header_at + 24 + optional_bytes + 40 * sections.len();
    let end = sections
        .iter()
        .filter(|section| !section.data.is_empty())
        .map(|section| usize::try_from(section.raw_at).unwrap() + section.data.len())
        .chain([headers_end])
        .max()
        .unwrap();
    let mut file = vec![0u8; layout.file_bytes.unwrap_or(end)];
    for section in sections {
        let raw_at = usize::try_from(section.raw_at).unwrap();
        let fits = file.len().saturating_sub(raw_at).min(section.data.len());
        if fits > 0 {
            put(&mut file, raw_at, &section.data[..fits]);
        }
    }
    headers(&mut file, sections, entry_point, layout, optional_bytes);
    file
}

fn headers(
    file: &mut [u8],
    sections: &[Section],
    entry_point: u32,
    layout: &Layout,
    optional_bytes: usize,
) {
    put(file, 0, b"MZ");
    put(
        file,
        0x3c,
        &word(u32::try_from(layout.new_header_at).unwrap()),
    );
    let header = layout.new_header_at;
    put(file, header, b"PE\0\0");
    put(file, header + 4, &0x14cu16.to_le_bytes());
    put(
        file,
        header + 6,
        &u16::try_from(sections.len()).unwrap().to_le_bytes(),
    );
    put(
        file,
        header + 20,
        &u16::try_from(optional_bytes).unwrap().to_le_bytes(),
    );
    put(file, header + 22, &0x10fu16.to_le_bytes());
    let optional = header + 24;
    let image_end = sections
        .iter()
        .map(|section| section.address + section.room)
        .max()
        .unwrap()
        .div_ceil(0x1000)
        * 0x1000;
    let mut fields = Vec::new();
    fields.extend_from_slice(&0x10bu16.to_le_bytes());
    fields.extend_from_slice(&[6, 0]);
    for value in [0, 0, 0, entry_point, 0x1000, 0, IMAGE_BASE, 0x1000, 0x200] {
        fields.extend_from_slice(&word(value));
    }
    for value in [4u16, 0, 0, 0, 4, 0] {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0, image_end, layout.header_bytes, 0] {
        fields.extend_from_slice(&word(value));
    }
    fields.extend_from_slice(&2u16.to_le_bytes());
    fields.extend_from_slice(&0u16.to_le_bytes());
    for value in [0x10_0000, 0x1000, 0x10_0000, 0x1000, 0, layout.directories] {
        fields.extend_from_slice(&word(value));
    }
    put(file, optional, &fields);
    let mut directories = vec![0u8; 8 * usize::try_from(layout.directories).unwrap()];
    if layout.directories > 1 {
        put(&mut directories, 8, &[word(0x5000), word(0x28)].concat());
    }
    put(file, optional + 0x60, &directories);
    let table = optional + optional_bytes;
    for (index, section) in sections.iter().enumerate() {
        let mut name = [0u8; 8];
        name[..section.name.len()].copy_from_slice(section.name);
        let mut entry = name.to_vec();
        for value in [
            section.room,
            section.address,
            section.raw_size,
            section.raw_at,
            0,
            0,
        ] {
            entry.extend_from_slice(&word(value));
        }
        entry.extend_from_slice(&[0; 4]);
        entry.extend_from_slice(&word(0xe000_0060));
        put(file, table + 40 * index, &entry);
    }
}

fn case_text() -> Vec<u8> {
    let mut text = MARKER.to_vec();
    text.extend_from_slice(&b" yC case: the quick brown fox jumps over the lazy dog. ".repeat(3));
    text.extend(0..=255u8);
    text.extend_from_slice(MARKER);
    text.extend_from_slice(b" end.");
    text
}

pub fn text_plain(size: usize) -> Vec<u8> {
    case_text().into_iter().cycle().take(size).collect()
}

pub fn clear_text(size: usize) -> Vec<u8> {
    let mut text = text_plain(size);
    let mut from = 0;
    while let Some(found) = text[from..]
        .windows(MARKER.len())
        .position(|window| window == MARKER)
    {
        let at = from + found;
        put(&mut text, at, CLEAR_MARKER);
        from = at + MARKER.len();
    }
    text
}

pub fn packed_text(
    encrypter: &mut Encrypter,
    plain: &[u8],
    program: &[u8],
    declared: Option<usize>,
    decrypted_bytes: Option<usize>,
) -> Vec<u8> {
    let declared = declared.unwrap_or(plain.len());
    let decrypted = declared
        .min(plain.len())
        .min(decrypted_bytes.unwrap_or(declared));
    let mut packed = encrypter.encrypted(&plain[..decrypted], program, declared);
    packed.extend_from_slice(&plain[decrypted..]);
    packed
}

pub struct Standard {
    pub packer: Packer,
    pub packer_address: u32,
    pub entry_point: Option<u32>,
    pub layout: Layout,
}

impl Standard {
    pub fn of(form: Form) -> Self {
        let mut packer = Packer::of(form);
        packer.original_entry_point = 0x1234;
        Self {
            packer,
            packer_address: 0x3000,
            entry_point: None,
            layout: Layout::default(),
        }
    }

    pub fn bytes(&self, encrypter: &mut Encrypter) -> Vec<u8> {
        let text = packed_text(
            encrypter,
            &text_plain(0x200),
            &self.packer.second,
            None,
            None,
        );
        let mut reversed = text_plain(0x200);
        reversed.reverse();
        let sections = [
            section(b".text", 0x1000, 0x1000, 0x400, 0x200, text),
            section(b".rdata", 0x2000, 0x1000, 0x600, 0x200, reversed),
            section(
                b"yC",
                self.packer_address,
                0x2000,
                0x800,
                u32::try_from(self.packer.size).unwrap(),
                self.packer.bytes(encrypter),
            ),
        ];
        built(
            &sections,
            self.entry_point.unwrap_or(self.packer_address + 0x60),
            &self.layout,
        )
    }
}

fn standard(encrypter: &mut Encrypter, change: impl FnOnce(&mut Standard)) -> Vec<u8> {
    let mut standard = Standard::of(Form::One);
    change(&mut standard);
    standard.bytes(encrypter)
}

fn text_then_packer(encrypter: &mut Encrypter, packer: &Packer) -> Vec<u8> {
    let text = packed_text(
        encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x200, text),
            section(b"yC", 0x3000, 0x2000, 0x600, 0xc00, packer.bytes(encrypter)),
        ],
        0x3060,
        &Layout::default(),
    )
}

pub fn successes(encrypter: &mut Encrypter) -> Vec<(&'static str, Vec<u8>)> {
    let mut cases = Vec::new();
    for (name, form) in [
        ("s-v1", Form::One),
        ("s-v2", Form::Two),
        ("s-v3", Form::Three),
    ] {
        cases.push((
            name,
            standard(encrypter, |standard| *standard = Standard::of(form)),
        ));
    }
    cases.push((
        "s-ops",
        standard(encrypter, |standard| {
            standard.packer.first = every_opcode();
            standard.packer.second = every_opcode();
        }),
    ));
    cases.push((
        "s-ecx-min",
        standard(encrypter, |standard| standard.packer.count = 0x801),
    ));
    cases.push((
        "s-ecx-max",
        standard(encrypter, |standard| {
            standard.packer.count = 0x1fff;
            standard.packer.size = 0x2200;
        }),
    ));
    let mut wrapping = Packer::of(Form::One);
    wrapping.stub = Some(stub(Form::One, 0xb00, &first_decryptor(), 0x7fff_fff0));
    cases.push(("s-arith-wrap", text_then_packer(encrypter, &wrapping)));
    cases.push((
        "s-unaligned-va",
        standard(encrypter, |standard| {
            standard.packer_address = 0x3010;
            standard.entry_point = Some(0x3060);
        }),
    ));
    let mut exact = standard(encrypter, |standard| {
        standard.packer.count = 0x1000;
        standard.packer.size = 0x1200;
    });
    exact.truncate(0x800 + 0xc6 + 0x1000);
    cases.push(("s-fsize-exact", exact));
    cases.push(("s-names", names(encrypter)));
    cases.push(("s-skip-raw0", skipped_without_raw_bytes(encrypter)));
    cases.push((
        "s-ndirs0",
        standard(encrypter, |standard| standard.layout.directories = 0),
    ));
    cases.push(("s-removed", one_header_removed(encrypter)));
    cases.push(("s-max-emu", packer_over_the_text(encrypter)));
    cases.push(("s-self-modify", self_modifying(encrypter)));
    cases.push(("s-empty-child", empty_child(encrypter)));
    cases
}

fn names(encrypter: &mut Encrypter) -> Vec<u8> {
    let names: [&'static [u8]; 10] = [
        b".rsrc", b".reloc", b".edata", b".rdata", b".idata", b".tls", b"rsrc", b"relo", b"yCx",
        b".data",
    ];
    let mut sections = Vec::new();
    for (index, name) in (0u32..).zip(names) {
        let stored = if name == b".data" {
            packed_text(
                encrypter,
                &text_plain(0x200),
                &second_decryptor(),
                None,
                None,
            )
        } else {
            clear_text(0x200)
        };
        sections.push(section(
            name,
            0x1000 + 0x1000 * index,
            0x1000,
            0x400 + 0x200 * index,
            0x200,
            stored,
        ));
    }
    let packer_address = 0x1000 + 0x1000 * 10;
    sections.push(section(
        b"yC",
        packer_address,
        0x2000,
        0x400 + 0x200 * 10,
        0xc00,
        Packer::of(Form::One).bytes(encrypter),
    ));
    built(&sections, packer_address + 0x60, &Layout::default())
}

fn skipped_without_raw_bytes(encrypter: &mut Encrypter) -> Vec<u8> {
    let text = packed_text(
        encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    built(
        &[
            section(b".hdr", 0x1000, 0x1000, 0, 0x200, Vec::new()),
            section(b".bss", 0x2000, 0, 0, 0, Vec::new()),
            section(b".text", 0x3000, 0x1000, 0x400, 0x200, text),
            section(
                b"yC",
                0x4000,
                0x2000,
                0x600,
                0xc00,
                Packer::of(Form::One).bytes(encrypter),
            ),
        ],
        0x4060,
        &Layout::default(),
    )
}

fn one_header_removed(encrypter: &mut Encrypter) -> Vec<u8> {
    let data = packed_text(
        encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    built(
        &[
            section(b".rsrc", 0x1000, 0x1000, 0x10_0000, 0x200, Vec::new()),
            section(b".text", 0x2000, 0x1000, 0x400, 0x200, clear_text(0x200)),
            section(b".data", 0x3000, 0x1000, 0x600, 0x200, data),
            section(
                b"yC",
                0x4000,
                0x2000,
                0x800,
                0xc00,
                Packer::of(Form::One).bytes(encrypter),
            ),
        ],
        0x4060,
        &Layout::default(),
    )
}

fn packer_over_the_text(encrypter: &mut Encrypter) -> Vec<u8> {
    let mut text = packed_text(
        encrypter,
        &text_plain(0x400),
        &second_decryptor(),
        Some(0x400),
        Some(0x200),
    );
    text.truncate(0x200);
    built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x400, text),
            section(
                b"yC",
                0x3000,
                0x2000,
                0x600,
                0xc00,
                Packer::of(Form::One).bytes(encrypter),
            ),
        ],
        0x3060,
        &Layout::default(),
    )
}

fn self_modified_window(stored: &[u8], first_step: usize, declared: usize) -> Vec<u8> {
    let mut window = stored.to_vec();
    for step in 0..WINDOW + 2 {
        let counter = u8::try_from(declared.wrapping_sub(first_step + step) & 0xff).unwrap();
        window[step] = decrypted_by_window(&window, window[step], counter);
    }
    window
}

fn self_modifying(encrypter: &mut Encrypter) -> Vec<u8> {
    let (declared, packer_raw, count) = (0x1000usize, 0x600usize, 0xb00usize);
    let first_step = packer_raw + 0x457 - 0x400;
    let stored = hex(SELF_MODIFYING_WINDOW);
    let became = self_modified_window(&stored, first_step, declared);
    let mut region = vec![0u8; count];
    put(&mut region, 0x457 - 0xc6, &stored);
    let entry_step = packer_raw + 0xa0f - 0x400;
    let entry = encrypter.encrypted(&word(0x1234), &became[..WINDOW], declared - entry_step);
    put(&mut region, 0xa0f - 0xc6, &entry);
    let mut packer = Packer::of(Form::One);
    packer.region = Some(region);
    let text = encrypter.encrypted(&text_plain(0x200), &stored[..WINDOW], declared);
    built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x1000, text),
            section(b".pad", 0x2000, 0x1000, 0x1200, 0xc00, vec![0; 0xc00]),
            section(b"yC", 0x3000, 0x2000, 0x600, 0xc00, packer.bytes(encrypter)),
        ],
        0x3060,
        &Layout::default(),
    )
}

fn at_offset_zero(
    encrypter: &mut Encrypter,
    form: Form,
    size: usize,
    stub_bytes: usize,
    sections: impl FnOnce(Vec<u8>) -> Vec<Section>,
) -> Vec<u8> {
    let mut packer = Packer::of(form);
    packer.count = 0x900;
    packer.size = size;
    let bytes = packer.bytes(encrypter);
    let stub = bytes[0x60..0x60 + stub_bytes].to_vec();
    let mut file = built(
        &sections(bytes),
        0x3060,
        &Layout {
            new_header_at: 0xc00,
            header_bytes: 0x1000,
            ..Layout::default()
        },
    );
    put(&mut file, 0x60, &stub);
    file
}

fn empty_child(encrypter: &mut Encrypter) -> Vec<u8> {
    at_offset_zero(encrypter, Form::One, 0x1200, 0x66, |packer| {
        vec![
            section(b".rsrc", 0x1000, 0x1000, 0x1200, 0x200, clear_text(0x200)),
            section(b"yC", 0x3000, 0x2000, 0, 0x1400, packer),
        ]
    })
}

pub fn wrapping_below_the_file(encrypter: &mut Encrypter) -> Vec<u8> {
    let text = packed_text(
        encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    at_offset_zero(encrypter, Form::Three, 0x1000, 0x4e, |packer| {
        vec![
            section(b".text", 0x1000, 0x1000, 0x1000, 0x200, text),
            section(b"yC", 0x3000, 0x2000, 0, 0x1000, packer),
        ]
    })
}

pub fn jumping_backward(encrypter: &mut Encrypter) -> Vec<u8> {
    let backward = padded_with_no_operations(vec![0x90, 0x90, 0xeb, 0xfc]);
    let mut region = vec![0u8; 0xb00];
    put(&mut region, 0x457 - 0xc6, &second_decryptor());
    put(&mut region, 0xa0f - 0xc6, &word(0x1234));
    let mut packer = Packer::of(Form::One).bytes(encrypter);
    put(
        &mut packer,
        0x60,
        &stub(Form::One, 0xb00, &backward, STUB_ADDRESS),
    );
    put(&mut packer, 0xc6, &region);
    let text = packed_text(
        encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x200, text),
            section(b"yC", 0x3000, 0x2000, 0x600, 0xc00, packer),
        ],
        0x3060,
        &Layout::default(),
    )
}

pub fn failures(encrypter: &mut Encrypter) -> Vec<(&'static str, Vec<u8>)> {
    let mut unhandled_first = standard(encrypter, |_| ());
    unhandled_first[0x800 + 0x93] = 0x8b;
    let mut second = second_decryptor();
    second[..2].copy_from_slice(&[0x90, 0x8b]);
    let mut unhandled_second = Packer::of(Form::One);
    unhandled_second.second = second;
    let text = packed_text(
        encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    let past_the_child = built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x200, text),
            section(b".data", 0x2000, 0x1000, 0x1200, 0x200, clear_text(0x200)),
            section(
                b"yC",
                0x3000,
                0x2000,
                0x600,
                0xc00,
                Packer::of(Form::One).bytes(encrypter),
            ),
        ],
        0x3060,
        &Layout::default(),
    );
    vec![
        ("f-unhandled-1", unhandled_first),
        (
            "f-unhandled-2",
            text_then_packer(encrypter, &unhandled_second),
        ),
        ("f-emu-limit", past_the_child),
        ("p-jmp-back", jumping_backward(encrypter)),
        ("x-wrap", wrapping_below_the_file(encrypter)),
        ("z-jumps-fail", jump_budget(encrypter, 4_347_827)),
    ]
}

pub fn not_taken(encrypter: &mut Encrypter) -> Vec<(&'static str, Vec<u8>)> {
    let one_section = built(
        &[section(
            b"yC",
            0x1000,
            0x2000,
            0x400,
            0xc00,
            Packer::of(Form::One).bytes(encrypter),
        )],
        0x1060,
        &Layout::default(),
    );
    let mut no_store = standard(encrypter, |_| ());
    no_store[0x800 + 0x60 + 0x63] = 0xab;
    let mut check_fails = standard(encrypter, |_| ());
    put(
        &mut check_fails,
        0x800 + 0x60 + 0x22,
        &word(STUB_ADDRESS + 0x5b),
    );
    let mut short = standard(encrypter, |standard| {
        standard.packer.count = 0x1000;
        standard.packer.size = 0x1200;
    });
    short.truncate(0x800 + 0xc6 + 0x1000 - 1);
    vec![
        (
            "n-ep",
            standard(encrypter, |standard| standard.entry_point = Some(0x3061)),
        ),
        ("n-one-section", one_section),
        (
            "n-ecx-800",
            standard(encrypter, |standard| standard.packer.count = 0x800),
        ),
        (
            "n-ecx-2000",
            standard(encrypter, |standard| {
                standard.packer.count = 0x2000;
                standard.packer.size = 0x2200;
            }),
        ),
        ("n-aa", no_store),
        ("n-arith", check_fails),
        ("n-fsize-short", short),
        ("n-switch-off", standard(encrypter, |_| ())),
    ]
}

pub fn jump_budget(encrypter: &mut Encrypter, bytes: usize) -> Vec<u8> {
    let program = jumping_decryptor();
    let mut plain = text_plain(0x200);
    plain.resize(bytes, 0);
    let data = encrypter.encrypted(&plain, &program, bytes);
    let rounded = u32::try_from(bytes.div_ceil(0x1000) * 0x1000).unwrap();
    let packer_address = 0x1000 + rounded;
    let mut packer = Packer::of(Form::One);
    packer.second = program;
    built(
        &[
            section(
                b".text",
                0x1000,
                rounded,
                0x400,
                u32::try_from(bytes).unwrap(),
                data,
            ),
            section(
                b"yC",
                packer_address,
                0x2000,
                u32::try_from((0x400 + bytes).div_ceil(0x200) * 0x200).unwrap(),
                0xc00,
                packer.bytes(encrypter),
            ),
        ],
        packer_address + 0x60,
        &Layout::default(),
    )
}

pub fn every_case() -> Vec<(&'static str, Vec<u8>)> {
    let mut encrypter = Encrypter::new();
    let mut cases = successes(&mut encrypter);
    let overread = standard(&mut encrypter, |standard| standard.packer.count = 0x801);
    cases.push(("x-oep-overread", overread[..0x800 + 0xc6 + 0x801].to_vec()));
    let tight = standard(&mut encrypter, |_| ());
    cases.push(("z-scansize-tight", tight.clone()));
    cases.push(("z-filesize-tight", tight));
    cases.push(("z-jumps-pass", jump_budget(&mut encrypter, 4_347_826)));
    cases.extend(failures(&mut encrypter));
    cases.extend(not_taken(&mut encrypter));
    cases
}

pub fn behind_an_empty_section(packer_bytes: usize, packer_room: u32) -> Vec<u8> {
    let mut encrypter = Encrypter::new();
    let text = packed_text(
        &mut encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    let mut packer = Packer::of(Form::One);
    packer.size = packer_bytes;
    built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x200, text),
            section(b".bss", 0x2000, 0x1000, 0, 0, Vec::new()),
            section(
                b"yC",
                0x3000,
                packer_room,
                0x600,
                u32::try_from(packer_bytes).unwrap(),
                packer.bytes(&mut encrypter),
            ),
        ],
        0x3060,
        &Layout::default(),
    )
}

pub fn entry_in_an_earlier_section(entry_bytes: usize) -> Vec<u8> {
    let mut encrypter = Encrypter::new();
    let text = packed_text(
        &mut encrypter,
        &text_plain(0x200),
        &second_decryptor(),
        None,
        None,
    );
    let packer = Packer::of(Form::One).bytes(&mut encrypter);
    let entry_at = 0x600 + packer.len();
    let entry_section = packer[..0x60 + entry_bytes].to_vec();
    built(
        &[
            section(b".text", 0x1000, 0x1000, 0x400, 0x200, text),
            section(
                b".entry",
                0x3000,
                0x1000,
                u32::try_from(entry_at).unwrap(),
                u32::try_from(entry_section.len()).unwrap(),
                entry_section,
            ),
            section(b"yC", 0x3000, 0x2000, 0x600, 0, packer),
        ],
        0x3060,
        &Layout::default(),
    )
}

pub fn ending_the_window_at_once() -> Vec<u8> {
    padded_with_no_operations(vec![0xeb, 0x7f])
}

pub fn no_operations() -> Vec<u8> {
    vec![0x90; WINDOW]
}

pub fn sections_over_the_same_bytes(size: usize, sections: u32, second: Vec<u8>) -> Vec<u8> {
    let mut encrypter = Encrypter::new();
    let span = u32::try_from(size.div_ceil(0x1000) * 0x1000).unwrap();
    let raw_size = u32::try_from(size).unwrap();
    let mut all: Vec<Section> = (0..sections)
        .map(|index| {
            section(
                b".s",
                0x1000 + span * index,
                span,
                0x2000,
                raw_size,
                if index == 0 {
                    vec![0; size]
                } else {
                    Vec::new()
                },
            )
        })
        .collect();
    let packer_address = 0x1000 + span * sections;
    let mut packer = Packer::of(Form::One);
    packer.second = second;
    all.push(section(
        b"yC",
        packer_address,
        0x2000,
        0x2000 + raw_size,
        0xc00,
        packer.bytes(&mut encrypter),
    ));
    built(
        &all,
        packer_address + 0x60,
        &Layout {
            header_bytes: 0x2000,
            ..Layout::default()
        },
    )
}
