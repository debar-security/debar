#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use debar_formats::{BoundedMemory, RoomForVersionInformation, executable_layout};
use debar_image::ObjectKind;
use debar_matching::{ExecutableLayout, ExecutableSection, VersionInformationNeed, WorkMeter};

const HEADER_32: usize = 52;
const HEADER_64: usize = 64;
const PROGRAM_HEADER_32: u16 = 32;
const PROGRAM_HEADER_64: u16 = 56;
const SECTION_HEADER_32: u16 = 40;
const SECTION_HEADER_64: u16 = 64;

#[derive(Clone, Copy)]
enum Width {
    Bits32,
    Bits64,
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

struct Segment {
    offset: u64,
    address: u64,
    memory_size: u64,
}

struct Section {
    address: u64,
    offset: u64,
    size: u64,
}

struct Elf {
    width: Width,
    order: Order,
    entry: u64,
    segments: Vec<Segment>,
    program_header_size: Option<u16>,
    program_header_count: Option<u16>,
    sections: Vec<Section>,
    section_header_size: Option<u16>,
    section_header_count: Option<u16>,
    length: usize,
}

impl Elf {
    fn new(width: Width, order: Order) -> Self {
        Self {
            width,
            order,
            entry: 0x0804_8100,
            segments: vec![Segment {
                offset: 0,
                address: 0x0804_8000,
                memory_size: 0x1000,
            }],
            program_header_size: None,
            program_header_count: None,
            sections: vec![
                Section {
                    address: 0,
                    offset: 0,
                    size: 0,
                },
                Section {
                    address: 0x0804_8180,
                    offset: 0x180,
                    size: 0x40,
                },
            ],
            section_header_size: None,
            section_header_count: None,
            length: 0x400,
        }
    }

    fn put(&self, bytes: &mut Vec<u8>, at: usize, value: u64, width: usize) {
        if bytes.len() < at + width {
            bytes.resize(at + width, 0);
        }
        let all = match self.order {
            Order::Little => value.to_le_bytes(),
            Order::Big => value.to_be_bytes(),
        };
        let field = match self.order {
            Order::Little => &all[..width],
            Order::Big => &all[8 - width..],
        };
        bytes[at..at + width].copy_from_slice(field);
    }

    fn word(&self) -> usize {
        match self.width {
            Width::Bits32 => 4,
            Width::Bits64 => 8,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; self.length];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = match self.width {
            Width::Bits32 => 1,
            Width::Bits64 => 2,
        };
        bytes[5] = match self.order {
            Order::Little => 1,
            Order::Big => 2,
        };
        let word = self.word();
        let (header, program_header, section_header) = match self.width {
            Width::Bits32 => (HEADER_32, PROGRAM_HEADER_32, SECTION_HEADER_32),
            Width::Bits64 => (HEADER_64, PROGRAM_HEADER_64, SECTION_HEADER_64),
        };
        let program_headers_at = 0x40 + header;
        let section_headers_at = 0x200;
        self.put(&mut bytes, 24, self.entry, word);
        self.put(&mut bytes, 24 + word, program_headers_at as u64, word);
        self.put(&mut bytes, 24 + 2 * word, section_headers_at as u64, word);
        let sizes_at = 24 + 3 * word + 4 + 2;
        self.put(
            &mut bytes,
            sizes_at,
            u64::from(self.program_header_size.unwrap_or(program_header)),
            2,
        );
        self.put(
            &mut bytes,
            sizes_at + 2,
            u64::from(
                self.program_header_count
                    .unwrap_or(self.segments.len() as u16),
            ),
            2,
        );
        self.put(
            &mut bytes,
            sizes_at + 4,
            u64::from(self.section_header_size.unwrap_or(section_header)),
            2,
        );
        self.put(
            &mut bytes,
            sizes_at + 6,
            u64::from(
                self.section_header_count
                    .unwrap_or(self.sections.len() as u16),
            ),
            2,
        );
        for (index, segment) in self.segments.iter().enumerate() {
            let at = program_headers_at + index * usize::from(program_header);
            match self.width {
                Width::Bits32 => {
                    self.put(&mut bytes, at + 4, segment.offset, 4);
                    self.put(&mut bytes, at + 8, segment.address, 4);
                    self.put(&mut bytes, at + 20, segment.memory_size, 4);
                }
                Width::Bits64 => {
                    self.put(&mut bytes, at + 8, segment.offset, 8);
                    self.put(&mut bytes, at + 16, segment.address, 8);
                    self.put(&mut bytes, at + 40, segment.memory_size, 8);
                }
            }
        }
        for (index, section) in self.sections.iter().enumerate() {
            let at = section_headers_at + index * usize::from(section_header);
            match self.width {
                Width::Bits32 => {
                    self.put(&mut bytes, at + 12, section.address, 4);
                    self.put(&mut bytes, at + 16, section.offset, 4);
                    self.put(&mut bytes, at + 20, section.size, 4);
                }
                Width::Bits64 => {
                    self.put(&mut bytes, at + 16, section.address, 8);
                    self.put(&mut bytes, at + 24, section.offset, 8);
                    self.put(&mut bytes, at + 32, section.size, 8);
                }
            }
        }
        bytes.truncate(self.length);
        bytes
    }
}

fn layout_of(bytes: &[u8]) -> Option<ExecutableLayout> {
    executable_layout(
        ObjectKind::Elf,
        &bytes,
        &WorkMeter::unlimited(),
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )
    .unwrap()
}

fn sections(pairs: &[(u32, u32)]) -> Vec<ExecutableSection> {
    pairs
        .iter()
        .map(|(start, length)| ExecutableSection {
            start: *start,
            length: *length,
        })
        .collect()
}

#[test]
fn the_entry_point_is_mapped_through_the_segment_holding_it_and_every_section_is_listed() {
    for order in [Order::Little, Order::Big] {
        for width in [Width::Bits32, Width::Bits64] {
            let layout = layout_of(&Elf::new(width, order).bytes()).unwrap();
            assert_eq!(layout.entry_point, 0x100);
            assert_eq!(layout.sections, sections(&[(0, 0), (0x180, 0x40)]));
        }
    }
}

#[test]
fn the_first_segment_in_table_order_holding_the_entry_point_maps_it() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.segments = vec![
        Segment {
            offset: 0x10,
            address: 0x0804_8000,
            memory_size: 0x200,
        },
        Segment {
            offset: 0,
            address: 0x0804_8000,
            memory_size: 0x1000,
        },
    ];
    assert_eq!(layout_of(&elf.bytes()).unwrap().entry_point, 0x110);
}

#[test]
fn an_entry_point_in_no_segment_fails_the_header() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.entry = 0x0900_0000;
    assert_eq!(layout_of(&elf.bytes()), None);
}

#[test]
fn a_segment_end_past_the_address_space_wraps_in_the_files_width() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.entry = 0xffff_f000;
    elf.segments = vec![Segment {
        offset: 0,
        address: 0xffff_0000,
        memory_size: 0x0002_0000,
    }];
    assert_eq!(layout_of(&elf.bytes()), None);
}

#[test]
fn a_zero_entry_point_is_at_offset_zero_without_reading_program_headers() {
    let mut elf = Elf::new(Width::Bits64, Order::Little);
    elf.entry = 0;
    elf.program_header_size = Some(7);
    assert_eq!(layout_of(&elf.bytes()).unwrap().entry_point, 0);
}

#[test]
fn a_wrong_program_header_size_fails_the_header_when_the_entry_point_is_mapped() {
    let mut elf = Elf::new(Width::Bits64, Order::Little);
    elf.program_header_size = Some(64);
    assert_eq!(layout_of(&elf.bytes()), None);
}

#[test]
fn more_than_128_program_headers_fail_the_header() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.entry = 0;
    elf.program_header_count = Some(129);
    assert_eq!(layout_of(&elf.bytes()), None);
    elf.program_header_count = Some(128);
    assert!(layout_of(&elf.bytes()).is_some());
}

#[test]
fn a_64_bit_entry_point_and_sections_are_cut_to_32_bits() {
    let mut elf = Elf::new(Width::Bits64, Order::Big);
    elf.entry = 0x1_0000_0100;
    elf.segments = vec![Segment {
        offset: 0x2_0000_0000,
        address: 0x1_0000_0000,
        memory_size: 0x1000,
    }];
    elf.sections = vec![Section {
        address: 0,
        offset: 0x3_0000_0180,
        size: 0x5_0000_0040,
    }];
    let layout = layout_of(&elf.bytes()).unwrap();
    assert_eq!(layout.entry_point, 0x100);
    assert_eq!(layout.sections, sections(&[(0x180, 0x40)]));
}

#[test]
fn no_sections_parse_only_with_the_right_section_header_size() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.sections = Vec::new();
    assert_eq!(layout_of(&elf.bytes()).unwrap().sections, Vec::new());
    elf.section_header_size = Some(0);
    assert_eq!(layout_of(&elf.bytes()), None);
}

#[test]
fn more_than_256_sections_fail_the_header() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.section_header_count = Some(257);
    elf.length = 0x200 + 257 * 40;
    assert_eq!(layout_of(&elf.bytes()), None);
}

#[test]
fn a_section_header_table_beyond_the_file_fails_the_header() {
    let mut elf = Elf::new(Width::Bits32, Order::Little);
    elf.length = 0x200 + 40 + 39;
    assert_eq!(layout_of(&elf.bytes()), None);
}

#[test]
fn a_header_cut_short_or_of_an_unknown_class_fails() {
    let elf = Elf::new(Width::Bits64, Order::Little).bytes();
    assert_eq!(layout_of(&elf[..HEADER_64 - 1]), None);
    assert_eq!(layout_of(&elf[..HEADER_32 - 1]), None);
    let mut unknown = elf.clone();
    unknown[4] = 3;
    assert_eq!(layout_of(&unknown), None);
    let mut no_magic = elf;
    no_magic[0] = 0;
    assert_eq!(layout_of(&no_magic), None);
}

#[test]
fn any_byte_order_but_little_endian_is_read_as_big_endian() {
    for width in [Width::Bits32, Width::Bits64] {
        for unknown_order in [0, 3, 7, 255] {
            let mut elf = Elf::new(width, Order::Big).bytes();
            elf[5] = unknown_order;
            let layout = layout_of(&elf).unwrap();
            assert_eq!(layout.entry_point, 0x100);
            assert_eq!(
                layout.sections.get(1).map(|section| section.start),
                Some(0x180)
            );
        }
    }
}
