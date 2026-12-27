#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_formats::{BoundedMemory, RoomForVersionInformation, executable_layout};
use debar_image::ObjectKind;
use debar_matching::{
    ExecutableLayout, ExecutableSection, PlacesMarked, VersionInformationNeed, WorkMeter,
};

const SEGMENT_32: u32 = 0x1;
const SEGMENT_64: u32 = 0x19;
const UNIX_THREAD: u32 = 5;
const ENTRY_POINT_COMMAND: u32 = 0x8000_0028;
const UUID_COMMAND: u32 = 0x1b;

const CPU_X86: u32 = 7;
const CPU_X86_64: u32 = 0x0100_0007;
const CPU_POWER_PC: u32 = 18;
const CPU_POWER_PC_64: u32 = 0x0100_0012;
const CPU_ARM_64: u32 = 0x0100_000c;

const ZERO_FILL: u32 = 0x1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    Bits32,
    Bits64,
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

struct Fields {
    bytes: Vec<u8>,
    order: Order,
}

impl Fields {
    const fn new(order: Order) -> Self {
        Self {
            bytes: Vec::new(),
            order,
        }
    }

    fn word(mut self, value: u32) -> Self {
        self.bytes.extend_from_slice(&match self.order {
            Order::Little => value.to_le_bytes(),
            Order::Big => value.to_be_bytes(),
        });
        self
    }

    fn double(mut self, value: u64) -> Self {
        self.bytes.extend_from_slice(&match self.order {
            Order::Little => value.to_le_bytes(),
            Order::Big => value.to_be_bytes(),
        });
        self
    }

    fn zeros(mut self, count: usize) -> Self {
        self.bytes.extend(std::iter::repeat_n(0, count));
        self
    }
}

#[derive(Clone, Copy)]
struct Section {
    address: u64,
    size: u64,
    offset: u32,
    align: u32,
    flags: u32,
}

const SECTION: Section = Section {
    address: 0x1000,
    size: 0x21,
    offset: 0x200,
    align: 5,
    flags: 0,
};

struct MachO {
    width: Width,
    order: Order,
    cpu: u32,
    commands: Vec<Vec<u8>>,
    command_count: Option<u32>,
    length: Option<usize>,
}

impl MachO {
    fn new(width: Width, order: Order, cpu: u32) -> Self {
        Self {
            width,
            order,
            cpu,
            commands: Vec::new(),
            command_count: None,
            length: Some(0x400),
        }
    }

    fn fields(&self) -> Fields {
        Fields::new(self.order)
    }

    fn command(mut self, command: Vec<u8>) -> Self {
        self.commands.push(command);
        self
    }

    fn segment(self, sections: &[Section]) -> Self {
        let command = self.segment_command(sections, word(sections.len()), None);
        self.command(command)
    }

    fn segment_command(&self, sections: &[Section], count: u32, size: Option<u32>) -> Vec<u8> {
        let (command, body, section_bytes) = match self.width {
            Width::Bits32 => (SEGMENT_32, 48, 68),
            Width::Bits64 => (SEGMENT_64, 64, 80),
        };
        let size = size.unwrap_or(word(8 + body + section_bytes * sections.len()));
        let mut fields = self.fields().word(command).word(size).zeros(16);
        fields = match self.width {
            Width::Bits32 => fields.zeros(24),
            Width::Bits64 => fields.zeros(40),
        };
        fields = fields.word(count).word(0);
        for section in sections {
            fields = fields.zeros(32);
            fields = match self.width {
                Width::Bits32 => fields
                    .word(u32::try_from(section.address).unwrap())
                    .word(u32::try_from(section.size).unwrap()),
                Width::Bits64 => fields.double(section.address).double(section.size),
            };
            fields = fields
                .word(section.offset)
                .word(section.align)
                .word(0)
                .word(0)
                .word(section.flags)
                .zeros(8);
            if self.width == Width::Bits64 {
                fields = fields.zeros(4);
            }
        }
        fields.bytes
    }

    fn other_command(self, command: u32, size: u32) -> Self {
        let mut bytes = self.fields().word(command).word(size).bytes;
        bytes.resize(usize::try_from(size).unwrap().max(8), 0);
        self.command(bytes)
    }

    fn command_claiming(self, command: u32, size: u32) -> Self {
        let bytes = self.fields().word(command).word(size).bytes;
        self.command(bytes)
    }

    fn thread(self, state: Vec<u8>, size: Option<u32>) -> Self {
        let size = size.unwrap_or(word(16 + state.len()));
        let mut bytes = self
            .fields()
            .word(UNIX_THREAD)
            .word(size)
            .word(1)
            .word(0)
            .bytes;
        bytes.extend(state);
        self.command(bytes)
    }

    fn power_pc_state(&self, entry: u32) -> Vec<u8> {
        self.fields().word(entry).zeros(156).bytes
    }

    fn command_count(mut self, count: u32) -> Self {
        self.command_count = Some(count);
        self
    }

    fn length(mut self, length: Option<usize>) -> Self {
        self.length = length;
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let magic = match self.width {
            Width::Bits32 => 0xfeed_face,
            Width::Bits64 => 0xfeed_facf,
        };
        let commands: Vec<u8> = self.commands.concat();
        let count = self.command_count.unwrap_or(word(self.commands.len()));
        let mut header = self
            .fields()
            .word(magic)
            .word(self.cpu)
            .word(0)
            .word(2)
            .word(count)
            .word(word(commands.len()))
            .word(0);
        if self.width == Width::Bits64 {
            header = header.zeros(4);
        }
        let mut file = header.bytes;
        file.extend(commands);
        if let Some(length) = self.length {
            file.resize(length.max(file.len()), 0);
        }
        file
    }
}

fn word(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

fn thin() -> MachO {
    MachO::new(Width::Bits64, Order::Little, CPU_X86_64)
}

fn power_pc() -> MachO {
    MachO::new(Width::Bits32, Order::Big, CPU_POWER_PC)
}

fn layout_of(file: &[u8]) -> Option<ExecutableLayout> {
    executable_layout(
        ObjectKind::MachO,
        &file,
        &WorkMeter::unlimited(),
        VersionInformationNeed::NotWanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )
    .unwrap()
}

fn sections(starts_and_lengths: &[(u32, u32)]) -> Vec<ExecutableSection> {
    starts_and_lengths
        .iter()
        .map(|&(start, length)| ExecutableSection { start, length })
        .collect()
}

fn parsed(entry_point: u32, starts_and_lengths: &[(u32, u32)]) -> ExecutableLayout {
    ExecutableLayout {
        entry_point,
        sections: sections(starts_and_lengths),
        version_information: PlacesMarked::default(),
    }
}

#[test]
fn a_thin_mach_o_gives_its_sections_rounded_to_their_alignment_and_entry_point_zero() {
    let file = thin().segment(&[SECTION]).bytes();
    assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
}

#[test]
fn every_byte_order_and_width_is_read_from_the_magic() {
    for (width, order) in [
        (Width::Bits32, Order::Little),
        (Width::Bits32, Order::Big),
        (Width::Bits64, Order::Big),
    ] {
        let file = MachO::new(width, order, CPU_X86)
            .segment(&[SECTION])
            .bytes();
        assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
    }
}

#[test]
fn a_universal_binary_never_has_a_layout() {
    let mut file = thin().segment(&[SECTION]).bytes();
    file[..8].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1]);
    assert_eq!(layout_of(&file), None);
    assert_eq!(
        executable_layout(
            ObjectKind::MachOUniversal,
            &file.as_slice(),
            &WorkMeter::unlimited(),
            VersionInformationNeed::NotWanted,
            &mut RoomForVersionInformation::within(&BoundedMemory::default())
        )
        .unwrap(),
        None
    );
}

#[test]
fn a_command_count_of_zero_or_over_1024_fails() {
    for count in [0, 1025] {
        let file = thin().segment(&[SECTION]).command_count(count).bytes();
        assert_eq!(layout_of(&file), None);
    }
    let mut most = thin().segment(&[SECTION]);
    for _ in 0..1023 {
        most = most.other_command(UUID_COMMAND, 8);
    }
    let file = most.length(None).bytes();
    assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
}

#[test]
fn the_shortest_mach_o_holds_its_header_and_one_command_head() {
    for (width, shortest) in [(Width::Bits32, 36), (Width::Bits64, 40)] {
        let file = MachO::new(width, Order::Little, CPU_X86_64)
            .other_command(UUID_COMMAND, 8)
            .length(None)
            .bytes();
        assert_eq!(file.len(), shortest);
        assert_eq!(layout_of(&file), Some(parsed(0, &[])));
        assert_eq!(layout_of(&file[..shortest - 1]), None);
    }
}

#[test]
fn a_segment_command_of_the_other_width_gives_no_sections() {
    let other_width = MachO::new(Width::Bits32, Order::Little, CPU_X86_64);
    let file = thin()
        .command(other_width.segment_command(&[SECTION], 1, None))
        .bytes();
    assert_eq!(layout_of(&file), Some(parsed(0, &[])));
}

#[test]
fn only_a_power_pc_thread_command_sets_the_entry_point() {
    for cpu in [0x123, CPU_ARM_64, CPU_X86_64] {
        let file = MachO::new(Width::Bits64, Order::Little, cpu)
            .other_command(ENTRY_POINT_COMMAND, 24)
            .thread(vec![0x20; 168], None)
            .segment(&[SECTION])
            .bytes();
        assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
    }
}

#[test]
fn an_x86_thread_state_is_read_but_its_command_size_ignored() {
    let x86 = || MachO::new(Width::Bits32, Order::Little, CPU_X86);
    let file = x86()
        .thread(vec![0x20; 64], Some(200))
        .segment(&[SECTION])
        .bytes();
    assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
    let cut_short = x86().thread(vec![0x20; 64], None).length(None).bytes();
    assert_eq!(layout_of(&cut_short[..cut_short.len() - 1]), None);
}

#[test]
fn a_power_pc_entry_point_is_mapped_through_the_first_section_holding_it() {
    let mapped = |entries: &[u32], sections: &[Section]| {
        let mut file = power_pc().segment(sections);
        for &entry in entries {
            let state = file.power_pc_state(entry);
            file = file.thread(state, None);
        }
        layout_of(&file.bytes())
    };
    assert_eq!(
        mapped(&[0x1020], &[SECTION]),
        Some(parsed(0x220, &[(0x200, 0x40)]))
    );
    assert_eq!(mapped(&[0x5000], &[SECTION]), None);
    assert_eq!(mapped(&[0], &[SECTION]), Some(parsed(0, &[(0x200, 0x40)])));
    assert_eq!(mapped(&[0x220], &[]), Some(parsed(0x220, &[])));
    assert_eq!(
        mapped(
            &[0x1020, 0x1030],
            &[Section {
                size: 0x40,
                ..SECTION
            }]
        ),
        Some(parsed(0x230, &[(0x200, 0x40)]))
    );
    let wrapping = Section {
        address: 0xffff_ff00,
        size: 0x200,
        ..SECTION
    };
    assert_eq!(mapped(&[0xffff_ff80], &[wrapping]), None);
    assert_eq!(mapped(&[0x80], &[wrapping]), None);
    let second = Section {
        offset: 0x300,
        size: 0x40,
        ..SECTION
    };
    assert_eq!(
        mapped(&[0x1020], &[SECTION, second]),
        Some(parsed(0x220, &[(0x200, 0x40), (0x300, 0x40)]))
    );
    assert_eq!(
        mapped(&[0x1030], &[SECTION, second]),
        Some(parsed(0x330, &[(0x200, 0x40), (0x300, 0x40)]))
    );
}

#[test]
fn a_power_pc_64_thread_state_is_312_bytes_and_its_entry_cut_to_32_bits() {
    let file = MachO::new(Width::Bits64, Order::Big, CPU_POWER_PC_64);
    let state = file.fields().double(0x1_0000_1020).zeros(304).bytes;
    let section = Section {
        address: 0x1_0000_1000,
        ..SECTION
    };
    let file = file.thread(state, None).segment(&[section]).bytes();
    assert_eq!(layout_of(&file), Some(parsed(0x220, &[(0x200, 0x40)])));
}

#[test]
fn a_command_size_is_followed_except_by_segments() {
    for size in [0, 13] {
        let file = thin()
            .other_command(UUID_COMMAND, size)
            .segment(&[SECTION])
            .bytes();
        assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
    }
    let past_the_end = thin()
        .command_claiming(UUID_COMMAND, 0x10_0000)
        .segment(&[SECTION])
        .bytes();
    assert_eq!(layout_of(&past_the_end), None);
    let past_the_end_last = thin()
        .segment(&[SECTION])
        .command_claiming(UUID_COMMAND, 0x10_0000)
        .bytes();
    assert_eq!(
        layout_of(&past_the_end_last),
        Some(parsed(0, &[(0x200, 0x40)]))
    );
    let file = thin();
    let empty = file.segment_command(&[], 0, Some(0x400));
    let file = file.command(empty).segment(&[SECTION]).bytes();
    assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0x40)])));
}

#[test]
fn a_segment_lists_at_most_255_sections() {
    let file = thin();
    let too_many = file.segment_command(&[SECTION], 256, None);
    assert_eq!(layout_of(&file.command(too_many).bytes()), None);
    let most = vec![SECTION; 255];
    let file = thin().segment(&most).length(None).bytes();
    assert_eq!(layout_of(&file).unwrap().sections.len(), 255);
}

#[test]
fn sections_are_kept_in_command_order_even_past_the_end_of_the_file() {
    let far = Section {
        offset: 0x10_0000,
        ..SECTION
    };
    let near = Section {
        offset: 0x300,
        ..SECTION
    };
    let file = thin().segment(&[far]).segment(&[near]).bytes();
    assert_eq!(
        layout_of(&file),
        Some(parsed(0, &[(0x10_0000, 0x40), (0x300, 0x40)]))
    );
}

#[test]
fn a_section_cut_short_fails() {
    let file = thin().segment(&[SECTION, SECTION]).length(None).bytes();
    assert_eq!(layout_of(&file[..file.len() - 1]), None);
}

#[test]
fn a_section_size_is_rounded_to_its_alignment_unless_filled_with_zeros() {
    let with =
        |change: fn(Section) -> Section| layout_of(&thin().segment(&[change(SECTION)]).bytes());
    assert_eq!(
        with(|section| Section {
            align: 31,
            ..section
        }),
        Some(parsed(0, &[(0x200, 0x8000_0000)]))
    );
    assert_eq!(
        with(|section| Section {
            align: 32,
            ..section
        }),
        None
    );
    assert_eq!(
        with(|section| Section {
            align: 32,
            flags: ZERO_FILL,
            ..section
        }),
        None
    );
    for flags in [0x8000_0001, 0xc, 0x12] {
        let file = thin().segment(&[Section { flags, ..SECTION }]).bytes();
        assert_eq!(layout_of(&file), Some(parsed(0, &[(0x200, 0)])));
    }
    assert_eq!(
        with(|section| Section {
            flags: 0x2,
            ..section
        }),
        Some(parsed(0, &[(0x200, 0x40)]))
    );
    assert_eq!(
        with(|section| Section {
            size: 1 << 32,
            ..section
        }),
        None
    );
    assert_eq!(
        with(|section| Section {
            size: 1 << 32,
            flags: ZERO_FILL,
            ..section
        }),
        Some(parsed(0, &[(0x200, 0)]))
    );
    assert_eq!(
        with(|section| Section {
            size: 0xffff_ffff,
            align: 1,
            ..section
        }),
        None
    );
    assert_eq!(
        with(|section| Section {
            size: 0xffff_ffff,
            align: 0,
            ..section
        }),
        Some(parsed(0, &[(0x200, 0xffff_ffff)]))
    );
}

#[test]
fn the_section_count_is_kept_modulo_65536() {
    let mut file = thin();
    for _ in 0..258 {
        file = file.segment(&[SECTION; 255]);
    }
    let layout = layout_of(&file.length(None).bytes()).unwrap();
    assert_eq!(layout.sections.len(), 254);
}
