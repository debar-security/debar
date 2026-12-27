use debar_matching::{ExecutableLayout, ExecutableSection, PlacesMarked};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::header_fields::{ByteOrder, HeaderFields, low_32_bits};
use crate::little_endian::read_within;
use crate::signature_program::{ExecutableFacts, ExecutableSectionFacts};

const HEADER_BYTES: u64 = 28;
const CPU_TYPE_AT: usize = 4;
const COMMAND_COUNT_AT: usize = 16;
const MOST_COMMANDS: u32 = 1024;
const COMMAND_HEAD_BYTES: u64 = 8;
const THREAD_COMMANDS: [u32; 2] = [4, 5];
const THREAD_FLAVOR_AND_COUNT_BYTES: u64 = 8;
const MOST_SECTIONS_IN_A_SEGMENT: u32 = 255;
const LARGEST_ALIGNMENT_EXPONENT: u32 = 31;
const ZERO_FILL_SECTION_TYPES: [u32; 3] = [0x1, 0xc, 0x12];
const SECTION_TYPE_MASK: u32 = 0xff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Bits32,
    Bits64,
}

struct Shape {
    first_command_at: u64,
    segment_command: u32,
    segment_body_bytes: u64,
    section_count_in_body_at: usize,
    section_bytes: u8,
    section_fields_at: SectionFields,
}

struct SectionFields {
    address: usize,
    size: usize,
    file_offset: usize,
    alignment_exponent: usize,
    flags: usize,
}

const SHAPE_32: Shape = Shape {
    first_command_at: 28,
    segment_command: 0x1,
    segment_body_bytes: 48,
    section_count_in_body_at: 40,
    section_bytes: 68,
    section_fields_at: SectionFields {
        address: 32,
        size: 36,
        file_offset: 40,
        alignment_exponent: 44,
        flags: 56,
    },
};

const SHAPE_64: Shape = Shape {
    first_command_at: 32,
    segment_command: 0x19,
    segment_body_bytes: 64,
    section_count_in_body_at: 56,
    section_bytes: 80,
    section_fields_at: SectionFields {
        address: 32,
        size: 40,
        file_offset: 48,
        alignment_exponent: 52,
        flags: 64,
    },
};

impl Width {
    const fn shape(self) -> &'static Shape {
        match self {
            Self::Bits32 => &SHAPE_32,
            Self::Bits64 => &SHAPE_64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreadState {
    X86,
    PowerPc,
    PowerPc64,
}

impl ThreadState {
    const fn of_cpu(cpu_type: u32) -> Option<Self> {
        match cpu_type {
            7 => Some(Self::X86),
            18 => Some(Self::PowerPc),
            0x0100_0012 => Some(Self::PowerPc64),
            _ => None,
        }
    }

    const fn bytes(self) -> u64 {
        match self {
            Self::X86 => 64,
            Self::PowerPc => 160,
            Self::PowerPc64 => 312,
        }
    }
}

struct FileHeader {
    width: Width,
    order: ByteOrder,
    thread_state: Option<ThreadState>,
    command_count: u32,
}

struct Section {
    file_offset: u32,
    address: u32,
    address_span: u32,
    raw_length: u32,
}

struct Commands {
    sections: Vec<Section>,
    section_count: u32,
    entry_address: u32,
}

pub fn layout(object: &dyn ObjectBytes) -> Result<Option<ExecutableLayout>, InputError> {
    Ok(placed(object)?.map(|placed| ExecutableLayout {
        entry_point: placed.entry_point,
        sections: placed
            .sections
            .iter()
            .map(|section| ExecutableSection {
                start: section.file_offset,
                length: section.raw_length,
            })
            .collect(),
        version_information: PlacesMarked::default(),
    }))
}

pub fn program_facts(object: &dyn ObjectBytes) -> Result<Option<ExecutableFacts>, InputError> {
    Ok(placed(object)?.map(|placed| ExecutableFacts {
        entry_point: placed.entry_point,
        section_count: placed.section_count,
        header_bytes: 0,
        header_offset: 0,
        headers: None,
        sections: placed
            .sections
            .iter()
            .map(|section| ExecutableSectionFacts {
                virtual_address: section.address,
                virtual_size: section.address_span,
                start: section.file_offset,
                length: section.raw_length,
                ..ExecutableSectionFacts::default()
            })
            .collect(),
    }))
}

struct Placed {
    entry_point: u32,
    section_count: u16,
    sections: Vec<Section>,
}

fn placed(object: &dyn ObjectBytes) -> Result<Option<Placed>, InputError> {
    let Some(header) = file_header(object)? else {
        return Ok(None);
    };
    let Some(commands) = commands(object, &header)? else {
        return Ok(None);
    };
    Ok(placed_from(commands))
}

fn file_header(object: &dyn ObjectBytes) -> Result<Option<FileHeader>, InputError> {
    let Some(bytes) = read_within(object, 0, HEADER_BYTES)? else {
        return Ok(None);
    };
    let (width, order) = match bytes.first_chunk::<4>() {
        Some([0xce, 0xfa, 0xed, 0xfe]) => (Width::Bits32, ByteOrder::Little),
        Some([0xcf, 0xfa, 0xed, 0xfe]) => (Width::Bits64, ByteOrder::Little),
        Some([0xfe, 0xed, 0xfa, 0xce]) => (Width::Bits32, ByteOrder::Big),
        Some([0xfe, 0xed, 0xfa, 0xcf]) => (Width::Bits64, ByteOrder::Big),
        _ => return Ok(None),
    };
    let fields = HeaderFields::of(&bytes, order);
    let (Some(cpu_type), Some(command_count)) =
        (fields.u32_at(CPU_TYPE_AT), fields.u32_at(COMMAND_COUNT_AT))
    else {
        return Ok(None);
    };
    if command_count == 0 || command_count > MOST_COMMANDS {
        return Ok(None);
    }
    Ok(Some(FileHeader {
        width,
        order,
        thread_state: ThreadState::of_cpu(cpu_type),
        command_count,
    }))
}

fn commands(object: &dyn ObjectBytes, header: &FileHeader) -> Result<Option<Commands>, InputError> {
    let shape = header.width.shape();
    let mut walk = Commands {
        sections: Vec::new(),
        section_count: 0,
        entry_address: 0,
    };
    let mut at = shape.first_command_at;
    for _ in 0..header.command_count {
        let Some(head) = read_within(object, at, COMMAND_HEAD_BYTES)? else {
            return Ok(None);
        };
        let fields = HeaderFields::of(&head, header.order);
        let (Some(command), Some(command_bytes)) = (fields.u32_at(0), fields.u32_at(4)) else {
            return Ok(None);
        };
        let after_head = at.saturating_add(COMMAND_HEAD_BYTES);
        let next = match (command, header.thread_state) {
            (command, _) if command == shape.segment_command => {
                segment(object, header, after_head, &mut walk)?
            }
            (command, Some(state)) if THREAD_COMMANDS.contains(&command) => {
                thread(object, header, state, after_head, &mut walk)?
            }
            _ => Some(
                after_head
                    .saturating_add(u64::from(command_bytes).saturating_sub(COMMAND_HEAD_BYTES)),
            ),
        };
        let Some(next) = next else {
            return Ok(None);
        };
        at = next;
    }
    Ok(Some(walk))
}

fn segment(
    object: &dyn ObjectBytes,
    header: &FileHeader,
    at: u64,
    walk: &mut Commands,
) -> Result<Option<u64>, InputError> {
    let shape = header.width.shape();
    let Some(body) = read_within(object, at, shape.segment_body_bytes)? else {
        return Ok(None);
    };
    let Some(count) = HeaderFields::of(&body, header.order).u32_at(shape.section_count_in_body_at)
    else {
        return Ok(None);
    };
    if count > MOST_SECTIONS_IN_A_SEGMENT {
        return Ok(None);
    }
    let table_at = at.saturating_add(shape.segment_body_bytes);
    let table_bytes = u64::from(shape.section_bytes).saturating_mul(u64::from(count));
    let Some(table) = read_within(object, table_at, table_bytes)? else {
        return Ok(None);
    };
    for entry in table.chunks_exact(usize::from(shape.section_bytes)) {
        let Some(section) = section(&HeaderFields::of(entry, header.order), header.width) else {
            return Ok(None);
        };
        walk.section_count = walk.section_count.saturating_add(1);
        if walk.sections.len() < usize::from(u16::MAX) {
            walk.sections.push(section);
        }
    }
    Ok(Some(table_at.saturating_add(table_bytes)))
}

fn section(fields: &HeaderFields<'_>, width: Width) -> Option<Section> {
    let at = &width.shape().section_fields_at;
    let (address, size) = match width {
        Width::Bits32 => (
            u64::from(fields.u32_at(at.address)?),
            u64::from(fields.u32_at(at.size)?),
        ),
        Width::Bits64 => (fields.u64_at(at.address)?, fields.u64_at(at.size)?),
    };
    let alignment_exponent = fields.u32_at(at.alignment_exponent)?;
    let flags = fields.u32_at(at.flags)?;
    Some(Section {
        file_offset: fields.u32_at(at.file_offset)?,
        address: low_32_bits(address),
        address_span: low_32_bits(size),
        raw_length: raw_length(size, alignment_exponent, flags)?,
    })
}

fn raw_length(size: u64, alignment_exponent: u32, flags: u32) -> Option<u32> {
    if alignment_exponent > LARGEST_ALIGNMENT_EXPONENT {
        return None;
    }
    if ZERO_FILL_SECTION_TYPES.contains(&(flags & SECTION_TYPE_MASK)) {
        return Some(0);
    }
    let size = u32::try_from(size).ok()?;
    let unit = 1u64.checked_shl(alignment_exponent)?;
    let rounded = u64::from(size).div_ceil(unit).checked_mul(unit)?;
    u32::try_from(rounded).ok()
}

fn thread(
    object: &dyn ObjectBytes,
    header: &FileHeader,
    state: ThreadState,
    at: u64,
    walk: &mut Commands,
) -> Result<Option<u64>, InputError> {
    let state_at = at.saturating_add(THREAD_FLAVOR_AND_COUNT_BYTES);
    let Some(bytes) = read_within(object, state_at, state.bytes())? else {
        return Ok(None);
    };
    let fields = HeaderFields::of(&bytes, header.order);
    match state {
        ThreadState::X86 => {}
        ThreadState::PowerPc => {
            let Some(address) = fields.u32_at(0) else {
                return Ok(None);
            };
            walk.entry_address = address;
        }
        ThreadState::PowerPc64 => {
            let Some(address) = fields.u64_at(0) else {
                return Ok(None);
            };
            walk.entry_address = low_32_bits(address);
        }
    }
    Ok(Some(state_at.saturating_add(state.bytes())))
}

fn placed_from(mut commands: Commands) -> Option<Placed> {
    let section_count = low_16_bits(commands.section_count);
    commands.sections.truncate(usize::from(section_count));
    let entry_point = if commands.entry_address == 0 || commands.section_count == 0 {
        commands.entry_address
    } else {
        entry_offset(commands.entry_address, &commands.sections)?
    };
    Some(Placed {
        entry_point,
        section_count,
        sections: commands.sections,
    })
}

fn entry_offset(entry_address: u32, sections: &[Section]) -> Option<u32> {
    sections
        .iter()
        .find(|section| {
            section.address <= entry_address
                && section.address.wrapping_add(section.address_span) > entry_address
        })
        .map(|section| {
            entry_address
                .wrapping_sub(section.address)
                .wrapping_add(section.file_offset)
        })
}

const fn low_16_bits(value: u32) -> u16 {
    let [first, second, ..] = value.to_le_bytes();
    u16::from_le_bytes([first, second])
}
