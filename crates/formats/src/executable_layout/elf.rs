use debar_matching::{ExecutableLayout, ExecutableSection, PlacesMarked};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::header_fields::{ByteOrder, HeaderFields, low_32_bits};
use crate::little_endian::read_within;
use crate::signature_program::{ExecutableFacts, ExecutableSectionFacts};

const MAGIC: &[u8] = b"\x7fELF";
const CLASS_AT: usize = 4;
const BYTE_ORDER_AT: usize = 5;
const LITTLE_ENDIAN: u8 = 1;
const MOST_PROGRAM_HEADERS: u16 = 128;
const MOST_SECTIONS: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Bits32,
    Bits64,
}

struct Shape {
    header_bytes: u64,
    program_header_bytes: u16,
    section_header_bytes: u16,
    address_mask: u64,
    entry_at: usize,
    program_headers_at: usize,
    section_headers_at: usize,
    program_header_bytes_at: usize,
    program_header_count_at: usize,
    section_header_bytes_at: usize,
    section_count_at: usize,
}

const SHAPE_32: Shape = Shape {
    header_bytes: 52,
    program_header_bytes: 32,
    section_header_bytes: 40,
    address_mask: 0xffff_ffff,
    entry_at: 24,
    program_headers_at: 28,
    section_headers_at: 32,
    program_header_bytes_at: 42,
    program_header_count_at: 44,
    section_header_bytes_at: 46,
    section_count_at: 48,
};

const SHAPE_64: Shape = Shape {
    header_bytes: 64,
    program_header_bytes: 56,
    section_header_bytes: 64,
    address_mask: u64::MAX,
    entry_at: 24,
    program_headers_at: 32,
    section_headers_at: 40,
    program_header_bytes_at: 54,
    program_header_count_at: 56,
    section_header_bytes_at: 58,
    section_count_at: 60,
};

impl Class {
    const fn shape(self) -> &'static Shape {
        match self {
            Self::Bits32 => &SHAPE_32,
            Self::Bits64 => &SHAPE_64,
        }
    }
}

struct FileHeader {
    class: Class,
    order: ByteOrder,
    entry: u64,
    program_headers_at: u64,
    section_headers_at: u64,
    program_header_bytes: u16,
    program_header_count: u16,
    section_header_bytes: u16,
    section_count: u16,
}

pub fn layout(object: &dyn ObjectBytes) -> Result<Option<ExecutableLayout>, InputError> {
    Ok(placed(object)?.map(|placed| ExecutableLayout {
        entry_point: placed.entry_point,
        sections: placed
            .sections
            .iter()
            .map(|section| ExecutableSection {
                start: section.start,
                length: section.length,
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
                start: section.start,
                length: section.length,
                ..ExecutableSectionFacts::default()
            })
            .collect(),
    }))
}

struct Placed {
    entry_point: u32,
    section_count: u16,
    sections: Vec<SectionHeader>,
}

struct SectionHeader {
    address: u32,
    start: u32,
    length: u32,
}

fn placed(object: &dyn ObjectBytes) -> Result<Option<Placed>, InputError> {
    let Some(header) = file_header(object)? else {
        return Ok(None);
    };
    let Some(entry_point) = entry_point(object, &header)? else {
        return Ok(None);
    };
    let Some(sections) = sections(object, &header)? else {
        return Ok(None);
    };
    Ok(Some(Placed {
        entry_point,
        section_count: header.section_count,
        sections,
    }))
}

fn file_header(object: &dyn ObjectBytes) -> Result<Option<FileHeader>, InputError> {
    let Some(first) = read_within(object, 0, SHAPE_32.header_bytes)? else {
        return Ok(None);
    };
    if !first.starts_with(MAGIC) {
        return Ok(None);
    }
    let class = match first.get(CLASS_AT) {
        Some(1) => Class::Bits32,
        Some(2) => Class::Bits64,
        _ => return Ok(None),
    };
    let order = if first.get(BYTE_ORDER_AT) == Some(&LITTLE_ENDIAN) {
        ByteOrder::Little
    } else {
        ByteOrder::Big
    };
    let shape = class.shape();
    let Some(whole) = read_within(object, 0, shape.header_bytes)? else {
        return Ok(None);
    };
    Ok(parse_file_header(&whole, class, order))
}

fn parse_file_header(whole: &[u8], class: Class, order: ByteOrder) -> Option<FileHeader> {
    let shape = class.shape();
    let fields = HeaderFields::of(whole, order);
    let word = |at: usize| match class {
        Class::Bits32 => fields.u32_at(at).map(u64::from),
        Class::Bits64 => fields.u64_at(at),
    };
    Some(FileHeader {
        class,
        order,
        entry: word(shape.entry_at)?,
        program_headers_at: word(shape.program_headers_at)?,
        section_headers_at: word(shape.section_headers_at)?,
        program_header_bytes: fields.u16_at(shape.program_header_bytes_at)?,
        program_header_count: fields.u16_at(shape.program_header_count_at)?,
        section_header_bytes: fields.u16_at(shape.section_header_bytes_at)?,
        section_count: fields.u16_at(shape.section_count_at)?,
    })
}

fn entry_point(object: &dyn ObjectBytes, header: &FileHeader) -> Result<Option<u32>, InputError> {
    if header.program_header_count > MOST_PROGRAM_HEADERS {
        return Ok(None);
    }
    if header.program_header_count == 0 || header.entry == 0 {
        return Ok(Some(0));
    }
    let shape = header.class.shape();
    if header.program_header_bytes != shape.program_header_bytes {
        return Ok(None);
    }
    let mut segments = Vec::with_capacity(usize::from(header.program_header_count));
    for at in table_offsets(
        header,
        header.program_headers_at,
        shape.program_header_bytes,
    )
    .take(usize::from(header.program_header_count))
    {
        let Some(entry) = read_within(object, at, u64::from(shape.program_header_bytes))? else {
            return Ok(None);
        };
        let Some(parsed) = segment(&HeaderFields::of(&entry, header.order), header.class) else {
            return Ok(None);
        };
        segments.push(parsed);
    }
    let mask = shape.address_mask;
    let holding = segments.iter().find(|segment| {
        segment.address <= header.entry
            && (segment.address.wrapping_add(segment.memory_bytes) & mask) > header.entry
    });
    Ok(holding.map(|segment| {
        low_32_bits(
            header
                .entry
                .wrapping_sub(segment.address)
                .wrapping_add(segment.offset)
                & mask,
        )
    }))
}

struct Segment {
    offset: u64,
    address: u64,
    memory_bytes: u64,
}

fn segment(fields: &HeaderFields<'_>, class: Class) -> Option<Segment> {
    Some(match class {
        Class::Bits32 => Segment {
            offset: u64::from(fields.u32_at(4)?),
            address: u64::from(fields.u32_at(8)?),
            memory_bytes: u64::from(fields.u32_at(20)?),
        },
        Class::Bits64 => Segment {
            offset: fields.u64_at(8)?,
            address: fields.u64_at(16)?,
            memory_bytes: fields.u64_at(40)?,
        },
    })
}

fn sections(
    object: &dyn ObjectBytes,
    header: &FileHeader,
) -> Result<Option<Vec<SectionHeader>>, InputError> {
    if header.section_count > MOST_SECTIONS {
        return Ok(None);
    }
    let shape = header.class.shape();
    if header.section_header_bytes != shape.section_header_bytes {
        return Ok(None);
    }
    let mut sections = Vec::with_capacity(usize::from(header.section_count));
    for at in table_offsets(
        header,
        header.section_headers_at,
        shape.section_header_bytes,
    )
    .take(usize::from(header.section_count))
    {
        let Some(entry) = read_within(object, at, u64::from(shape.section_header_bytes))? else {
            return Ok(None);
        };
        let fields = HeaderFields::of(&entry, header.order);
        let Some((address, offset, size)) = section_extent(&fields, header.class) else {
            return Ok(None);
        };
        sections.push(SectionHeader {
            address: low_32_bits(address),
            start: low_32_bits(offset),
            length: low_32_bits(size),
        });
    }
    Ok(Some(sections))
}

fn section_extent(fields: &HeaderFields<'_>, class: Class) -> Option<(u64, u64, u64)> {
    match class {
        Class::Bits32 => Some((
            u64::from(fields.u32_at(12)?),
            u64::from(fields.u32_at(16)?),
            u64::from(fields.u32_at(20)?),
        )),
        Class::Bits64 => Some((fields.u64_at(16)?, fields.u64_at(24)?, fields.u64_at(32)?)),
    }
}

fn table_offsets(header: &FileHeader, first: u64, entry_bytes: u16) -> impl Iterator<Item = u64> {
    let mask = header.class.shape().address_mask;
    std::iter::successors(Some(first), move |at| {
        Some(at.wrapping_add(u64::from(entry_bytes)) & mask)
    })
}
