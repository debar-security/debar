use debar_matching::{ExecutableLayout, ExecutableSection};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::header_fields::{ByteOrder, HeaderFields};
use crate::little_endian::read_within;

const DOS_MAGICS: [&[u8]; 2] = [b"MZ", b"ZM"];
const NEW_HEADER_POINTER_AT: u64 = 0x3c;
const NEW_HEADER_MAGIC: &[u8] = b"PE\0\0";
const FILE_HEADER_BYTES: u64 = 24;
const SECTION_COUNT_AT: usize = 6;
const OPTIONAL_HEADER_BYTES_AT: usize = 20;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const ENTRY_POINT_AT: usize = 16;
const SECTION_ALIGNMENT_AT: usize = 32;
const FILE_ALIGNMENT_AT: usize = 36;
const HEADERS_BYTES_AT: usize = 60;
const DATA_DIRECTORY_BYTES: u64 = 8;
const MOST_DATA_DIRECTORIES: u32 = 16;
const SECTION_HEADER_BYTES: usize = 40;
const SECTION_TABLE_ENTRY_BYTES: u64 = 40;
const FALLBACK_FILE_ALIGNMENT: u32 = 0x200;
const SIGN_BIT: u32 = 0x8000_0000;

struct OptionalHeaderShape {
    fixed_bytes: u64,
    data_directory_count_at: usize,
}

const PE32: OptionalHeaderShape = OptionalHeaderShape {
    fixed_bytes: 96,
    data_directory_count_at: 92,
};

const PE32_PLUS: OptionalHeaderShape = OptionalHeaderShape {
    fixed_bytes: 112,
    data_directory_count_at: 108,
};

struct Headers {
    entry_point_address: u32,
    section_alignment: u32,
    file_alignment: u32,
    header_bytes: u32,
    section_table: Vec<u8>,
}

struct SectionHeader {
    virtual_address: u32,
    virtual_size: u32,
    raw_bytes: u32,
    raw_pointer: u32,
}

#[derive(Debug, Clone, Copy)]
struct PlacedSection {
    virtual_address: u32,
    start: u32,
    length: u32,
}

pub fn layout(object: &dyn ObjectBytes) -> Result<Option<ExecutableLayout>, InputError> {
    let Some(headers) = headers(object)? else {
        return Ok(None);
    };
    let Some(sections) = placed_sections(&headers, object.length()) else {
        return Ok(None);
    };
    let Some(entry_point) = entry_point(&headers, &sections, object.length()) else {
        return Ok(None);
    };
    Ok(Some(ExecutableLayout {
        entry_point,
        sections: sections
            .iter()
            .map(|section| ExecutableSection {
                start: section.start,
                length: section.length,
            })
            .collect(),
        version_information: Vec::new(),
    }))
}

fn headers(object: &dyn ObjectBytes) -> Result<Option<Headers>, InputError> {
    let Some(dos_magic) = read_within(object, 0, 2)? else {
        return Ok(None);
    };
    if !DOS_MAGICS.contains(&dos_magic.as_slice()) {
        return Ok(None);
    }
    let Some(pointer) = read_within(object, NEW_HEADER_POINTER_AT, 4)? else {
        return Ok(None);
    };
    let new_header_at = u64::from(HeaderFields::of(&pointer, ByteOrder::Little).u32_at(0));
    if new_header_at == 0 {
        return Ok(None);
    }
    let Some(file_header) = read_within(object, new_header_at, FILE_HEADER_BYTES)? else {
        return Ok(None);
    };
    if !file_header.starts_with(NEW_HEADER_MAGIC) {
        return Ok(None);
    }
    let file_fields = HeaderFields::of(&file_header, ByteOrder::Little);
    let section_count = file_fields.u16_at(SECTION_COUNT_AT);
    let optional_header_bytes = u64::from(file_fields.u16_at(OPTIONAL_HEADER_BYTES_AT));
    if section_count == 0 || optional_header_bytes < PE32.fixed_bytes {
        return Ok(None);
    }
    let optional_header_at = new_header_at.saturating_add(FILE_HEADER_BYTES);
    let Some(optional_header) = read_within(object, optional_header_at, PE32.fixed_bytes)? else {
        return Ok(None);
    };
    let optional_fields = HeaderFields::of(&optional_header, ByteOrder::Little);
    let shape = if optional_fields.u16_at(0) == PE32_PLUS_MAGIC {
        &PE32_PLUS
    } else {
        &PE32
    };
    let Some(fixed) = read_within(object, optional_header_at, shape.fixed_bytes)? else {
        return Ok(None);
    };
    let fixed_fields = HeaderFields::of(&fixed, ByteOrder::Little);
    let data_directories = fixed_fields
        .u32_at(shape.data_directory_count_at)
        .min(MOST_DATA_DIRECTORIES);
    let least_optional_header_bytes = shape
        .fixed_bytes
        .saturating_add(DATA_DIRECTORY_BYTES.saturating_mul(u64::from(data_directories)));
    if optional_header_bytes < least_optional_header_bytes {
        return Ok(None);
    }
    let section_table_at = optional_header_at.saturating_add(optional_header_bytes);
    let section_table_bytes = u64::from(section_count).saturating_mul(SECTION_TABLE_ENTRY_BYTES);
    let Some(section_table) = read_within(object, section_table_at, section_table_bytes)? else {
        return Ok(None);
    };
    Ok(Some(Headers {
        entry_point_address: fixed_fields.u32_at(ENTRY_POINT_AT),
        section_alignment: fixed_fields.u32_at(SECTION_ALIGNMENT_AT),
        file_alignment: fixed_fields.u32_at(FILE_ALIGNMENT_AT),
        header_bytes: fixed_fields.u32_at(HEADERS_BYTES_AT),
        section_table,
    }))
}

fn section_headers(headers: &Headers) -> impl Iterator<Item = SectionHeader> + '_ {
    headers
        .section_table
        .as_chunks::<SECTION_HEADER_BYTES>()
        .0
        .iter()
        .map(|entry| {
            let fields = HeaderFields::of(entry, ByteOrder::Little);
            SectionHeader {
                virtual_size: fields.u32_at(8),
                virtual_address: fields.u32_at(12),
                raw_bytes: fields.u32_at(16),
                raw_pointer: fields.u32_at(20),
            }
        })
}

fn file_alignment(headers: &Headers) -> u32 {
    let declared = headers.file_alignment;
    if declared == FALLBACK_FILE_ALIGNMENT || declared == 0 {
        return declared;
    }
    let falls_back = section_headers(headers).any(|section| {
        section.raw_bytes != 0
            && section.raw_pointer.checked_rem(declared) != Some(0)
            && section.raw_pointer.checked_rem(FALLBACK_FILE_ALIGNMENT) == Some(0)
    });
    if falls_back {
        FALLBACK_FILE_ALIGNMENT
    } else {
        declared
    }
}

fn placed_sections(headers: &Headers, object_length: u64) -> Option<Vec<PlacedSection>> {
    let file_alignment = file_alignment(headers);
    section_headers(headers)
        .map(|header| {
            placed_section(
                &header,
                headers.section_alignment,
                file_alignment,
                object_length,
            )
        })
        .collect()
}

fn placed_section(
    header: &SectionHeader,
    section_alignment: u32,
    file_alignment: u32,
    object_length: u64,
) -> Option<PlacedSection> {
    let start = aligned_down(header.raw_pointer, file_alignment);
    let mut length = aligned_up(header.raw_bytes, file_alignment);
    let mut declared_length = header.raw_bytes;
    if length != 0 {
        if u64::from(start) >= object_length || u64::from(header.raw_pointer) >= object_length {
            length = 0;
            declared_length = 0;
        } else {
            length = cut_at_the_end(start, length, object_length);
            declared_length = cut_at_the_end(header.raw_pointer, declared_length, object_length);
        }
    }
    let sign_bit_set = header.virtual_address >= SIGN_BIT
        || header.virtual_size >= SIGN_BIT
        || (length != 0 && header.raw_pointer >= SIGN_BIT)
        || declared_length >= SIGN_BIT;
    (!sign_bit_set).then_some(PlacedSection {
        virtual_address: aligned_down(header.virtual_address, section_alignment),
        start,
        length,
    })
}

fn cut_at_the_end(start: u32, length: u32, object_length: u64) -> u32 {
    let end = u64::from(start).saturating_add(u64::from(length));
    if end <= object_length {
        return length;
    }
    object_length
        .checked_sub(u64::from(start))
        .and_then(|remaining| u32::try_from(remaining).ok())
        .unwrap_or(length)
}

fn entry_point(headers: &Headers, sections: &[PlacedSection], object_length: u64) -> Option<u32> {
    let address = headers.entry_point_address;
    if address < aligned_up(headers.header_bytes, headers.section_alignment) {
        return (u64::from(address) < object_length).then_some(address);
    }
    sections
        .iter()
        .rev()
        .find(|section| {
            section.length != 0
                && section.virtual_address <= address
                && section.length > address.wrapping_sub(section.virtual_address)
        })
        .map(|section| {
            address
                .wrapping_sub(section.virtual_address)
                .wrapping_add(section.start)
        })
}

fn aligned_down(value: u32, alignment: u32) -> u32 {
    match value.checked_div(alignment) {
        Some(whole) => whole.wrapping_mul(alignment),
        None => value,
    }
}

fn aligned_up(value: u32, alignment: u32) -> u32 {
    match (value.checked_div(alignment), value.checked_rem(alignment)) {
        (Some(whole), Some(rest)) => whole
            .wrapping_add(u32::from(rest != 0))
            .wrapping_mul(alignment),
        _ => value,
    }
}
