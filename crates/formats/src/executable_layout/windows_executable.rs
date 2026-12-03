use debar_matching::{ExecutableLayout, ExecutableSection, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::header_fields::{ByteOrder, HeaderFields};
use crate::executable_layout::version_information::{AddressMap, ResourceDirectory, string_keys};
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
const RESOURCE_DIRECTORY_INDEX: u32 = 2;
const MOST_DATA_DIRECTORIES: u32 = 16;
const SECTION_HEADER_BYTES: usize = 40;
const SECTION_TABLE_ENTRY_BYTES: u64 = 40;
const FALLBACK_FILE_ALIGNMENT: u32 = 0x200;
const SIGN_BIT: u32 = 0x8000_0000;
const LARGEST_HASHED_SECTION: u32 = 1 << 30;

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
    resource_directory: Option<ResourceDirectory>,
    section_table: Vec<SectionHeader>,
}

#[derive(Clone, Copy)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionsBeyondTheEnd {
    KeptEmpty,
    Removed,
}

pub fn layout(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Option<ExecutableLayout>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::KeptEmpty)? else {
        return Ok(None);
    };
    let version_information = match &parsed.headers.resource_directory {
        Some(resources) => {
            string_keys(object, resources, &parsed.addresses(object.length()), work)?
        }
        None => Vec::new(),
    };
    Ok(Some(ExecutableLayout {
        entry_point: parsed.entry_point,
        sections: parsed
            .sections
            .iter()
            .map(PlacedSection::in_the_file)
            .collect(),
        version_information,
    }))
}

pub struct HashedSections {
    pub sections: Vec<ExecutableSection>,
    pub one_over_the_largest_skipped: bool,
}

pub fn hashed_sections(object: &dyn ObjectBytes) -> Result<HashedSections, InputError> {
    let Some(Parsed {
        sections: placed, ..
    }) = parsed(object, SectionsBeyondTheEnd::Removed)?
    else {
        return Ok(HashedSections {
            sections: Vec::new(),
            one_over_the_largest_skipped: false,
        });
    };
    Ok(HashedSections {
        sections: placed
            .iter()
            .filter(|section| section.length != 0 && section.length <= LARGEST_HASHED_SECTION)
            .map(PlacedSection::in_the_file)
            .collect(),
        one_over_the_largest_skipped: placed
            .iter()
            .any(|section| section.length > LARGEST_HASHED_SECTION),
    })
}

struct Parsed {
    headers: Headers,
    sections: Vec<PlacedSection>,
    entry_point: u32,
}

impl Parsed {
    fn addresses(&self, object_length: u64) -> SectionAddresses<'_> {
        SectionAddresses::of(&self.headers, &self.sections, object_length)
    }
}

fn parsed(
    object: &dyn ObjectBytes,
    beyond_the_end: SectionsBeyondTheEnd,
) -> Result<Option<Parsed>, InputError> {
    let Some(headers) = headers(object)? else {
        return Ok(None);
    };
    let Some(sections) = placed_sections(&headers, object.length(), beyond_the_end) else {
        return Ok(None);
    };
    let addresses = SectionAddresses::of(&headers, &sections, object.length());
    let Some(entry_point) = addresses.file_offset(headers.entry_point_address) else {
        return Ok(None);
    };
    Ok(Some(Parsed {
        headers,
        sections,
        entry_point,
    }))
}

impl PlacedSection {
    const fn in_the_file(&self) -> ExecutableSection {
        ExecutableSection {
            start: self.start,
            length: self.length,
        }
    }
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
    let Some(new_header_at) = HeaderFields::of(&pointer, ByteOrder::Little).u32_at(0) else {
        return Ok(None);
    };
    let new_header_at = u64::from(new_header_at);
    if new_header_at == 0 {
        return Ok(None);
    }
    let Some(file_header) = read_within(object, new_header_at, FILE_HEADER_BYTES)? else {
        return Ok(None);
    };
    if !file_header.starts_with(NEW_HEADER_MAGIC) {
        return Ok(None);
    }
    let Some((section_count, optional_header_bytes)) = file_header_fields(&file_header) else {
        return Ok(None);
    };
    if section_count == 0 || optional_header_bytes < PE32.fixed_bytes {
        return Ok(None);
    }
    let optional_header_at = new_header_at.saturating_add(FILE_HEADER_BYTES);
    let Some(optional_header) = read_within(object, optional_header_at, PE32.fixed_bytes)? else {
        return Ok(None);
    };
    let Some(optional_magic) = HeaderFields::of(&optional_header, ByteOrder::Little).u16_at(0)
    else {
        return Ok(None);
    };
    let shape = if optional_magic == PE32_PLUS_MAGIC {
        &PE32_PLUS
    } else {
        &PE32
    };
    let Some(fixed) = read_within(object, optional_header_at, shape.fixed_bytes)? else {
        return Ok(None);
    };
    let Some(optional) = optional_header_fields(&fixed, shape) else {
        return Ok(None);
    };
    let data_directories = optional.data_directory_count.min(MOST_DATA_DIRECTORIES);
    let least_optional_header_bytes = shape
        .fixed_bytes
        .saturating_add(DATA_DIRECTORY_BYTES.saturating_mul(u64::from(data_directories)));
    if optional_header_bytes < least_optional_header_bytes {
        return Ok(None);
    }
    let resource_directory = if data_directories > RESOURCE_DIRECTORY_INDEX {
        resource_directory(object, optional_header_at.saturating_add(shape.fixed_bytes))?
    } else {
        None
    };
    let section_table_at = optional_header_at.saturating_add(optional_header_bytes);
    let section_table_bytes = u64::from(section_count).saturating_mul(SECTION_TABLE_ENTRY_BYTES);
    let Some(section_table) = read_within(object, section_table_at, section_table_bytes)? else {
        return Ok(None);
    };
    let Some(parsed_headers) = parse_section_headers(&section_table) else {
        return Ok(None);
    };
    Ok(Some(Headers {
        entry_point_address: optional.entry_point_address,
        section_alignment: optional.section_alignment,
        file_alignment: optional.file_alignment,
        header_bytes: optional.header_bytes,
        resource_directory,
        section_table: parsed_headers,
    }))
}

fn resource_directory(
    object: &dyn ObjectBytes,
    data_directories_at: u64,
) -> Result<Option<ResourceDirectory>, InputError> {
    let at = data_directories_at
        .saturating_add(DATA_DIRECTORY_BYTES.saturating_mul(u64::from(RESOURCE_DIRECTORY_INDEX)));
    let Some(directory) = read_within(object, at, DATA_DIRECTORY_BYTES)? else {
        return Ok(None);
    };
    let fields = HeaderFields::of(&directory, ByteOrder::Little);
    Ok(fields
        .u32_at(0)
        .zip(fields.u32_at(4))
        .map(|(address, size)| ResourceDirectory { address, size }))
}

struct OptionalHeaderFields {
    data_directory_count: u32,
    entry_point_address: u32,
    section_alignment: u32,
    file_alignment: u32,
    header_bytes: u32,
}

fn file_header_fields(file_header: &[u8]) -> Option<(u16, u64)> {
    let fields = HeaderFields::of(file_header, ByteOrder::Little);
    Some((
        fields.u16_at(SECTION_COUNT_AT)?,
        u64::from(fields.u16_at(OPTIONAL_HEADER_BYTES_AT)?),
    ))
}

fn optional_header_fields(
    fixed: &[u8],
    shape: &OptionalHeaderShape,
) -> Option<OptionalHeaderFields> {
    let fields = HeaderFields::of(fixed, ByteOrder::Little);
    Some(OptionalHeaderFields {
        data_directory_count: fields.u32_at(shape.data_directory_count_at)?,
        entry_point_address: fields.u32_at(ENTRY_POINT_AT)?,
        section_alignment: fields.u32_at(SECTION_ALIGNMENT_AT)?,
        file_alignment: fields.u32_at(FILE_ALIGNMENT_AT)?,
        header_bytes: fields.u32_at(HEADERS_BYTES_AT)?,
    })
}

fn parse_section_headers(section_table: &[u8]) -> Option<Vec<SectionHeader>> {
    section_table
        .as_chunks::<SECTION_HEADER_BYTES>()
        .0
        .iter()
        .map(|entry| {
            let fields = HeaderFields::of(entry, ByteOrder::Little);
            Some(SectionHeader {
                virtual_size: fields.u32_at(8)?,
                virtual_address: fields.u32_at(12)?,
                raw_bytes: fields.u32_at(16)?,
                raw_pointer: fields.u32_at(20)?,
            })
        })
        .collect()
}

fn section_headers(headers: &Headers) -> impl Iterator<Item = SectionHeader> + '_ {
    headers.section_table.iter().copied()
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

fn placed_sections(
    headers: &Headers,
    object_length: u64,
    beyond_the_end: SectionsBeyondTheEnd,
) -> Option<Vec<PlacedSection>> {
    let file_alignment = file_alignment(headers);
    let mut sections_left = section_headers(headers).count();
    let mut placed = Vec::with_capacity(sections_left);
    for header in section_headers(headers) {
        if beyond_the_end == SectionsBeyondTheEnd::Removed
            && starts_beyond_the_end(&header, file_alignment, object_length)
        {
            if sections_left == 1 {
                return None;
            }
            sections_left = sections_left.saturating_sub(1);
            continue;
        }
        placed.push(placed_section(
            &header,
            headers.section_alignment,
            file_alignment,
            object_length,
        )?);
    }
    Some(placed)
}

fn starts_beyond_the_end(header: &SectionHeader, file_alignment: u32, object_length: u64) -> bool {
    aligned_up(header.raw_bytes, file_alignment) != 0
        && (u64::from(aligned_down(header.raw_pointer, file_alignment)) >= object_length
            || u64::from(header.raw_pointer) >= object_length)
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
        if starts_beyond_the_end(header, file_alignment, object_length) {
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

struct SectionAddresses<'s> {
    headers_end: u32,
    sections: &'s [PlacedSection],
    object_length: u64,
}

impl<'s> SectionAddresses<'s> {
    fn of(headers: &Headers, sections: &'s [PlacedSection], object_length: u64) -> Self {
        Self {
            headers_end: aligned_up(headers.header_bytes, headers.section_alignment),
            sections,
            object_length,
        }
    }
}

impl AddressMap for SectionAddresses<'_> {
    fn file_offset(&self, address: u32) -> Option<u32> {
        if address < self.headers_end {
            return (u64::from(address) < self.object_length).then_some(address);
        }
        self.sections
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
