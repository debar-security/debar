use debar_matching::{
    ExecutableLayout, ExecutableSection, PlacesMarked, VersionInformationNeed, WorkMeter,
};
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_instructions::charge_instructions;
use crate::executable_layout::address_index::{AddressIndex, MappedSection};
use crate::executable_layout::header_fields::{ByteOrder, HeaderFields};
use crate::executable_layout::version_information::{
    AddressMap, ResourceDirectory, RoomForVersionInformation, string_keys,
};
use crate::little_endian::read_within;
use crate::signature_program::{ExecutableFacts, ExecutableHeaders, ExecutableSectionFacts};

const DOS_MAGICS: [&[u8]; 2] = [b"MZ", b"ZM"];
const NEW_HEADER_POINTER_AT: u64 = 0x3c;
const NEW_HEADER_MAGIC: &[u8] = b"PE\0\0";
const FILE_HEADER_BYTES: u64 = 24;
const SECTION_COUNT_AT: usize = 6;
const CHARACTERISTICS_AT: usize = 22;
const LIBRARY_FLAG: u16 = 0x2000;
const OPTIONAL_HEADER_BYTES_AT: usize = 20;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const ENTRY_POINT_AT: usize = 16;
const IMAGE_BASE_AT: usize = 28;
const SECTION_ALIGNMENT_AT: usize = 32;
const FILE_ALIGNMENT_AT: usize = 36;
const HEADERS_BYTES_AT: usize = 60;
const CHECKSUM_OFFSET: u64 = 64;
const DATA_DIRECTORY_BYTES: u64 = 8;
const IMPORT_DIRECTORY_INDEX: u32 = 1;
const RESOURCE_DIRECTORY_INDEX: u32 = 2;
const CERTIFICATE_TABLE_INDEX: u32 = 4;
const DEBUG_DIRECTORY_INDEX: u32 = 6;
const MOST_DATA_DIRECTORIES: u32 = 16;
const SECTION_HEADER_BYTES: usize = 40;
const SECTION_CHARACTERISTICS_AT: usize = 36;
const SECTION_TABLE_ENTRY_BYTES: u64 = 40;
const FALLBACK_FILE_ALIGNMENT: u32 = 0x200;
const SIGN_BIT: u32 = 0x8000_0000;
const LARGEST_HASHED_SECTION: u32 = 1 << 30;
const INSTRUCTIONS_FOR_THE_HEADERS: u64 = 10_000;
const INSTRUCTIONS_FOR_A_SECTION: u64 = 1_200;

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
    is_wide: bool,
    new_header_at: u32,
    optional_header_bytes: u64,
    image_base: u32,
    entry_point_address: u32,
    section_alignment: u32,
    file_alignment: u32,
    header_bytes: u32,
    is_library: bool,
    resource_directory: Option<ResourceDirectory>,
    certificate_table: CertificateTableEntry,
    data_directories: u32,
    debug_directory: Option<(u32, u32)>,
    section_table: Vec<SectionHeader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateTableEntry {
    pub checksum_at: u64,
    pub entry_end: u64,
    pub aligned_header_bytes: u32,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy)]
struct SectionHeader {
    virtual_address: u32,
    virtual_size: u32,
    raw_bytes: u32,
    raw_pointer: u32,
    characteristics: u32,
}

#[derive(Debug, Clone, Copy)]
struct PlacedSection {
    virtual_address: u32,
    virtual_size: u32,
    start: u32,
    length: u32,
    declared: SectionHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionsBeyondTheEnd {
    KeptEmpty,
    Removed,
}

pub fn layout(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
    version_information: VersionInformationNeed,
    room: &mut RoomForVersionInformation,
) -> Result<Option<ExecutableLayout>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::KeptEmpty)? else {
        return Ok(None);
    };
    let version_information = match (version_information, &parsed.headers.resource_directory) {
        (VersionInformationNeed::Wanted, Some(resources)) => {
            string_keys(object, resources, &parsed.addresses, work, room)?
        }
        (VersionInformationNeed::NotWanted, _) | (VersionInformationNeed::Wanted, None) => {
            PlacesMarked::default()
        }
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

pub fn program_facts(object: &dyn ObjectBytes) -> Result<Option<ExecutableFacts>, InputError> {
    Ok(parsed(object, SectionsBeyondTheEnd::KeptEmpty)?.map(|parsed| facts_of(&parsed, None)))
}

pub fn hook_point_facts(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Option<ExecutableFacts>, InputError> {
    charge_instructions(work, INSTRUCTIONS_FOR_THE_HEADERS)?;
    let Some(headers) = headers(object)? else {
        return Ok(None);
    };
    let sections = u64::try_from(headers.section_table.len()).unwrap_or(u64::MAX);
    charge_instructions(work, sections.saturating_mul(INSTRUCTIONS_FOR_A_SECTION))?;
    let Some(parsed) = laid_out(headers, object, SectionsBeyondTheEnd::Removed) else {
        return Ok(None);
    };
    if parsed.headers.is_wide {
        return Ok(None);
    }
    let headers = headers_as_stored(object, &parsed)?;
    Ok(headers.map(|headers| facts_of(&parsed, Some(headers))))
}

fn headers_as_stored(
    object: &dyn ObjectBytes,
    parsed: &Parsed,
) -> Result<Option<ExecutableHeaders>, InputError> {
    let file_header_at = u64::from(parsed.headers.new_header_at);
    let optional_header_at = file_header_at.saturating_add(FILE_HEADER_BYTES);
    let directories_at = narrow_data_directories_at(&parsed.headers);
    let directories_bytes =
        DATA_DIRECTORY_BYTES.saturating_mul(u64::from(parsed.headers.data_directories));
    let (Some(file_header), Some(optional_header), Some(data_directories)) = (
        read_within(object, file_header_at, FILE_HEADER_BYTES)?,
        read_within(object, optional_header_at, PE32.fixed_bytes)?,
        read_within(object, directories_at, directories_bytes)?,
    ) else {
        return Ok(None);
    };
    let overlay_start = overlay_start(&parsed.sections);
    Ok(Some(ExecutableHeaders {
        file_header,
        optional_header,
        data_directories,
        new_header_at: parsed.headers.new_header_at,
        overlay_start,
        overlay_length: low_word(object.length()).wrapping_sub(overlay_start),
    }))
}

fn overlay_start(sections: &[PlacedSection]) -> u32 {
    let end_of = |section: &PlacedSection| section.virtual_address.wrapping_add(section.length);
    let Some((first, others)) = sections.split_first() else {
        return 0;
    };
    let mut farthest = end_of(first);
    let mut start = 0;
    for section in others {
        if end_of(section) > farthest {
            farthest = end_of(section);
            start = section.start.wrapping_add(section.length);
        }
    }
    start
}

fn low_word(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0)
}

fn facts_of(parsed: &Parsed, headers: Option<ExecutableHeaders>) -> ExecutableFacts {
    ExecutableFacts {
        entry_point: parsed.entry_point,
        section_count: u16::try_from(parsed.sections.len()).unwrap_or(u16::MAX),
        header_bytes: aligned_up(
            parsed.headers.header_bytes,
            parsed.headers.section_alignment,
        ),
        header_offset: 0,
        sections: parsed
            .sections
            .iter()
            .map(|section| ExecutableSectionFacts {
                virtual_address: section.virtual_address,
                virtual_size: section.virtual_size,
                start: section.start,
                length: section.length,
                characteristics: section.declared.characteristics,
                declared_virtual_address: section.declared.virtual_address,
                declared_virtual_size: section.declared.virtual_size,
                declared_start: section.declared.raw_pointer,
                declared_length: section.declared.raw_bytes,
            })
            .collect(),
        headers,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersHeld {
    Whole,
    Damaged,
    NoProgram,
}

pub fn headers_held(object: &dyn ObjectBytes) -> Result<HeadersHeld, InputError> {
    if parsed(object, SectionsBeyondTheEnd::KeptEmpty)?.is_some() {
        return Ok(HeadersHeld::Whole);
    }
    Ok(if points_to_a_new_header(object)? {
        HeadersHeld::Damaged
    } else {
        HeadersHeld::NoProgram
    })
}

pub fn where_its_sections_and_certificates_end(
    object: &dyn ObjectBytes,
) -> Result<Option<u64>, InputError> {
    let Some(Parsed { headers, .. }) = parsed(object, SectionsBeyondTheEnd::KeptEmpty)? else {
        return Ok(None);
    };
    let CertificateTableEntry { offset, size, .. } = headers.certificate_table;
    let ends = |start: u32, length: u32| u64::from(start).saturating_add(u64::from(length));
    Ok(section_headers(&headers)
        .filter(|section| section.raw_bytes != 0)
        .map(|section| ends(section.raw_pointer, section.raw_bytes))
        .chain([u64::from(headers.header_bytes), ends(offset, size)])
        .max())
}

fn points_to_a_new_header(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    let Some(pointer) = read_within(object, NEW_HEADER_POINTER_AT, 4)? else {
        return Ok(false);
    };
    let new_header_at = HeaderFields::of(&pointer, ByteOrder::Little)
        .u32_at(0)
        .unwrap_or(0);
    let magic_length = u64::try_from(NEW_HEADER_MAGIC.len()).unwrap_or(0);
    let magic = read_within(object, u64::from(new_header_at), magic_length)?;
    Ok(new_header_at != 0 && magic.as_deref() == Some(NEW_HEADER_MAGIC))
}

pub fn certificate_table_entry(
    object: &dyn ObjectBytes,
) -> Result<Option<CertificateTableEntry>, InputError> {
    Ok(parsed(object, SectionsBeyondTheEnd::KeptEmpty)?
        .map(|parsed| parsed.headers.certificate_table))
}

pub struct ImportTable {
    pub at: u64,
    pub bytes: u64,
    pub addresses: AddressIndex,
}

pub fn import_table(object: &dyn ObjectBytes) -> Result<Option<ImportTable>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::Removed)? else {
        return Ok(None);
    };
    if parsed.headers.is_wide {
        return Ok(None);
    }
    Ok(import_directory(object, &parsed.headers)?
        .filter(|(address, bytes)| *address != 0 && *bytes != 0)
        .and_then(|(address, bytes)| {
            let at = u64::from(parsed.addresses.file_offset(address)?);
            let bytes = u64::from(bytes);
            (at.checked_add(bytes)? <= object.length()).then_some(ImportTable {
                at,
                bytes,
                addresses: parsed.addresses,
            })
        }))
}

fn import_directory(
    object: &dyn ObjectBytes,
    headers: &Headers,
) -> Result<Option<(u32, u32)>, InputError> {
    let (_, directory) = data_directory_numbered(
        object,
        narrow_data_directories_at(headers),
        headers.data_directories,
        IMPORT_DIRECTORY_INDEX,
    )?;
    Ok(directory)
}

fn narrow_data_directories_at(headers: &Headers) -> u64 {
    u64::from(headers.new_header_at)
        .saturating_add(FILE_HEADER_BYTES)
        .saturating_add(PE32.fixed_bytes)
}

pub struct ProgramResources {
    pub root: u32,
    pub addresses: AddressIndex,
}

pub fn program_resources(object: &dyn ObjectBytes) -> Result<Option<ProgramResources>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::KeptEmpty)? else {
        return Ok(None);
    };
    if parsed.headers.is_library {
        return Ok(None);
    }
    Ok(resources_of(parsed))
}

fn resources_of(parsed: Parsed) -> Option<ProgramResources> {
    parsed
        .headers
        .resource_directory
        .filter(|resources| resources.size != 0 && resources.address != 0)
        .map(|resources| ProgramResources {
            root: resources.address,
            addresses: parsed.addresses,
        })
}

pub struct DebugDirectory {
    pub at: u64,
    pub bytes: u64,
}

pub struct ProgramWithResources {
    pub ends_at: u64,
    pub bytes_declared: u64,
    pub certificate_table_bytes: u64,
    pub debug_directory: Option<DebugDirectory>,
    pub resources: Option<ProgramResources>,
}

pub fn program_with_resources(
    object: &dyn ObjectBytes,
) -> Result<Option<ProgramWithResources>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::KeptEmpty)? else {
        return Ok(None);
    };
    let ends_at = parsed
        .sections
        .iter()
        .map(|section| u64::from(section.start).saturating_add(u64::from(section.length)))
        .max()
        .unwrap_or(0);
    let bytes_declared = parsed
        .headers
        .section_table
        .iter()
        .map(|section| u64::from(section.raw_bytes))
        .fold(u64::from(parsed.headers.header_bytes), u64::saturating_add);
    let debug_directory = parsed.headers.debug_directory.and_then(|(address, bytes)| {
        Some(DebugDirectory {
            at: u64::from(parsed.addresses.file_offset(address)?),
            bytes: u64::from(bytes),
        })
    });
    Ok(Some(ProgramWithResources {
        ends_at,
        bytes_declared,
        certificate_table_bytes: u64::from(parsed.headers.certificate_table.size),
        debug_directory,
        resources: resources_of(parsed),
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

pub struct PackingLayout {
    pub optional_header_bytes: u64,
    pub aligned_header_bytes: u32,
    pub image_base: u32,
    pub entry_point_address: u32,
    pub entry_point: u32,
    pub sections: Vec<PackingSection>,
    pub resource_directory: Option<ResourceDirectory>,
    addresses: AddressIndex,
}

impl PackingLayout {
    pub fn file_offset(&self, address: u32) -> Option<u32> {
        self.addresses.file_offset(address)
    }

    pub fn empty_section_before_a_full_one(&self) -> Option<(PackingSection, PackingSection)> {
        empty_section_before_a_full_one(&self.sections)
    }
}

pub struct WidePackingLayout {
    pub new_header_at: u32,
    pub sections: Vec<PackingSection>,
}

impl WidePackingLayout {
    pub fn empty_section_before_a_full_one(&self) -> Option<(PackingSection, PackingSection)> {
        empty_section_before_a_full_one(&self.sections)
    }
}

fn empty_section_before_a_full_one(
    sections: &[PackingSection],
) -> Option<(PackingSection, PackingSection)> {
    sections.windows(2).find_map(|pair| match pair {
        [empty, full]
            if empty.length == 0
                && empty.virtual_size != 0
                && full.length != 0
                && full.virtual_size != 0 =>
        {
            Some((*empty, *full))
        }
        _ => None,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct PackingSection {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub start: u32,
    pub length: u32,
    pub declared_start: u32,
    pub declared_length: u32,
}

pub fn narrow_packing_layout(
    object: &dyn ObjectBytes,
) -> Result<Option<PackingLayout>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::Removed)? else {
        return Ok(None);
    };
    if parsed.headers.is_wide {
        return Ok(None);
    }
    let sections = packing_sections(&parsed);
    Ok(Some(PackingLayout {
        optional_header_bytes: parsed.headers.optional_header_bytes,
        aligned_header_bytes: aligned_up(
            parsed.headers.header_bytes,
            parsed.headers.section_alignment,
        ),
        image_base: parsed.headers.image_base,
        entry_point_address: parsed.headers.entry_point_address,
        entry_point: parsed.entry_point,
        sections,
        resource_directory: parsed.headers.resource_directory,
        addresses: parsed.addresses,
    }))
}

pub fn wide_packing_layout(
    object: &dyn ObjectBytes,
) -> Result<Option<WidePackingLayout>, InputError> {
    let Some(parsed) = parsed(object, SectionsBeyondTheEnd::Removed)? else {
        return Ok(None);
    };
    if !parsed.headers.is_wide {
        return Ok(None);
    }
    Ok(Some(WidePackingLayout {
        new_header_at: parsed.headers.new_header_at,
        sections: packing_sections(&parsed),
    }))
}

fn packing_sections(parsed: &Parsed) -> Vec<PackingSection> {
    parsed
        .sections
        .iter()
        .map(|section| PackingSection {
            virtual_address: section.virtual_address,
            virtual_size: section.virtual_size,
            start: section.start,
            length: section.length,
            declared_start: section.declared.raw_pointer,
            declared_length: section.declared.raw_bytes,
        })
        .collect()
}

struct Parsed {
    headers: Headers,
    sections: Vec<PlacedSection>,
    addresses: AddressIndex,
    entry_point: u32,
}

fn parsed(
    object: &dyn ObjectBytes,
    beyond_the_end: SectionsBeyondTheEnd,
) -> Result<Option<Parsed>, InputError> {
    Ok(headers(object)?.and_then(|headers| laid_out(headers, object, beyond_the_end)))
}

fn laid_out(
    headers: Headers,
    object: &dyn ObjectBytes,
    beyond_the_end: SectionsBeyondTheEnd,
) -> Option<Parsed> {
    let sections = placed_sections(&headers, object.length(), beyond_the_end)?;
    let mapped: Vec<MappedSection> = sections
        .iter()
        .map(|section| MappedSection {
            virtual_address: section.virtual_address,
            start: section.start,
            length: section.length,
        })
        .collect();
    let addresses = AddressIndex::of(
        aligned_up(headers.header_bytes, headers.section_alignment),
        &mapped,
        object.length(),
    );
    let entry_point = addresses.file_offset(headers.entry_point_address)?;
    Some(Parsed {
        headers,
        sections,
        addresses,
        entry_point,
    })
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
    let new_header_offset = new_header_at;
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
    let is_library = HeaderFields::of(&file_header, ByteOrder::Little)
        .u16_at(CHARACTERISTICS_AT)
        .is_some_and(|characteristics| characteristics & LIBRARY_FLAG != 0);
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
    let data_directories_at = optional_header_at.saturating_add(shape.fixed_bytes);
    let directory_numbered =
        |index| data_directory_numbered(object, data_directories_at, data_directories, index);
    let (_, resource_directory) = directory_numbered(RESOURCE_DIRECTORY_INDEX)?;
    let (_, debug_directory) = directory_numbered(DEBUG_DIRECTORY_INDEX)?;
    let (certificate_table_entry_at, entry) = directory_numbered(CERTIFICATE_TABLE_INDEX)?;
    let (offset, size) = entry.unwrap_or_default();
    let certificate_table = CertificateTableEntry {
        checksum_at: optional_header_at.saturating_add(CHECKSUM_OFFSET),
        entry_end: certificate_table_entry_at.saturating_add(DATA_DIRECTORY_BYTES),
        aligned_header_bytes: aligned_up(optional.header_bytes, optional.section_alignment),
        offset,
        size,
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
        is_wide: optional_magic == PE32_PLUS_MAGIC,
        new_header_at: new_header_offset,
        optional_header_bytes,
        image_base: optional.image_base,
        entry_point_address: optional.entry_point_address,
        section_alignment: optional.section_alignment,
        file_alignment: optional.file_alignment,
        header_bytes: optional.header_bytes,
        is_library,
        resource_directory: resource_directory
            .map(|(address, size)| ResourceDirectory { address, size }),
        certificate_table,
        data_directories,
        debug_directory,
        section_table: parsed_headers,
    }))
}

fn data_directory_numbered(
    object: &dyn ObjectBytes,
    directories_at: u64,
    directories: u32,
    index: u32,
) -> Result<(u64, Option<(u32, u32)>), InputError> {
    let at = directories_at.saturating_add(DATA_DIRECTORY_BYTES.saturating_mul(u64::from(index)));
    let entry = if directories > index {
        data_directory(object, at)?
    } else {
        None
    };
    Ok((at, entry))
}

fn data_directory(object: &dyn ObjectBytes, at: u64) -> Result<Option<(u32, u32)>, InputError> {
    let Some(directory) = read_within(object, at, DATA_DIRECTORY_BYTES)? else {
        return Ok(None);
    };
    let fields = HeaderFields::of(&directory, ByteOrder::Little);
    Ok(fields.u32_at(0).zip(fields.u32_at(4)))
}

struct OptionalHeaderFields {
    data_directory_count: u32,
    image_base: u32,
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
        image_base: fields.u32_at(IMAGE_BASE_AT)?,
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
                characteristics: fields.u32_at(SECTION_CHARACTERISTICS_AT)?,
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
    let virtual_size = match aligned_up(header.virtual_size, section_alignment) {
        0 if length != 0 => aligned_up(declared_length, section_alignment),
        aligned => aligned,
    };
    (!sign_bit_set).then_some(PlacedSection {
        virtual_address: aligned_down(header.virtual_address, section_alignment),
        virtual_size,
        start,
        length,
        declared: SectionHeader {
            raw_bytes: declared_length,
            ..*header
        },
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

pub fn aligned_down(value: u32, alignment: u32) -> u32 {
    match value.checked_div(alignment) {
        Some(whole) => whole.wrapping_mul(alignment),
        None => value,
    }
}

pub fn aligned_up_without_wrapping(value: u32, alignment: u32) -> Option<u32> {
    match value.checked_rem(alignment) {
        None | Some(0) => Some(value),
        Some(rest) => value.checked_add(alignment.checked_sub(rest)?),
    }
}

pub fn aligned_up(value: u32, alignment: u32) -> u32 {
    match (value.checked_div(alignment), value.checked_rem(alignment)) {
        (Some(whole), Some(rest)) => whole
            .wrapping_add(u32::from(rest != 0))
            .wrapping_mul(alignment),
        _ => value,
    }
}
