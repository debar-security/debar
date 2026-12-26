use debar_matching::UnpackingStep;

use crate::executable_layout::{aligned_down, aligned_up_without_wrapping};
use crate::packed_executables::fixed_dos_header::{
    FIXED_DOS_HEADER_BYTES, TIME_DATE_STAMP, fixed_dos_header,
};
use crate::packed_executables::working_image::{Searched, WorkingImage};
use crate::upx_packed_executables::fixed_headers::{FIXED_HEADERS_END, fixed_headers_over};
use crate::upx_packed_executables::image_fields::{put_u32, u16_at, u32_at, within};

pub const WORKING_ROOM_PAST_THE_IMAGE: u32 = 8192;

pub struct Decoded<'p> {
    pub packed: &'p [u8],
    pub import_pointer_places: &'static [u32],
    pub entry_point_address: i64,
    pub unpacked_address: u32,
    pub packed_address: u32,
    pub end_of_the_data: u32,
}

const LOAD_IMPORTS: [u8; 2] = [0x8d, 0xbe];
const READ_FIRST_IMPORT: [u8; 2] = [0x8b, 0x07];
const IMPORT_SEARCH_FROM_THE_ENTRY_POINT: u32 = 0x80;
const BYTES_KEPT_PAST_THE_LOAD: u32 = 5;
const BYTES_KEPT_PAST_THE_SEARCH: u32 = 8;
const PROGRAM_HEADER_MAGIC: u32 = u32::from_le_bytes(*b"PE\0\0");
const SECTION_COUNT_AT: usize = 6;
const TIME_DATE_STAMP_AT: usize = 8;
const SECTION_ALIGNMENT_AT: usize = 0x38;
const FILE_ALIGNMENT_AT: usize = 0x3c;
const SECTION_TABLE_AT: u32 = 0xf8;
const SECTION_ENTRY_BYTES: u32 = 0x28;
const LENGTH_IN_MEMORY_AT: usize = 8;
const ADDRESS_AT: usize = 12;
const LENGTH_IN_THE_FILE_AT: usize = 16;
const PLACE_IN_THE_FILE_AT: usize = 20;
const IMPORT_ENTRY_BYTES: i64 = 8;
const AFTER_THE_IMPORTS: i64 = 4;
const FIXED_HEADER_PAGE: u32 = 0x1000;
const ZEROS_WRITTEN_AT_ONCE: usize = 4096;

struct ProgramHeader {
    at: u32,
    section_alignment: u32,
    section_count: u32,
}

pub enum UnpackedImage {
    InTheWorkingImage { length: u32 },
    Rebuilt(Rebuilt),
    RebuiltOverTheWorkingImage { rebuilt: Rebuilt, length: u32 },
    Program(ProgramImage),
}

pub struct ProgramImage {
    headers: Vec<u8>,
    zeros_after_the_headers: usize,
    decoded_bytes: usize,
    length: u32,
}

impl ProgramImage {
    pub fn laid_out(
        headers: Vec<u8>,
        zeros_after_the_headers: usize,
        decoded_bytes: usize,
    ) -> Option<Self> {
        let length = headers
            .len()
            .checked_add(zeros_after_the_headers)?
            .checked_add(decoded_bytes)?;
        Some(Self {
            headers,
            zeros_after_the_headers,
            decoded_bytes,
            length: u32::try_from(length).ok()?,
        })
    }

    fn write_from<E>(
        &self,
        image: &[u8],
        write: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        let decoded = image.get(..self.decoded_bytes)?;
        Some(written_in_order(
            &[],
            &self.headers,
            self.zeros_after_the_headers,
            &[decoded],
            write,
        ))
    }
}

pub struct Rebuilt {
    headers_at: usize,
    headers_length: usize,
    first_section_at: usize,
    sections: Vec<SectionBytes>,
    length: u32,
}

struct SectionBytes {
    from: usize,
    length: usize,
}

impl UnpackedImage {
    pub const fn length(&self) -> u32 {
        match self {
            Self::InTheWorkingImage { length }
            | Self::RebuiltOverTheWorkingImage { length, .. } => *length,
            Self::Rebuilt(rebuilt) => rebuilt.length,
            Self::Program(program) => program.length,
        }
    }

    pub fn over_the_working_image(self, length: u32) -> Self {
        match self {
            Self::InTheWorkingImage { .. } => Self::InTheWorkingImage { length },
            Self::Program(program) => Self::Program(program),
            Self::Rebuilt(rebuilt) | Self::RebuiltOverTheWorkingImage { rebuilt, .. } => {
                Self::RebuiltOverTheWorkingImage { rebuilt, length }
            }
        }
    }

    pub fn write_from<E>(
        &self,
        image: &[u8],
        write: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        match self {
            Self::InTheWorkingImage { length } => {
                Some(write(image.get(..usize::try_from(*length).ok()?)?))
            }
            Self::Rebuilt(rebuilt) => rebuilt.write_from(image, write),
            Self::Program(program) => program.write_from(image, write),
            Self::RebuiltOverTheWorkingImage { rebuilt, length } => {
                let length = usize::try_from(*length).ok()?;
                let rebuilt_length = usize::try_from(rebuilt.length).ok()?;
                let mut left = length;
                let mut written_within = |bytes: &[u8]| {
                    let kept = bytes.get(..bytes.len().min(left)).unwrap_or_default();
                    left = left.saturating_sub(kept.len());
                    if kept.is_empty() { Ok(()) } else { write(kept) }
                };
                if let Err(error) = rebuilt.write_from(image, &mut written_within)? {
                    return Some(Err(error));
                }
                let rest = image.get(rebuilt_length.min(length)..length)?;
                Some(if rest.is_empty() { Ok(()) } else { write(rest) })
            }
        }
    }
}

impl Rebuilt {
    fn write_from<E>(
        &self,
        image: &[u8],
        write: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        let dos_header = fixed_dos_header()?;
        let headers =
            image.get(self.headers_at..self.headers_at.checked_add(self.headers_length)?)?;
        let headers_end = FIXED_DOS_HEADER_BYTES.checked_add(self.headers_length)?;
        let zeros_between = self.first_section_at.checked_sub(headers_end)?;
        let sections = self
            .sections
            .iter()
            .map(|section| image.get(section.from..section.from.checked_add(section.length)?))
            .collect::<Option<Vec<&[u8]>>>()?;
        Some(written_in_order(
            &dos_header,
            headers,
            zeros_between,
            &sections,
            write,
        ))
    }
}

fn written_in_order<E>(
    dos_header: &[u8],
    headers: &[u8],
    zeros_between: usize,
    sections: &[&[u8]],
    write: &mut dyn FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    write(dos_header)?;
    write(headers)?;
    let zeros = [0u8; ZEROS_WRITTEN_AT_ONCE];
    let mut zeros_left = zeros_between;
    while let Some(now) = zeros.get(..zeros_left.min(ZEROS_WRITTEN_AT_ONCE)) {
        if now.is_empty() {
            break;
        }
        write(now)?;
        zeros_left = zeros_left.saturating_sub(now.len());
    }
    for section in sections {
        write(section)?;
    }
    Ok(())
}

pub fn rebuilt(
    decoded: &Decoded<'_>,
    image: &mut WorkingImage<'_, '_>,
    room: u32,
) -> Option<UnpackedImage> {
    let after_the_imports = match import_pointer(decoded, image) {
        Searched::Found(imports_at) => header_after_the_imports(image, room, imports_at),
        Searched::NotFound => Searched::NotFound,
        Searched::WorkRanOut => return None,
    };
    let (header, data_length) = match after_the_imports {
        Searched::Found(found) => found,
        Searched::WorkRanOut => return None,
        Searched::NotFound => match header_searched_backwards(image, room, decoded.end_of_the_data)
        {
            Searched::Found(header) => {
                let data_length = header.at;
                (header, data_length)
            }
            Searched::WorkRanOut => return None,
            Searched::NotFound => {
                return behind_the_fixed_headers(image, decoded.end_of_the_data)
                    .map(|length| UnpackedImage::InTheWorkingImage { length });
            }
        },
    };
    match laid_out(image, room, &header, data_length, decoded.unpacked_address) {
        Layout::Rebuilt(rebuilt) => Some(UnpackedImage::Rebuilt(rebuilt)),
        Layout::Unusable => Some(UnpackedImage::InTheWorkingImage { length: room }),
        Layout::WorkRanOut => None,
    }
}

fn import_pointer(decoded: &Decoded<'_>, image: &mut WorkingImage<'_, '_>) -> Searched<u32> {
    let entry = decoded
        .entry_point_address
        .saturating_sub(i64::from(decoded.packed_address));
    let Ok(packed_length) = u32::try_from(decoded.packed.len()) else {
        return Searched::NotFound;
    };
    let named_place = decoded
        .import_pointer_places
        .iter()
        .copied()
        .find(|place| {
            let at = entry.saturating_add(i64::from(*place)).saturating_sub(2);
            packed_length
                .checked_sub(BYTES_KEPT_PAST_THE_LOAD)
                .is_some_and(|kept| within(kept, at, 2))
                && bytes_at(decoded.packed, at) == Some(LOAD_IMPORTS)
        })
        .map(i64::from);
    let place = match named_place {
        Some(place) => place,
        None => match searched_import_place(decoded.packed, entry, packed_length, image) {
            Searched::Found(place) => place,
            Searched::NotFound => return Searched::NotFound,
            Searched::WorkRanOut => return Searched::WorkRanOut,
        },
    };
    let pointer_at = entry.saturating_add(place);
    if !within(packed_length, pointer_at, 4) {
        return Searched::NotFound;
    }
    usize::try_from(pointer_at)
        .ok()
        .and_then(|at| u32_at(decoded.packed, at))
        .map_or(Searched::NotFound, Searched::Found)
}

fn searched_import_place(
    packed: &[u8],
    entry: i64,
    packed_length: u32,
    image: &mut WorkingImage<'_, '_>,
) -> Searched<i64> {
    let from = entry.saturating_add(i64::from(IMPORT_SEARCH_FROM_THE_ENTRY_POINT));
    let Some(searched_to) = packed_length.checked_sub(BYTES_KEPT_PAST_THE_SEARCH) else {
        return Searched::NotFound;
    };
    if !within(searched_to, from, BYTES_KEPT_PAST_THE_SEARCH) {
        return Searched::NotFound;
    }
    let Ok(from) = u64::try_from(from) else {
        return Searched::NotFound;
    };
    let last_place = u64::from(searched_to).saturating_sub(1);
    image.first_found(from..last_place, |_, at| {
        let at = i64::try_from(at).ok()?;
        (bytes_at(packed, at) == Some(LOAD_IMPORTS)
            && bytes_at(packed, at.saturating_add(6)) == Some(READ_FIRST_IMPORT))
        .then(|| at.saturating_add(2).saturating_sub(entry))
    })
}

fn bytes_at(bytes: &[u8], at: i64) -> Option<[u8; 2]> {
    let at = usize::try_from(at).ok()?;
    bytes.get(at..at.checked_add(2)?)?.try_into().ok()
}

fn header_after_the_imports(
    image: &mut WorkingImage<'_, '_>,
    room: u32,
    imports_at: u32,
) -> Searched<(ProgramHeader, u32)> {
    if imports_at >= room {
        return Searched::NotFound;
    }
    let Some(past_the_imports) = walked_past_the_imports(image, room, i64::from(imports_at)) else {
        return Searched::WorkRanOut;
    };
    match program_header_at(
        image.bytes(),
        room,
        past_the_imports.saturating_add(AFTER_THE_IMPORTS),
    ) {
        Some(header) => Searched::Found((header, imports_at)),
        None => Searched::NotFound,
    }
}

fn walked_past_the_imports(
    image: &mut WorkingImage<'_, '_>,
    room: u32,
    imports_at: i64,
) -> Option<i64> {
    let mut at = imports_at;
    while import_entry_at(image.bytes(), room, at) {
        at = stepped(image, at, IMPORT_ENTRY_BYTES)?;
        while name_byte_at(image.bytes(), room, at) {
            at = stepped(image, at, 1)?;
            while name_byte_at(image.bytes(), room, at) {
                at = stepped(image, at, 1)?;
            }
            at = stepped(image, at, 1)?;
        }
        at = stepped(image, at, 1)?;
    }
    Some(at)
}

fn stepped(image: &mut WorkingImage<'_, '_>, at: i64, by: i64) -> Option<i64> {
    image.taken(UnpackingStep::PlaceLookedAt, 1)?;
    Some(at.saturating_add(by))
}

fn import_entry_at(image: &[u8], room: u32, at: i64) -> bool {
    within(room, at, 8)
        && usize::try_from(at)
            .ok()
            .and_then(|at| u32_at(image, at))
            .is_some_and(|first| first != 0)
}

fn name_byte_at(image: &[u8], room: u32, at: i64) -> bool {
    within(room, at, 2)
        && usize::try_from(at)
            .ok()
            .and_then(|at| image.get(at))
            .is_some_and(|byte| *byte != 0)
}

fn header_searched_backwards(
    image: &mut WorkingImage<'_, '_>,
    room: u32,
    end_of_the_data: u32,
) -> Searched<ProgramHeader> {
    let Some(last_place) = SECTION_TABLE_AT
        .checked_add(SECTION_ENTRY_BYTES)
        .and_then(|header_bytes| end_of_the_data.checked_sub(header_bytes))
    else {
        return Searched::NotFound;
    };
    image.first_found((1..=last_place).rev(), |bytes, at| {
        program_header_at(bytes, room, i64::from(at))
    })
}

fn program_header_at(image: &[u8], room: u32, at: i64) -> Option<ProgramHeader> {
    if !within(room, at, SECTION_TABLE_AT) {
        return None;
    }
    let at = u32::try_from(at).ok()?;
    let start = usize::try_from(at).ok()?;
    if u32_at(image, start)? != PROGRAM_HEADER_MAGIC {
        return None;
    }
    let section_alignment = u32_at(image, start.checked_add(SECTION_ALIGNMENT_AT)?)?;
    let section_count = u32::from(u16_at(image, start.checked_add(SECTION_COUNT_AT)?)?);
    if section_alignment == 0 || section_count == 0 {
        return None;
    }
    let table_length = section_count.checked_mul(SECTION_ENTRY_BYTES)?;
    if !within(
        room,
        i64::from(at.checked_add(SECTION_TABLE_AT)?),
        table_length,
    ) {
        return None;
    }
    Some(ProgramHeader {
        at,
        section_alignment,
        section_count,
    })
}

fn behind_the_fixed_headers(image: &mut WorkingImage<'_, '_>, end_of_the_data: u32) -> Option<u32> {
    let section_length = aligned_up_without_wrapping(end_of_the_data, FIXED_HEADER_PAGE)?;
    let end = usize::try_from(end_of_the_data).ok()?;
    let headers_end = u32::try_from(FIXED_HEADERS_END).ok()?;
    image.moved(0, FIXED_HEADERS_END, end)?;
    fixed_headers_over(image.bytes_mut(), section_length)?;
    section_length.checked_add(headers_end)
}

enum Layout {
    Rebuilt(Rebuilt),
    Unusable,
    WorkRanOut,
}

fn laid_out(
    image: &mut WorkingImage<'_, '_>,
    room: u32,
    header: &ProgramHeader,
    data_length: u32,
    unpacked_address: u32,
) -> Layout {
    let table_length =
        u64::from(header.section_count).saturating_mul(u64::from(SECTION_ENTRY_BYTES));
    if image.charge(table_length).is_none() {
        return Layout::WorkRanOut;
    }
    laid_out_in(
        image.bytes_mut(),
        room,
        header,
        data_length,
        unpacked_address,
    )
    .map_or(Layout::Unusable, Layout::Rebuilt)
}

fn laid_out_in(
    image: &mut [u8],
    room: u32,
    header: &ProgramHeader,
    data_length: u32,
    unpacked_address: u32,
) -> Option<Rebuilt> {
    let alignment = header.section_alignment;
    let table_length = header.section_count.checked_mul(SECTION_ENTRY_BYTES)?;
    let headers_length = SECTION_TABLE_AT.checked_add(table_length)?;
    let dos_header_length = u32::try_from(FIXED_DOS_HEADER_BYTES).ok()?;
    let first_section_at =
        aligned_up_without_wrapping(dos_header_length.checked_add(headers_length)?, alignment)?;
    let mut place_in_the_file = first_section_at;
    let mut sections = Vec::new();
    let table_at = usize::try_from(header.at.checked_add(SECTION_TABLE_AT)?).ok()?;
    for index in 0..header.section_count {
        let entry =
            table_at.checked_add(usize::try_from(index.checked_mul(SECTION_ENTRY_BYTES)?).ok()?)?;
        let length = aligned_up_without_wrapping(
            u32_at(image, entry.checked_add(LENGTH_IN_MEMORY_AT)?)?,
            alignment,
        )?;
        let address = aligned_down(u32_at(image, entry.checked_add(ADDRESS_AT)?)?, alignment);
        if !inside_the_data(unpacked_address, data_length, address, length) {
            return None;
        }
        put_u32(image, entry.checked_add(LENGTH_IN_MEMORY_AT)?, length)?;
        put_u32(image, entry.checked_add(ADDRESS_AT)?, address)?;
        put_u32(image, entry.checked_add(LENGTH_IN_THE_FILE_AT)?, length)?;
        put_u32(
            image,
            entry.checked_add(PLACE_IN_THE_FILE_AT)?,
            place_in_the_file,
        )?;
        place_in_the_file = place_in_the_file.checked_add(length)?;
        sections.push(SectionBytes {
            from: usize::try_from(address.checked_sub(unpacked_address)?).ok()?,
            length: usize::try_from(length).ok()?,
        });
    }
    let header_at = usize::try_from(header.at).ok()?;
    put_u32(
        image,
        header_at.checked_add(TIME_DATE_STAMP_AT)?,
        TIME_DATE_STAMP,
    )?;
    put_u32(image, header_at.checked_add(FILE_ALIGNMENT_AT)?, alignment)?;
    if place_in_the_file > room.checked_add(WORKING_ROOM_PAST_THE_IMAGE)? {
        return None;
    }
    let rebuilt = Rebuilt {
        headers_at: header_at,
        headers_length: usize::try_from(headers_length).ok()?,
        first_section_at: usize::try_from(first_section_at).ok()?,
        sections,
        length: place_in_the_file,
    };
    rebuilt.lies_within(image).then_some(rebuilt)
}

impl Rebuilt {
    fn lies_within(&self, image: &[u8]) -> bool {
        let within_the_image = |from: usize, length: usize| {
            from.checked_add(length)
                .is_some_and(|end| end <= image.len())
        };
        within_the_image(self.headers_at, self.headers_length)
            && FIXED_DOS_HEADER_BYTES
                .checked_add(self.headers_length)
                .is_some_and(|headers_end| headers_end <= self.first_section_at)
            && self
                .sections
                .iter()
                .all(|section| within_the_image(section.from, section.length))
    }
}

fn inside_the_data(unpacked_address: u32, data_length: u32, address: u32, length: u32) -> bool {
    let start = u64::from(unpacked_address);
    let end = start.saturating_add(u64::from(data_length));
    let address = u64::from(address);
    let length = u64::from(length);
    data_length > 0
        && length > 0
        && length <= u64::from(data_length)
        && address >= start
        && address < end
        && address.saturating_add(length) <= end
}
