use crate::upx_packed_executables::fixed_headers::{
    FIXED_DOS_HEADER_BYTES, FIXED_HEADERS_END, TIME_DATE_STAMP, fixed_dos_header,
    fixed_headers_over,
};
use crate::upx_packed_executables::image_fields::{put_u32, u16_at, u32_at, within};

pub struct Decoded<'p> {
    pub packed: &'p [u8],
    pub import_pointer_places: &'static [u32],
    pub entry_point_address: u32,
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
const ROOM_BEYOND_THE_DECODED_IMAGE: u32 = 8192;

struct ProgramHeader {
    at: u32,
    section_alignment: u32,
    section_count: u32,
}

pub fn rebuilt_length(decoded: &Decoded<'_>, image: &mut [u8], room: u32) -> Option<u32> {
    let after_the_imports = import_pointer(decoded)
        .and_then(|imports_at| header_after_the_imports(image, room, imports_at));
    let (header, data_length) = match after_the_imports {
        Some(found) => found,
        None => match header_searched_backwards(image, room, decoded.end_of_the_data) {
            Some(header) => {
                let data_length = header.at;
                (header, data_length)
            }
            None => return behind_the_fixed_headers(image, decoded.end_of_the_data),
        },
    };
    Some(laid_out(image, room, &header, data_length, decoded.unpacked_address).unwrap_or(room))
}

fn import_pointer(decoded: &Decoded<'_>) -> Option<u32> {
    let entry =
        i64::from(decoded.entry_point_address).saturating_sub(i64::from(decoded.packed_address));
    let packed_length = u32::try_from(decoded.packed.len()).ok()?;
    let place = decoded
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
        .map(i64::from)
        .or_else(|| searched_import_place(decoded.packed, entry, packed_length))?;
    let pointer_at = entry.saturating_add(place);
    if !within(packed_length, pointer_at, 4) {
        return None;
    }
    u32_at(decoded.packed, usize::try_from(pointer_at).ok()?)
}

fn searched_import_place(packed: &[u8], entry: i64, packed_length: u32) -> Option<i64> {
    let from = entry.saturating_add(i64::from(IMPORT_SEARCH_FROM_THE_ENTRY_POINT));
    let searched_to = packed_length.checked_sub(BYTES_KEPT_PAST_THE_SEARCH)?;
    if !within(searched_to, from, BYTES_KEPT_PAST_THE_SEARCH) {
        return None;
    }
    let from = usize::try_from(from).ok()?;
    let window = packed.get(from..usize::try_from(searched_to).ok()?)?;
    let found = window
        .windows(LOAD_IMPORTS.len())
        .enumerate()
        .filter(|(_, pair)| *pair == LOAD_IMPORTS)
        .filter_map(|(offset, _)| i64::try_from(from.checked_add(offset)?).ok())
        .find(|at| bytes_at(packed, at.saturating_add(6)) == Some(READ_FIRST_IMPORT))?;
    Some(found.saturating_add(2).saturating_sub(entry))
}

fn bytes_at(bytes: &[u8], at: i64) -> Option<[u8; 2]> {
    let at = usize::try_from(at).ok()?;
    bytes.get(at..at.checked_add(2)?)?.try_into().ok()
}

fn header_after_the_imports(
    image: &[u8],
    room: u32,
    imports_at: u32,
) -> Option<(ProgramHeader, u32)> {
    if imports_at >= room {
        return None;
    }
    let mut at = i64::from(imports_at);
    while import_entry_at(image, room, at) {
        at = at.saturating_add(IMPORT_ENTRY_BYTES);
        while name_byte_at(image, room, at) {
            at = at.saturating_add(1);
            while name_byte_at(image, room, at) {
                at = at.saturating_add(1);
            }
            at = at.saturating_add(1);
        }
        at = at.saturating_add(1);
    }
    let header = program_header_at(image, room, at.saturating_add(AFTER_THE_IMPORTS))?;
    Some((header, imports_at))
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
    image: &[u8],
    room: u32,
    end_of_the_data: u32,
) -> Option<ProgramHeader> {
    let last_place =
        end_of_the_data.checked_sub(SECTION_TABLE_AT.checked_add(SECTION_ENTRY_BYTES)?)?;
    (1..=last_place)
        .rev()
        .find_map(|at| program_header_at(image, room, i64::from(at)))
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

fn behind_the_fixed_headers(image: &mut [u8], end_of_the_data: u32) -> Option<u32> {
    let section_length = aligned_up(end_of_the_data, FIXED_HEADER_PAGE);
    let end = usize::try_from(end_of_the_data).ok()?;
    let headers_end = u32::try_from(FIXED_HEADERS_END).ok()?;
    if end.checked_add(FIXED_HEADERS_END)? > image.len() {
        return None;
    }
    image.copy_within(..end, FIXED_HEADERS_END);
    fixed_headers_over(image, section_length)?;
    section_length.checked_add(headers_end)
}

fn laid_out(
    image: &mut [u8],
    room: u32,
    header: &ProgramHeader,
    data_length: u32,
    unpacked_address: u32,
) -> Option<u32> {
    let alignment = header.section_alignment;
    let table_length = header.section_count.checked_mul(SECTION_ENTRY_BYTES)?;
    let headers_length = SECTION_TABLE_AT.checked_add(table_length)?;
    let dos_header_length = u32::try_from(FIXED_DOS_HEADER_BYTES).ok()?;
    let mut place_in_the_file =
        aligned_up(dos_header_length.checked_add(headers_length)?, alignment);
    let table_at = usize::try_from(header.at.checked_add(SECTION_TABLE_AT)?).ok()?;
    for index in 0..header.section_count {
        let entry =
            table_at.checked_add(usize::try_from(index.checked_mul(SECTION_ENTRY_BYTES)?).ok()?)?;
        let length = aligned_up(
            u32_at(image, entry.checked_add(LENGTH_IN_MEMORY_AT)?)?,
            alignment,
        );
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
    }
    let header_at = usize::try_from(header.at).ok()?;
    put_u32(
        image,
        header_at.checked_add(TIME_DATE_STAMP_AT)?,
        TIME_DATE_STAMP,
    )?;
    put_u32(image, header_at.checked_add(FILE_ALIGNMENT_AT)?, alignment)?;
    if place_in_the_file > room.checked_add(ROOM_BEYOND_THE_DECODED_IMAGE)? {
        return None;
    }
    let rebuilt = rebuilt_bytes(
        image,
        header,
        headers_length,
        place_in_the_file,
        unpacked_address,
    )?;
    image.get_mut(..rebuilt.len())?.copy_from_slice(&rebuilt);
    Some(place_in_the_file)
}

fn rebuilt_bytes(
    image: &[u8],
    header: &ProgramHeader,
    headers_length: u32,
    length: u32,
    unpacked_address: u32,
) -> Option<Vec<u8>> {
    let mut rebuilt = vec![0u8; usize::try_from(length).ok()?];
    rebuilt
        .get_mut(..FIXED_DOS_HEADER_BYTES)?
        .copy_from_slice(&fixed_dos_header()?);
    let header_at = usize::try_from(header.at).ok()?;
    let headers =
        image.get(header_at..header_at.checked_add(usize::try_from(headers_length).ok()?)?)?;
    rebuilt
        .get_mut(FIXED_DOS_HEADER_BYTES..FIXED_DOS_HEADER_BYTES.checked_add(headers.len())?)?
        .copy_from_slice(headers);
    let table_at = header_at.checked_add(usize::try_from(SECTION_TABLE_AT).ok()?)?;
    for index in 0..header.section_count {
        let entry =
            table_at.checked_add(usize::try_from(index.checked_mul(SECTION_ENTRY_BYTES)?).ok()?)?;
        let place =
            usize::try_from(u32_at(image, entry.checked_add(PLACE_IN_THE_FILE_AT)?)?).ok()?;
        let section_length =
            usize::try_from(u32_at(image, entry.checked_add(LENGTH_IN_THE_FILE_AT)?)?).ok()?;
        let from = usize::try_from(
            u32_at(image, entry.checked_add(ADDRESS_AT)?)?.checked_sub(unpacked_address)?,
        )
        .ok()?;
        rebuilt
            .get_mut(place..place.checked_add(section_length)?)?
            .copy_from_slice(image.get(from..from.checked_add(section_length)?)?);
    }
    Some(rebuilt)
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

const fn aligned_up(value: u32, alignment: u32) -> u32 {
    match (value.checked_div(alignment), value.checked_rem(alignment)) {
        (Some(whole), Some(rest)) => whole
            .wrapping_add(if rest == 0 { 0 } else { 1 })
            .wrapping_mul(alignment),
        _ => value,
    }
}

const fn aligned_down(value: u32, alignment: u32) -> u32 {
    match value.checked_div(alignment) {
        Some(whole) => whole.wrapping_mul(alignment),
        None => value,
    }
}
