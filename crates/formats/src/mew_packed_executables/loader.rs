use debar_platform::input::InputError;

use crate::context::ModuleContext;
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::little_endian::read_within;
use crate::object::Object;

const JUMPS: u8 = 0xe9;
const ENTRY_BYTES_THE_JUMP_NEEDS: u64 = 16;
const JUMP_LENGTH: u32 = 5;
const LOADER_PLACES: [u32; 2] = [0x154, 0x158];
const LOADER_BYTES: u64 = 0xb0;
const HEADER_ADDRESS_AT: usize = 1;
const HEADER_ADDRESS_ABOVE_THE_SECTION_END: u32 = 4;
const HEADER_BYTES: u64 = 12;
const CALLS: u8 = 0xe8;
const LZMA_CALL_AT: usize = 0x7b;
const LZMA_CALL_DISPLACEMENT_AT: usize = 0x7c;
const LZMA_CALL_RETURNS_TO: u32 = 0x80;
const LZMA_PROCEDURE_BYTES: u64 = 4;

#[derive(Clone, Copy)]
pub enum Form {
    Passes,
    Lzma { procedure_in_the_image: u32 },
}

pub struct Plan {
    pub full: PackingSection,
    pub unpacked_length: u32,
    pub buffer_length: u32,
    pub header_at: u32,
    pub image_address: u32,
    pub form: Form,
}

pub enum Planned {
    Plan(Plan),
    NotUnpacked,
    ScanEnds,
}

pub fn loader_jumped_to(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<Option<u32>, InputError> {
    if layout.empty_section_before_a_full_one().is_none() {
        return Ok(None);
    }
    let Some(entry) = read_within(
        object,
        u64::from(layout.entry_point),
        ENTRY_BYTES_THE_JUMP_NEEDS,
    )?
    else {
        return Ok(None);
    };
    if entry.first() != Some(&JUMPS) {
        return Ok(None);
    }
    let Some(displacement) = word(&entry, 1) else {
        return Ok(None);
    };
    let target = layout
        .entry_point_address
        .wrapping_add(displacement)
        .wrapping_add(JUMP_LENGTH);
    Ok(LOADER_PLACES.contains(&target).then_some(target))
}

pub fn planned(
    object: &Object<'_>,
    layout: &PackingLayout,
    loader_at: u32,
    context: &mut ModuleContext,
) -> Result<Planned, InputError> {
    let Some(loader) = read_within(object, u64::from(loader_at), LOADER_BYTES)? else {
        return Ok(Planned::NotUnpacked);
    };
    let (Some((empty, full)), Some(first), Some(second)) = (
        layout.empty_section_before_a_full_one(),
        layout.sections.first(),
        layout.sections.get(1),
    ) else {
        return Ok(Planned::NotUnpacked);
    };
    let Some(header_offset) = header_offset(&loader, layout.image_base, &full) else {
        return Ok(Planned::NotUnpacked);
    };
    let packed_room = full.virtual_size;
    let unpacked_length = empty.virtual_size;
    let Some(buffer_length) = packed_room.checked_add(unpacked_length) else {
        return Ok(Planned::NotUnpacked);
    };
    if header_offset >= buffer_length {
        return Ok(Planned::NotUnpacked);
    }
    let largest_room = u64::from(packed_room.max(unpacked_length));
    let largest_read = u64::from(buffer_length.max(full.length));
    if context.admit(largest_room).is_err() || context.admit(largest_read).is_err() {
        return Ok(Planned::ScanEnds);
    }
    let header_end = u64::from(header_offset).saturating_add(HEADER_BYTES);
    if u64::from(full.length) < header_end || full.length > packed_room {
        return Ok(Planned::NotUnpacked);
    }
    let Some(form) = form(&loader, loader_at, first, second) else {
        return Ok(Planned::NotUnpacked);
    };
    let Some(header_at) = unpacked_length.checked_add(header_offset) else {
        return Ok(Planned::NotUnpacked);
    };
    Ok(Planned::Plan(Plan {
        full,
        unpacked_length,
        buffer_length,
        header_at,
        image_address: first.virtual_address,
        form,
    }))
}

fn header_offset(loader: &[u8], image_base: u32, full: &PackingSection) -> Option<u32> {
    let header_address = word(loader, HEADER_ADDRESS_AT)?.wrapping_sub(image_base);
    let above = full
        .virtual_address
        .wrapping_add(full.start)
        .wrapping_sub(HEADER_ADDRESS_ABOVE_THE_SECTION_END);
    if header_address <= full.virtual_address || header_address >= above {
        return None;
    }
    header_address.checked_sub(full.virtual_address)
}

fn form(
    loader: &[u8],
    loader_at: u32,
    first: &PackingSection,
    second: &PackingSection,
) -> Option<Form> {
    if loader.get(LZMA_CALL_AT) != Some(&CALLS) {
        return Some(Form::Passes);
    }
    let procedure = word(loader, LZMA_CALL_DISPLACEMENT_AT)?
        .wrapping_add(loader_at)
        .wrapping_add(LZMA_CALL_RETURNS_TO);
    let section_end =
        u64::from(second.virtual_address).saturating_add(u64::from(second.virtual_size));
    let procedure_end = u64::from(procedure).saturating_add(LZMA_PROCEDURE_BYTES);
    if u64::from(second.virtual_size) < LZMA_PROCEDURE_BYTES
        || procedure < second.virtual_address
        || procedure_end > section_end
    {
        return None;
    }
    match procedure.wrapping_sub(first.virtual_address) {
        0 => Some(Form::Passes),
        procedure_in_the_image => Some(Form::Lzma {
            procedure_in_the_image,
        }),
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}
