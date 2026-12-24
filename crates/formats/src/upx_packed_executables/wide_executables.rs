use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::context::{ModuleContext, UnprovedExtraContent};
use crate::decoder_history::DecoderMemory;
use crate::executable_layout::{PackingSection, WidePackingLayout, aligned_up_without_wrapping};
use crate::facts::LeftByASwitch;
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::ModuleError;
use crate::object::Object;
use crate::packed_executables::working_image::WorkingImage;
use crate::upx_packed_executables::call_filter::{CallsRestored, FilteredCode, calls_restored};
use crate::upx_packed_executables::image_fields::{put_u32, u16_at, u32_at};
use crate::upx_packed_executables::lzma_streams::{LzmaDecoding, LzmaStub, lzma_decoded};
use crate::upx_packed_executables::nrv_streams::decoded_length;
use crate::upx_packed_executables::pack_header::{PackHeader, PackingMethod, pack_header};
use crate::upx_packed_executables::rebuilt_image::{
    ProgramImage, UnpackedImage, WORKING_ROOM_PAST_THE_IMAGE,
};
use crate::upx_packed_executables::{
    LARGEST_IMAGE, LEAST_PACKED_BYTES, Unpacking, work_beyond_the_reference_ran_out,
};

const HEADER_PLACE_BYTES: usize = 4;
const STORED_HEADER_BYTES: usize = 0x108;
const PROGRAM_HEADER_MAGIC: &[u8; 4] = b"PE\0\0";
const SECTION_COUNT_AT: usize = 6;
const OPTIONAL_HEADER_BYTES_AT: usize = 20;
const WIDE_OPTIONAL_HEADER_BYTES: u16 = 0xf0;
const OPTIONAL_HEADER_AT: usize = 24;
const WIDE_MAGIC: u16 = 0x20b;
const CODE_LENGTH_AT: usize = OPTIONAL_HEADER_AT + 4;
const CODE_ADDRESS_AT: usize = OPTIONAL_HEADER_AT + 20;
const SECTION_ALIGNMENT_AT: usize = OPTIONAL_HEADER_AT + 32;
const SECTION_ENTRY_BYTES: usize = 40;
const LENGTH_IN_MEMORY_AT: usize = 8;
const ADDRESS_AT: usize = 12;
const LENGTH_IN_THE_FILE_AT: usize = 16;
const PLACE_IN_THE_FILE_AT: usize = 20;

pub fn wide_unpacked_image(
    object: &Object<'_>,
    layout: &WidePackingLayout,
    context: &mut ModuleContext,
) -> Result<Unpacking, ModuleError> {
    let Some((unpacked, packed)) = layout.empty_section_before_a_full_one() else {
        return Ok(Unpacking::NotUnpacked);
    };
    let Some(header) = pack_header(object, &packed)? else {
        return Ok(Unpacking::NotUnpacked);
    };
    context.reached_beyond_the_reference(Limit::NotBuilt);
    if context.unproved_extra_content() == UnprovedExtraContent::LeftOut {
        return Ok(Unpacking::NotUnpacked);
    }
    if let Some(limit) = context.no_place_beyond_the_reference() {
        context.reached_beyond_the_reference(limit);
        return Ok(Unpacking::NotUnpacked);
    }
    let plan = match planned(layout, &unpacked, &packed, &header) {
        Planned::Unpackable(plan) => plan,
        Planned::Damaged => return Ok(not_unpacked(context, Limit::DamagedStructure)),
        Planned::PastTheDecoderBound => {
            return Ok(not_unpacked(context, Limit::LargestDecoderHistory));
        }
    };
    let Ok(held) = context.decoder_memory_charged(plan.held_while_unpacking) else {
        return Ok(not_unpacked(context, Limit::LargestDecoderHistory));
    };
    let Some(packed_bytes) = read_within(
        object,
        header.packed_data_at,
        u64::from(header.packed_length),
    )?
    else {
        return Ok(not_unpacked(context, Limit::DamagedStructure));
    };
    let Some(before_the_program_header) = read_within(object, 0, u64::from(layout.new_header_at))?
    else {
        return Ok(not_unpacked(context, Limit::DamagedStructure));
    };
    let decoder_memory = context.decoder_memory();
    let unpacking = WideUnpacking {
        header: &header,
        packed: &packed_bytes,
        before_the_program_header: &before_the_program_header,
        unpacked_address: unpacked.virtual_address,
        room: plan.room,
        decoder_memory: &decoder_memory,
    };
    let mut image = WorkingImage::zeroed(plan.working_image_bytes, object);
    let outcome = match context.work_beyond_the_reference() {
        Some(beyond) => image
            .charging_beyond_the_reference(&beyond, |image| program_unpacked(&unpacking, image)),
        None => program_unpacked(&unpacking, &mut image),
    };
    drop(packed_bytes);
    if image.work_beyond_the_reference_ran_out() {
        return work_beyond_the_reference_ran_out(context).map(|()| Unpacking::NotUnpacked);
    }
    let image = image.settled()?;
    match outcome {
        WideOutcome::Unpacked(program) => Ok(Unpacking::Image(
            image,
            UnpackedImage::Program(program),
            FoundBy::DebarAlone,
            held,
        )),
        WideOutcome::NotUnpacked(limit) => Ok(not_unpacked(context, limit)),
        WideOutcome::WorkRanOut => Err(ModuleError::Input(InputError::WorkSpent)),
    }
}

pub fn wide_upx_packed_image_left_unopened(
    object: &Object<'_>,
    layout: &WidePackingLayout,
) -> Result<Option<LeftByASwitch>, InputError> {
    let Some((_, packed)) = layout.empty_section_before_a_full_one() else {
        return Ok(None);
    };
    Ok(pack_header(object, &packed)?.map(|_| LeftByASwitch::UpxPackedImage))
}

fn not_unpacked(context: &mut ModuleContext, limit: Limit) -> Unpacking {
    context.reached_beyond_the_reference(limit);
    Unpacking::NotUnpacked
}

enum Planned {
    Unpackable(Plan),
    Damaged,
    PastTheDecoderBound,
}

struct Plan {
    room: u32,
    working_image_bytes: usize,
    held_while_unpacking: u64,
}

fn planned(
    layout: &WidePackingLayout,
    unpacked: &PackingSection,
    packed: &PackingSection,
    header: &PackHeader,
) -> Planned {
    let room = u64::from(unpacked.virtual_size).saturating_add(u64::from(packed.virtual_size));
    let packed_end = header
        .packed_data_at
        .saturating_add(u64::from(header.packed_length));
    let section_end = u64::from(packed.start).saturating_add(u64::from(packed.length));
    let packed_within_its_section =
        header.packed_data_at >= u64::from(packed.start) && packed_end <= section_end;
    let sized_for_unpacking = header.packed_length >= LEAST_PACKED_BYTES
        && room > u64::from(header.packed_length)
        && u64::from(header.decoded_length) <= room;
    let headers_fit = layout.new_header_at < unpacked.virtual_address;
    if !(packed_within_its_section && sized_for_unpacking && headers_fit) {
        return Planned::Damaged;
    }
    if room > u64::from(LARGEST_IMAGE) {
        return Planned::PastTheDecoderBound;
    }
    let working_image_bytes = room.saturating_add(u64::from(WORKING_ROOM_PAST_THE_IMAGE));
    let held_while_unpacking = working_image_bytes
        .saturating_add(u64::from(header.packed_length))
        .saturating_add(u64::from(unpacked.virtual_address))
        .saturating_add(u64::from(layout.new_header_at));
    match (u32::try_from(room), usize::try_from(working_image_bytes)) {
        (Ok(room), Ok(working_image_bytes)) => Planned::Unpackable(Plan {
            room,
            working_image_bytes,
            held_while_unpacking,
        }),
        _ => Planned::PastTheDecoderBound,
    }
}

struct WideUnpacking<'u> {
    header: &'u PackHeader,
    packed: &'u [u8],
    before_the_program_header: &'u [u8],
    unpacked_address: u32,
    room: u32,
    decoder_memory: &'u DecoderMemory,
}

enum WideOutcome {
    Unpacked(ProgramImage),
    NotUnpacked(Limit),
    WorkRanOut,
}

fn program_unpacked(
    unpacking: &WideUnpacking<'_>,
    image: &mut WorkingImage<'_, '_>,
) -> WideOutcome {
    let decoded = match decoded(unpacking, image) {
        Ok(decoded) => decoded,
        Err(outcome) => return outcome,
    };
    let Some(stored) = stored_header(image.bytes(), decoded) else {
        return WideOutcome::NotUnpacked(Limit::DamagedStructure);
    };
    let Some(code) = filtered_code(&stored, unpacking.unpacked_address) else {
        return WideOutcome::NotUnpacked(Limit::DamagedStructure);
    };
    match calls_restored(unpacking.header.filter, &code, decoded, image) {
        CallsRestored::Restored => {}
        CallsRestored::UnknownFilter | CallsRestored::OutsideTheDecodedData => {
            return WideOutcome::NotUnpacked(Limit::DamagedStructure);
        }
        CallsRestored::WorkRanOut => return WideOutcome::WorkRanOut,
    }
    match program_image(unpacking, &stored, image) {
        Ok(program) => WideOutcome::Unpacked(program),
        Err(outcome) => outcome,
    }
}

fn decoded(
    unpacking: &WideUnpacking<'_>,
    image: &mut WorkingImage<'_, '_>,
) -> Result<usize, WideOutcome> {
    let decoded = match unpacking.header.method {
        PackingMethod::Nrv(stream) => {
            match decoded_length(stream, unpacking.packed, image, unpacking.room) {
                Some(decoded) => decoded,
                None if image.work_ran_out() => return Err(WideOutcome::WorkRanOut),
                None => return Err(WideOutcome::NotUnpacked(Limit::DamagedStructure)),
            }
        }
        PackingMethod::Lzma => lzma_decoded_length(unpacking, image)?,
        PackingMethod::Unknown => return Err(WideOutcome::NotUnpacked(Limit::DamagedStructure)),
    };
    usize::try_from(decoded).map_err(|_| WideOutcome::NotUnpacked(Limit::DamagedStructure))
}

fn lzma_decoded_length(
    unpacking: &WideUnpacking<'_>,
    image: &mut WorkingImage<'_, '_>,
) -> Result<u32, WideOutcome> {
    let output_length = unpacking.header.decoded_length;
    let Some(stub) = LzmaStub::properties_in_the_data(output_length, unpacking.packed) else {
        return Err(WideOutcome::NotUnpacked(Limit::DamagedStructure));
    };
    match lzma_decoded(&stub, unpacking.packed, image, unpacking.decoder_memory) {
        LzmaDecoding::Decoded => Ok(output_length),
        LzmaDecoding::DecodedShort | LzmaDecoding::Failed => {
            Err(WideOutcome::NotUnpacked(Limit::DamagedStructure))
        }
        LzmaDecoding::PastTheDecoderBound => {
            Err(WideOutcome::NotUnpacked(Limit::LargestDecoderHistory))
        }
        LzmaDecoding::WorkRanOut => Err(WideOutcome::WorkRanOut),
    }
}

struct StoredHeader {
    at: usize,
    length: usize,
    code_address: u32,
    code_length: u32,
    section_count: usize,
    section_alignment: u32,
}

fn stored_header(image: &[u8], decoded: usize) -> Option<StoredHeader> {
    let decoded_bytes = image.get(..decoded)?;
    let place_at = decoded.checked_sub(HEADER_PLACE_BYTES)?;
    let at = usize::try_from(u32_at(decoded_bytes, place_at)?).ok()?;
    let fixed = decoded_bytes.get(at..at.checked_add(STORED_HEADER_BYTES)?)?;
    let section_count = usize::from(u16_at(fixed, SECTION_COUNT_AT)?);
    let describes_a_wide_program = fixed.starts_with(PROGRAM_HEADER_MAGIC)
        && u16_at(fixed, OPTIONAL_HEADER_BYTES_AT)? == WIDE_OPTIONAL_HEADER_BYTES
        && u16_at(fixed, OPTIONAL_HEADER_AT)? == WIDE_MAGIC
        && section_count != 0;
    let section_alignment = u32_at(fixed, SECTION_ALIGNMENT_AT)?;
    if !describes_a_wide_program || section_alignment == 0 {
        return None;
    }
    let length =
        STORED_HEADER_BYTES.checked_add(section_count.checked_mul(SECTION_ENTRY_BYTES)?)?;
    if at.checked_add(length)? > decoded {
        return None;
    }
    Some(StoredHeader {
        at,
        length,
        code_address: u32_at(fixed, CODE_ADDRESS_AT)?,
        code_length: u32_at(fixed, CODE_LENGTH_AT)?,
        section_count,
        section_alignment,
    })
}

fn filtered_code(stored: &StoredHeader, unpacked_address: u32) -> Option<FilteredCode> {
    let address_added = stored.code_address.checked_sub(unpacked_address)?;
    Some(FilteredCode {
        start: usize::try_from(address_added).ok()?,
        length: usize::try_from(stored.code_length).ok()?,
        address_added,
    })
}

fn program_image(
    unpacking: &WideUnpacking<'_>,
    stored: &StoredHeader,
    image: &mut WorkingImage<'_, '_>,
) -> Result<ProgramImage, WideOutcome> {
    let damaged = WideOutcome::NotUnpacked(Limit::DamagedStructure);
    let prefix = unpacking.before_the_program_header;
    let Some(headers_length) = prefix.len().checked_add(stored.length).filter(|length| {
        u64::try_from(*length).is_ok_and(|length| length <= u64::from(unpacking.unpacked_address))
    }) else {
        return Err(damaged);
    };
    let mut headers = Vec::new();
    if headers.try_reserve_exact(headers_length).is_err() {
        return Err(WideOutcome::NotUnpacked(Limit::LargestDecoderHistory));
    }
    headers.extend_from_slice(prefix);
    if image
        .copied_out(stored.at, stored.length, &mut headers)
        .is_none()
    {
        return Err(if image.work_ran_out() {
            WideOutcome::WorkRanOut
        } else {
            damaged
        });
    }
    laid_out(headers, prefix.len(), stored, unpacking).ok_or(damaged)
}

fn laid_out(
    mut headers: Vec<u8>,
    stored_at: usize,
    stored: &StoredHeader,
    unpacking: &WideUnpacking<'_>,
) -> Option<ProgramImage> {
    let table_at = stored_at.checked_add(STORED_HEADER_BYTES)?;
    let mut image_end = 0usize;
    for index in 0..stored.section_count {
        let entry_at = table_at.checked_add(index.checked_mul(SECTION_ENTRY_BYTES)?)?;
        let section_end = laid_out_in_memory(&mut headers, entry_at, stored, unpacking)?;
        image_end = image_end.max(section_end);
    }
    let base = usize::try_from(unpacking.unpacked_address).ok()?;
    let zeros_after_the_headers = base.checked_sub(headers.len())?;
    ProgramImage::laid_out(headers, zeros_after_the_headers, image_end)
}

fn laid_out_in_memory(
    headers: &mut [u8],
    entry_at: usize,
    stored: &StoredHeader,
    unpacking: &WideUnpacking<'_>,
) -> Option<usize> {
    let address = u32_at(headers, entry_at.checked_add(ADDRESS_AT)?)?;
    let length_in_memory = u32_at(headers, entry_at.checked_add(LENGTH_IN_MEMORY_AT)?)?;
    let span = aligned_up_without_wrapping(length_in_memory, stored.section_alignment)?;
    let start = usize::try_from(address.checked_sub(unpacking.unpacked_address)?).ok()?;
    let end = start.checked_add(usize::try_from(span).ok()?)?;
    if end > stored.at {
        return None;
    }
    put_u32(headers, entry_at.checked_add(LENGTH_IN_THE_FILE_AT)?, span)?;
    put_u32(
        headers,
        entry_at.checked_add(PLACE_IN_THE_FILE_AT)?,
        address,
    )?;
    Some(end)
}
