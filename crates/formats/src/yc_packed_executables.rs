mod emulator;
mod entry;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;
use crate::yc_packed_executables::emulator::{Call, decrypted_in_place};
use crate::yc_packed_executables::entry::{
    FIRST_DECRYPTOR_AT, FIRST_LAYER_AT, FirstLayer, Recognised, recognised,
};

const NEW_HEADER_POINTER_AT: usize = 0x3c;
const FILE_HEADER_BYTES: usize = 24;
const SECTION_HEADER_BYTES: usize = 40;
const SECTION_COUNT_AT: usize = 6;
const ENTRY_POINT_AT: usize = 0x28;
const SIZE_OF_IMAGE_AT: usize = 0x50;
const CLEARED_AT: usize = 0x80;
const CLEARED_BYTES: usize = 8;
const ORIGINAL_ENTRY_POINT_AT: u32 = 0xa0f;
const NAMES_LEFT_AS_STORED: [[u8; 4]; 8] = [
    *b"rsrc", *b".rsr", *b"relo", *b".rel", *b".eda", *b".rda", *b".ida", *b".tls",
];
const PACKER_NAME: [u8; 2] = *b"yC";
const LARGEST_FILE_COPY: u64 = 1 << 30;

pub enum YcAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotYc,
    SwitchedOff,
    NotUnpacked,
    ReadsPastTheFile,
    RefusedAtALimit,
    DamagedEndsTheScan,
}

pub fn yc_recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    Ok(recognised(object, layout)?.is_some())
}

pub fn yc_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<YcAttempt<'o>, ModuleError> {
    let Some(recognised) = recognised(object, layout)? else {
        return Ok(YcAttempt::NotYc);
    };
    if !switched_on.is_on(Unpacker::Yc) {
        return Ok(YcAttempt::SwitchedOff);
    }
    let file_length = object.length();
    if file_length > LARGEST_FILE_COPY {
        return Ok(YcAttempt::DamagedEndsTheScan);
    }
    match recognised.first_layer {
        FirstLayer::InTheFile => {}
        FirstLayer::RunsPastTheLastPosition => return Ok(YcAttempt::ReadsPastTheFile),
        FirstLayer::StartsPastTheLastPosition => return Ok(YcAttempt::NotUnpacked),
    }
    let Ok(file_memory) = context.decoder_memory_charged(file_length) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(YcAttempt::RefusedAtALimit);
    };
    let Ok(length) = usize::try_from(file_length) else {
        return Ok(YcAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(length, object);
    object.read_at(0, image.bytes_mut())?;
    let child_length = decrypted(&recognised, layout, &mut image);
    let work_ran_out = image.work_ran_out();
    let copy = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            copy.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let copy = copy?;
    let Some(child) = child_length.and_then(|length| copy.get(..length)) else {
        return Ok(YcAttempt::NotUnpacked);
    };
    let child = unpacked_child(object, &[Piece::Bytes(child)], context)?;
    drop(file_memory);
    Ok(YcAttempt::Unpacked(child))
}

fn decrypted(
    recognised: &Recognised,
    layout: &PackingLayout,
    image: &mut WorkingImage<'_, '_>,
) -> Option<usize> {
    let new_header_at = usize::try_from(image.word(NEW_HEADER_POINTER_AT)?).ok()?;
    let packer_at = usize::try_from(recognised.packer_at).ok()?;
    let at_the_packer = |offset: u32| packer_at.checked_add(usize::try_from(offset).ok()?);
    decrypted_in_place(
        image,
        &Call {
            decryptor: at_the_packer(FIRST_DECRYPTOR_AT)?,
            data: at_the_packer(FIRST_LAYER_AT)?,
            count: recognised.first_layer_bytes,
            cut: recognised.first_layer_bytes,
        },
    )?;
    let child_length = u32::try_from(image.length())
        .ok()?
        .wrapping_sub(recognised.packer.declared_length);
    let (_, sections) = layout.sections.split_last()?;
    let names_at = new_header_at
        .checked_add(FILE_HEADER_BYTES)?
        .checked_add(usize::try_from(layout.optional_header_bytes).ok()?)?;
    let decryptor = at_the_packer(recognised.second_decryptor_at)?;
    for (index, section) in sections.iter().enumerate() {
        let name = image.word(names_at.checked_add(index.checked_mul(SECTION_HEADER_BYTES)?)?)?;
        if section.start == 0 || section.length == 0 || left_as_stored(name.to_le_bytes()) {
            continue;
        }
        decrypted_section(image, section, decryptor, child_length)?;
    }
    patched(image, recognised, new_header_at, sections.len())?;
    usize::try_from(child_length).ok()
}

fn left_as_stored(name: [u8; 4]) -> bool {
    NAMES_LEFT_AS_STORED.contains(&name) || name.starts_with(&PACKER_NAME[..])
}

fn decrypted_section(
    image: &mut WorkingImage<'_, '_>,
    section: &PackingSection,
    decryptor: usize,
    child_length: u32,
) -> Option<()> {
    let cut = child_length.wrapping_sub(section.start);
    if cut > child_length {
        return None;
    }
    decrypted_in_place(
        image,
        &Call {
            decryptor,
            data: usize::try_from(section.start).ok()?,
            count: section.declared_length,
            cut,
        },
    )
}

fn patched(
    image: &mut WorkingImage<'_, '_>,
    recognised: &Recognised,
    new_header_at: usize,
    sections_left: usize,
) -> Option<()> {
    let at = |offset: usize| new_header_at.checked_add(offset);
    let section_count = u16::try_from(sections_left).ok()?;
    put_bytes(image, at(SECTION_COUNT_AT)?, &section_count.to_le_bytes())?;
    put_bytes(image, at(CLEARED_AT)?, &[0; CLEARED_BYTES])?;
    let original_entry_point = original_entry_point(image, recognised);
    put_bytes(image, at(ENTRY_POINT_AT)?, &original_entry_point)?;
    let size_of_image = image
        .word(at(SIZE_OF_IMAGE_AT)?)?
        .wrapping_sub(recognised.packer.virtual_size);
    put_bytes(image, at(SIZE_OF_IMAGE_AT)?, &size_of_image.to_le_bytes())
}

fn original_entry_point(image: &WorkingImage<'_, '_>, recognised: &Recognised) -> [u8; 4] {
    let slot = usize::try_from(recognised.packer_at)
        .ok()
        .zip(usize::try_from(ORIGINAL_ENTRY_POINT_AT).ok())
        .and_then(|(packer_at, offset)| packer_at.checked_add(offset));
    let mut entry_point = [0u8; 4];
    for (step, byte) in (0usize..).zip(&mut entry_point) {
        *byte = slot
            .and_then(|slot| slot.checked_add(step))
            .and_then(|at| image.byte(at))
            .unwrap_or(0);
    }
    entry_point
}

fn put_bytes(image: &mut WorkingImage<'_, '_>, at: usize, bytes: &[u8]) -> Option<()> {
    for (step, &byte) in (0usize..).zip(bytes) {
        image.put(at.checked_add(step)?, byte)?;
    }
    Some(())
}
