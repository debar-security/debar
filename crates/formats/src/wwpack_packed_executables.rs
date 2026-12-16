mod decompressor;
mod entry;
mod patched_header;
mod records;
mod stream_bits;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;
use crate::wwpack_packed_executables::entry::recognised;
use crate::wwpack_packed_executables::patched_header::{Packer, patched};
use crate::wwpack_packed_executables::records::{Walk, walked};

const LARGEST_ALLOCATION: u64 = 1 << 30;
const NEW_HEADER_POINTER_AT: u64 = 0x3c;

pub enum WwpackAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotWwpack,
    SwitchedOff,
    NotUnpacked,
    RefusedAtALimit,
    ScanEnds,
    DamagedEndsTheScan,
}

enum Unpacking {
    Child,
    Failed,
    CopyRefused,
}

struct ImageShape {
    head: u32,
    length: u32,
}

pub fn wwpack_recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    recognised(object, layout)
}

pub fn wwpack_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<WwpackAttempt<'o>, ModuleError> {
    let (Some((packer, kept)), true) = (layout.sections.split_last(), recognised(object, layout)?)
    else {
        return Ok(WwpackAttempt::NotWwpack);
    };
    if !switched_on.is_on(Unpacker::Wwpack) {
        return Ok(WwpackAttempt::SwitchedOff);
    }
    let shape = ImageShape {
        head: layout
            .sections
            .iter()
            .map(|section| section.start)
            .min()
            .unwrap_or(0),
        length: kept
            .iter()
            .map(|section| section.virtual_address.wrapping_add(section.virtual_size))
            .max()
            .unwrap_or(0),
    };
    if shape.head == 0 || shape.length == 0 || shape.head > shape.length {
        return Ok(WwpackAttempt::NotUnpacked);
    }
    let image_length = u64::from(shape.length);
    if context.admit(image_length).is_err() {
        return Ok(WwpackAttempt::ScanEnds);
    }
    if image_length > LARGEST_ALLOCATION {
        return Ok(WwpackAttempt::DamagedEndsTheScan);
    }
    let Ok(_image_memory) = context.decoder_memory_charged(image_length) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(WwpackAttempt::RefusedAtALimit);
    };
    let Ok(length) = usize::try_from(shape.length) else {
        return Ok(WwpackAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(length, object);
    if !loaded(object, kept, shape.head, &mut image)? {
        return Ok(WwpackAttempt::NotUnpacked);
    }
    let packer_length = u64::from(packer.length);
    if packer_length == 0 || packer_length > LARGEST_ALLOCATION {
        return Ok(WwpackAttempt::DamagedEndsTheScan);
    }
    let Ok(_packer_memory) = context.decoder_memory_charged(packer_length) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(WwpackAttempt::RefusedAtALimit);
    };
    let Some(packer_bytes) = read_within(object, u64::from(packer.start), packer_length)? else {
        return Ok(WwpackAttempt::NotUnpacked);
    };
    let Some(new_header_at) = new_header_at(object)? else {
        return Ok(WwpackAttempt::NotUnpacked);
    };
    let packer = Packer {
        bytes: &packer_bytes,
        section: packer,
    };
    let unpacking = unpacked(&mut image, &packer, kept, new_header_at, context);
    let work_ran_out = image.work_ran_out();
    let image = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            image.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let image = image?;
    match unpacking {
        Unpacking::Child => Ok(WwpackAttempt::Unpacked(unpacked_child(
            &[Piece::Bytes(&image)],
            context,
        )?)),
        Unpacking::Failed => Ok(WwpackAttempt::NotUnpacked),
        Unpacking::CopyRefused => {
            context.reached_silently(Limit::LargestDecoderHistory);
            Ok(WwpackAttempt::RefusedAtALimit)
        }
    }
}

fn loaded(
    object: &Object<'_>,
    kept: &[PackingSection],
    head: u32,
    image: &mut WorkingImage<'_, '_>,
) -> Result<bool, InputError> {
    let Some(headers) = usize::try_from(head)
        .ok()
        .and_then(|head| image.bytes_mut().get_mut(..head))
    else {
        return Ok(false);
    };
    if u64::from(head) > object.length() {
        return Ok(false);
    }
    object.read_at(0, headers)?;
    if image.charge(u64::from(head)).is_none() {
        return Ok(true);
    }
    for section in kept.iter().filter(|section| section.length != 0) {
        let place = usize::try_from(section.virtual_address)
            .ok()
            .zip(usize::try_from(section.length).ok())
            .and_then(|(start, length)| {
                image.bytes_mut().get_mut(start..start.checked_add(length)?)
            });
        let Some(place) = place else {
            return Ok(false);
        };
        object.read_at(u64::from(section.start), place)?;
        if image.charge(u64::from(section.length)).is_none() {
            break;
        }
    }
    Ok(true)
}

fn new_header_at(object: &Object<'_>) -> Result<Option<usize>, InputError> {
    let pointer = read_within(object, NEW_HEADER_POINTER_AT, 4)?
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes)
        .and_then(|pointer| usize::try_from(pointer).ok());
    Ok(pointer)
}

fn unpacked(
    image: &mut WorkingImage<'_, '_>,
    packer: &Packer<'_>,
    kept: &[PackingSection],
    new_header_at: usize,
    context: &ModuleContext,
) -> Unpacking {
    if image.work_ran_out() {
        return Unpacking::Failed;
    }
    match walked(image, packer.bytes, packer.section.virtual_address, context) {
        Walk::Ended => {}
        Walk::Failed => return Unpacking::Failed,
        Walk::CopyRefused => return Unpacking::CopyRefused,
    }
    match patched(image, new_header_at, packer, kept) {
        Some(()) => Unpacking::Child,
        None => Unpacking::Failed,
    }
}
