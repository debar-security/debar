mod attempts;
mod call_filter;
mod fixed_headers;
mod image_fields;
mod lzma_streams;
mod nrv_streams;
mod pack_header;
mod rebuilt_image;
mod wide_executables;

use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, StoreError};
use crate::context::ModuleContext;
use crate::decoder_history::HistoryCharged;
use crate::executable_layout::{PackingLayout, PackingSection, WidePackingLayout};
use crate::facts::LeftByASwitch;
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::packed_executables::working_image::WorkingImage;
use crate::upx_packed_executables::attempts::{
    ENTRY_CODE_BYTES, Outcome, PackedExecutable, names_a_decompressor, unpacked,
};
use crate::upx_packed_executables::rebuilt_image::{UnpackedImage, WORKING_ROOM_PAST_THE_IMAGE};
use crate::upx_packed_executables::wide_executables::wide_unpacked_image;
pub use crate::upx_packed_executables::wide_executables::wide_upx_packed_image_left_unopened;

pub(crate) const LEAST_PACKED_BYTES: u32 = 0x1a;
pub(crate) const LARGEST_IMAGE: u32 = 1 << 30;
const BYTES_READ_PAST_THE_PACKED_DATA: u64 = 2;
const HANDED_OUT_BETWEEN_CHARGES: usize = 64 * 1024;

pub enum UpxAttempt<'o> {
    Unpacked(ModuleOutput<'o>, FoundBy),
    NotUnpacked,
    LimitEndsTheScan,
    SizesEndTheScan,
}

enum Unpacking {
    Image(Vec<u8>, UnpackedImage, FoundBy, HistoryCharged),
    NotUnpacked,
    LimitEndsTheScan,
    SizesEndTheScan,
}

pub fn upx_attempt<'o>(
    object: &Object<'o>,
    layout: &PackingLayout,
    context: &mut ModuleContext,
) -> Result<UpxAttempt<'o>, ModuleError> {
    let unpacking = unpacked_image(object, layout, context)?;
    handed_on(object, unpacking, context)
}

pub fn wide_upx_attempt<'o>(
    object: &Object<'o>,
    layout: &WidePackingLayout,
    context: &mut ModuleContext,
) -> Result<UpxAttempt<'o>, ModuleError> {
    let unpacking = wide_unpacked_image(object, layout, context)?;
    handed_on(object, unpacking, context)
}

fn handed_on<'o>(
    object: &Object<'o>,
    unpacking: Unpacking,
    context: &mut ModuleContext,
) -> Result<UpxAttempt<'o>, ModuleError> {
    let (working_image, unpacked, found_by, decoder_memory) = match unpacking {
        Unpacking::Image(working_image, unpacked, found_by, decoder_memory) => {
            (working_image, unpacked, found_by, decoder_memory)
        }
        Unpacking::NotUnpacked => return Ok(UpxAttempt::NotUnpacked),
        Unpacking::LimitEndsTheScan => return Ok(UpxAttempt::LimitEndsTheScan),
        Unpacking::SizesEndTheScan => return Ok(UpxAttempt::SizesEndTheScan),
    };
    let production = match found_by {
        FoundBy::TheReference => context.produce(),
        FoundBy::DebarAlone => context.produce_beyond_the_reference(),
    };
    let Some(mut production) = kept_where_found(found_by, production, context)? else {
        return Ok(UpxAttempt::NotUnpacked);
    };
    let beyond = match found_by {
        FoundBy::TheReference => None,
        FoundBy::DebarAlone => context.work_beyond_the_reference(),
    };
    let written = handed_out(
        object,
        beyond.as_ref(),
        &unpacked,
        &working_image,
        production.as_mut(),
    );
    drop(working_image);
    drop(decoder_memory);
    match written {
        Some(Ok(())) => {}
        Some(Err(HandOutStopped::Store(refused))) => {
            if kept_where_found(found_by, Err::<(), _>(refused), context)?.is_none() {
                return Ok(UpxAttempt::NotUnpacked);
            }
        }
        Some(Err(HandOutStopped::WorkSpent(spent))) => {
            if beyond.is_none() {
                return Err(ModuleError::Input(spent));
            }
            work_beyond_the_reference_ran_out(context)?;
            return Ok(UpxAttempt::NotUnpacked);
        }
        None => return Ok(UpxAttempt::NotUnpacked),
    }
    Ok(UpxAttempt::Unpacked(
        ModuleOutput::Part(Part {
            bytes: PartBytes::Kept(production.finished()),
            role: PartRole::Child {
                kind: None,
                found_by,
            },
        }),
        found_by,
    ))
}

enum HandOutStopped {
    Store(StoreError),
    WorkSpent(InputError),
}

fn handed_out(
    object: &Object<'_>,
    beyond: Option<&WorkMeter>,
    unpacked: &UnpackedImage,
    working_image: &[u8],
    production: &mut dyn Production,
) -> Option<Result<(), HandOutStopped>> {
    let mut charged_and_written = |bytes: &[u8]| {
        for piece in bytes.chunks(HANDED_OUT_BETWEEN_CHARGES) {
            object
                .charge_decoded(piece.len())
                .map_err(HandOutStopped::WorkSpent)?;
            production.write(piece).map_err(HandOutStopped::Store)?;
        }
        Ok(())
    };
    match beyond {
        Some(beyond) => object.work().charging_instead_while(beyond, || {
            unpacked.write_from(working_image, &mut charged_and_written)
        }),
        None => unpacked.write_from(working_image, &mut charged_and_written),
    }
}

fn kept_where_found<T>(
    found_by: FoundBy,
    kept: Result<T, StoreError>,
    context: &mut ModuleContext,
) -> Result<Option<T>, ModuleError> {
    match (found_by, kept) {
        (_, Ok(kept)) => Ok(Some(kept)),
        (FoundBy::DebarAlone, Err(StoreError::Refused(limit))) => {
            context.reached_beyond_the_reference(limit);
            Ok(None)
        }
        (FoundBy::TheReference, Err(refused @ StoreError::Refused(_)))
        | (FoundBy::TheReference | FoundBy::DebarAlone, Err(refused @ StoreError::Fault(_))) => {
            Err(ModuleError::Store(refused))
        }
    }
}

struct PackedPair {
    unpacked: PackingSection,
    packed: PackingSection,
}

enum Room {
    Unpackable {
        room: u32,
        working_image_bytes: usize,
        held_while_unpacking: u64,
    },
    TooLittleToUnpack,
    LargerThanTheReferenceAllocates,
    PastTheDecoderBound,
}

fn room_to_unpack(room: u64, packed_length: u32) -> Room {
    if packed_length < LEAST_PACKED_BYTES || room <= u64::from(packed_length) {
        return Room::TooLittleToUnpack;
    }
    let working_image_bytes = room.saturating_add(u64::from(WORKING_ROOM_PAST_THE_IMAGE));
    let held_while_unpacking = working_image_bytes
        .saturating_add(u64::from(packed_length))
        .saturating_add(BYTES_READ_PAST_THE_PACKED_DATA);
    if room > u64::from(LARGEST_IMAGE) {
        return Room::LargerThanTheReferenceAllocates;
    }
    match (u32::try_from(room), usize::try_from(working_image_bytes)) {
        (Ok(room), Ok(working_image_bytes)) => Room::Unpackable {
            room,
            working_image_bytes,
            held_while_unpacking,
        },
        _ => Room::PastTheDecoderBound,
    }
}

pub fn upx_packed_image_left_unopened(
    object: &Object<'_>,
    layout: &PackingLayout,
    context: &mut ModuleContext,
) -> Result<Option<LeftByASwitch>, ModuleError> {
    if packed_pair(layout).is_none() {
        return Ok(None);
    }
    let names_upx = entry_code_of(object, layout)?.is_some_and(|code| names_a_decompressor(&code));
    let would_be_unpacked = names_upx
        || matches!(
            unpacked_image(object, layout, context)?,
            Unpacking::Image(..)
        );
    Ok(would_be_unpacked.then_some(LeftByASwitch::UpxPackedImage))
}

fn work_beyond_the_reference_ran_out(context: &mut ModuleContext) -> Result<(), ModuleError> {
    if context.scan_stopped() {
        return Err(ModuleError::Input(InputError::WorkSpent));
    }
    context.reached_beyond_the_reference(Limit::AddedScanTime);
    Ok(())
}

fn entry_code_of(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<Option<[u8; ENTRY_CODE_BYTES]>, InputError> {
    let entry_code = read_within(
        object,
        u64::from(layout.entry_point),
        u64::try_from(ENTRY_CODE_BYTES).unwrap_or(u64::MAX),
    )?;
    Ok(entry_code.and_then(|code| <[u8; ENTRY_CODE_BYTES]>::try_from(code).ok()))
}

fn unpacked_image(
    object: &Object<'_>,
    layout: &PackingLayout,
    context: &mut ModuleContext,
) -> Result<Unpacking, ModuleError> {
    let Some(pair) = packed_pair(layout) else {
        return Ok(Unpacking::NotUnpacked);
    };
    let packed_length = pair.packed.length;
    let room =
        u64::from(pair.unpacked.virtual_size).saturating_add(u64::from(pair.packed.virtual_size));
    if context.admit(room.max(u64::from(packed_length))).is_err() {
        return Ok(Unpacking::LimitEndsTheScan);
    }
    let (room, working_image_bytes, held_while_unpacking) =
        match room_to_unpack(room, packed_length) {
            Room::Unpackable {
                room,
                working_image_bytes,
                held_while_unpacking,
            } => (room, working_image_bytes, held_while_unpacking),
            refused => return no_room_to_unpack(object, layout, &refused, context),
        };
    let Ok(decoder_memory) = context.decoder_memory_charged(held_while_unpacking) else {
        return no_room_to_unpack(object, layout, &Room::PastTheDecoderBound, context);
    };
    let Some(entry_code) = entry_code_of(object, layout)? else {
        return Ok(Unpacking::SizesEndTheScan);
    };
    let packed_end = u64::from(pair.packed.start).saturating_add(u64::from(packed_length));
    let read_past = object
        .length()
        .saturating_sub(packed_end)
        .min(BYTES_READ_PAST_THE_PACKED_DATA);
    let Some(packed_and_what_follows) = read_within(
        object,
        u64::from(pair.packed.start),
        u64::from(packed_length).saturating_add(read_past),
    )?
    else {
        return Ok(Unpacking::SizesEndTheScan);
    };
    let Some(packed) = usize::try_from(packed_length)
        .ok()
        .and_then(|length| packed_and_what_follows.get(..length))
    else {
        return Ok(Unpacking::SizesEndTheScan);
    };
    let work_beyond_the_reference = context.work_beyond_the_reference();
    let mut image = WorkingImage::zeroed(working_image_bytes, object);
    let outcome = unpacked(
        &PackedExecutable {
            packed,
            packed_and_what_follows: &packed_and_what_follows,
            decoder_memory: &context.decoder_memory(),
            room,
            entry_code: &entry_code,
            entry_point_address: layout.entry_point_address,
            image_base: layout.image_base,
            unpacked_address: pair.unpacked.virtual_address,
            packed_address: pair.packed.virtual_address,
            work_beyond_the_reference: work_beyond_the_reference.as_ref(),
            no_place_beyond_the_reference: context.no_place_beyond_the_reference(),
        },
        &mut image,
    );
    drop(packed_and_what_follows);
    if matches!(outcome, Outcome::WorkBeyondTheReferenceRanOut) {
        return work_beyond_the_reference_ran_out(context).map(|()| Unpacking::NotUnpacked);
    }
    let image = image.settled()?;
    match outcome {
        Outcome::Unpacked(unpacked, found_by) => {
            Ok(Unpacking::Image(image, unpacked, found_by, decoder_memory))
        }
        Outcome::UnpackedFromDataCutShort(unpacked, found_by) => {
            context.reached_silently_where_found(found_by, Limit::DamagedStructure);
            Ok(Unpacking::Image(image, unpacked, found_by, decoder_memory))
        }
        Outcome::PastTheDecoderBound => {
            context.reached_silently(Limit::LargestDecoderHistory);
            Ok(Unpacking::NotUnpacked)
        }
        Outcome::NamedButNotDecoded => {
            context.reached_silently(Limit::DamagedStructure);
            Ok(Unpacking::NotUnpacked)
        }
        Outcome::LeftOutBeyondTheReference(limit) => {
            context.reached_beyond_the_reference(limit);
            Ok(Unpacking::NotUnpacked)
        }
        Outcome::NothingNamedNorDecoded | Outcome::WorkBeyondTheReferenceRanOut => {
            Ok(Unpacking::NotUnpacked)
        }
        Outcome::WorkRanOut => Err(ModuleError::Input(InputError::WorkSpent)),
    }
}

fn no_room_to_unpack(
    object: &Object<'_>,
    layout: &PackingLayout,
    refused: &Room,
    context: &mut ModuleContext,
) -> Result<Unpacking, ModuleError> {
    match refused {
        Room::TooLittleToUnpack => {
            if entry_code_of(object, layout)?.is_some_and(|code| names_a_decompressor(&code)) {
                context.reached_silently(Limit::DamagedStructure);
            }
            Ok(Unpacking::SizesEndTheScan)
        }
        Room::LargerThanTheReferenceAllocates => {
            context.reached_silently(Limit::LargestDecoderHistory);
            Ok(Unpacking::LimitEndsTheScan)
        }
        Room::PastTheDecoderBound => {
            context.reached_silently(Limit::LargestDecoderHistory);
            Ok(Unpacking::NotUnpacked)
        }
        Room::Unpackable { .. } => Ok(Unpacking::NotUnpacked),
    }
}

fn packed_pair(layout: &PackingLayout) -> Option<PackedPair> {
    let (unpacked, packed) = layout.empty_section_before_a_full_one()?;
    Some(PackedPair { unpacked, packed })
}
