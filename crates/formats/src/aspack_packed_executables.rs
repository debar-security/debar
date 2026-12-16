mod block_bits;
mod blocks;
mod codes;
mod decompressor;
mod entry;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::aspack_packed_executables::blocks::{Walk, walked};
use crate::aspack_packed_executables::codes::Undecoded;
use crate::aspack_packed_executables::entry::{Version, recognised};
use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::packed_executables::rebuilt_executable::{
    RebuiltSection, SectionPlacement, rebuilt_headers,
};
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;

const LARGEST_IMAGE: u64 = 1 << 30;
const PACKER_SECTIONS: usize = 2;

pub enum AspackAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotAspack,
    SwitchedOff,
    NotUnpacked,
    RefusedAtALimit,
    ScanEnds,
}

enum Unpacking {
    Child { sections: usize, entry_point: u32 },
    Failed,
    CopyRefused,
}

pub fn aspack_recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    Ok(recognised(object, layout)?.is_some())
}

pub fn aspack_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<AspackAttempt<'o>, ModuleError> {
    let Some(version) = recognised(object, layout)? else {
        return Ok(AspackAttempt::NotAspack);
    };
    if !switched_on.is_on(Unpacker::Aspack) {
        return Ok(AspackAttempt::SwitchedOff);
    }
    let image_length = image_length(&layout.sections);
    if image_length == 0 {
        return Ok(AspackAttempt::NotUnpacked);
    }
    if context.admit(image_length).is_err() {
        return Ok(AspackAttempt::ScanEnds);
    }
    if image_length > LARGEST_IMAGE {
        context.reached_silently(Limit::DamagedStructure);
        return Ok(AspackAttempt::ScanEnds);
    }
    let Ok(image_memory) = context.decoder_memory_charged(image_length) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(AspackAttempt::RefusedAtALimit);
    };
    let Ok(length) = usize::try_from(image_length) else {
        return Ok(AspackAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(length, object);
    if !loaded(object, &layout.sections, &mut image)? {
        return Ok(AspackAttempt::NotUnpacked);
    }
    let unpacked = unpacked(&mut image, layout, version, context, &object.work());
    let work_ran_out = image.work_ran_out();
    let image = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            image.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let image = image?;
    let child = match unpacked? {
        Unpacking::Child {
            sections,
            entry_point,
        } => {
            let Some(kept) = layout.sections.get(..sections) else {
                return Ok(AspackAttempt::NotUnpacked);
            };
            let rebuilt = Rebuilt {
                kept,
                image_base: layout.image_base,
                entry_point,
            };
            match child(object, &image, &rebuilt, context)? {
                Some(child) => child,
                None => return Ok(AspackAttempt::NotUnpacked),
            }
        }
        Unpacking::Failed => return Ok(AspackAttempt::NotUnpacked),
        Unpacking::CopyRefused => {
            context.reached_silently(Limit::LargestDecoderHistory);
            return Ok(AspackAttempt::RefusedAtALimit);
        }
    };
    drop(image_memory);
    Ok(AspackAttempt::Unpacked(child))
}

fn image_length(sections: &[PackingSection]) -> u64 {
    sections
        .iter()
        .map(|section| section.virtual_address.wrapping_add(section.virtual_size))
        .max()
        .map_or(0, u64::from)
}

fn loaded(
    object: &Object<'_>,
    sections: &[PackingSection],
    image: &mut WorkingImage<'_, '_>,
) -> Result<bool, InputError> {
    for section in sections.iter().filter(|section| section.length != 0) {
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

fn unpacked(
    image: &mut WorkingImage<'_, '_>,
    layout: &PackingLayout,
    version: Version,
    context: &ModuleContext,
    work: &WorkMeter,
) -> Result<Unpacking, InputError> {
    if image.work_ran_out() {
        return Ok(Unpacking::Failed);
    }
    let entry = layout.entry_point_address.wrapping_sub(1);
    match walked(image, entry, version, context, work) {
        Ok(Walk::Ended) => {}
        Ok(Walk::Failed) | Err(Undecoded::Damaged) => return Ok(Unpacking::Failed),
        Ok(Walk::CopyRefused) => return Ok(Unpacking::CopyRefused),
        Err(Undecoded::Stopped(error)) => return Err(error),
    }
    let original_entry_point = u64::from(entry)
        .checked_add(u64::from(version.stub_offsets().original_entry_point))
        .and_then(|at| usize::try_from(at).ok())
        .and_then(|at| image.word(at));
    let Some(entry_point) = original_entry_point else {
        return Ok(Unpacking::Failed);
    };
    Ok(Unpacking::Child {
        sections: kept_sections(&layout.sections, entry),
        entry_point,
    })
}

fn kept_sections(sections: &[PackingSection], entry: u32) -> usize {
    let count = sections.len();
    match sections {
        [.., packer, last]
            if count > PACKER_SECTIONS && packer.virtual_address == entry && last.length == 0 =>
        {
            count.saturating_sub(PACKER_SECTIONS)
        }
        _ => count,
    }
}

struct Rebuilt<'k> {
    kept: &'k [PackingSection],
    image_base: u32,
    entry_point: u32,
}

fn child<'o>(
    object: &Object<'_>,
    image: &[u8],
    rebuilt: &Rebuilt<'_>,
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    let sections: Vec<RebuiltSection> = rebuilt
        .kept
        .iter()
        .map(|section| RebuiltSection {
            address: section.virtual_address,
            virtual_length: section.virtual_size,
            length: section.virtual_size,
        })
        .collect();
    let Some(headers) = rebuilt_headers(
        rebuilt.image_base,
        rebuilt.entry_point,
        &sections,
        SectionPlacement::AsGiven,
    ) else {
        object.charge_decoded(image.len())?;
        return Ok(Some(unpacked_child(&[Piece::Bytes(image)], context)?));
    };
    let mut pieces = vec![Piece::Bytes(&headers.headers)];
    let mut written = headers.headers.len();
    for (section, &padding) in sections.iter().zip(&headers.paddings) {
        let data = usize::try_from(section.address)
            .ok()
            .zip(usize::try_from(section.length).ok())
            .and_then(|(start, length)| image.get(start..start.checked_add(length)?));
        let Some(data) = data else {
            return Ok(None);
        };
        written = written.saturating_add(data.len()).saturating_add(padding);
        pieces.push(Piece::Bytes(data));
        pieces.push(Piece::Zeros(padding));
    }
    object.charge_decoded(written)?;
    Ok(Some(unpacked_child(&pieces, context)?))
}
