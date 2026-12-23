mod layers;
mod loader;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::decoder_history::HistoryCharged;
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::packed_executables::rebuilt_executable::{
    RebuiltSection, SectionPlacement, rebuilt_headers,
};
use crate::packed_executables::tag_bit_stream::{Input, decompressed};
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;
use crate::pespin_packed_executables::loader::{
    Bitmaps, CHECKSUM_PIECE, Loader, SECTIONS_WITH_BITS, named, recognised,
};

const REBUILT_IMAGE_BASE: u32 = 0x0040_0000;
const REBUILT_ENTRY_POINT: u32 = 0x1000;
const LARGEST_SECTION_DATA: u64 = 1 << 30;
const LARGEST_FILE_COPY: u64 = 1 << 30;

pub enum PespinAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotPespin,
    SwitchedOff,
    NotUnpacked,
    RefusedAtALimit,
    ScanEnds,
    DamagedEndsTheScan,
}

enum Data {
    InTheFile,
    Grown(Vec<u8>),
}

struct ChildSection {
    section: PackingSection,
    data: Data,
}

enum Sections {
    Unpacked(Vec<ChildSection>),
    NotUnpacked,
    SizeExceeded,
    DecoderMemoryRefused,
}

pub fn pespin_recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    Ok(recognised(object, layout)?.is_some())
}

pub fn pespin_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<PespinAttempt<'o>, ModuleError> {
    let Some(recognised) = recognised(object, layout)? else {
        return Ok(PespinAttempt::NotPespin);
    };
    if !switched_on.is_on(Unpacker::Pespin) {
        return Ok(PespinAttempt::SwitchedOff);
    }
    let file_length = object.length();
    if context.admit(file_length).is_err() {
        return Ok(PespinAttempt::ScanEnds);
    }
    if file_length > LARGEST_FILE_COPY {
        return Ok(PespinAttempt::DamagedEndsTheScan);
    }
    let Ok(file_memory) =
        context.decoder_memory_charged(file_length.saturating_add(CHECKSUM_PIECE))
    else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(PespinAttempt::RefusedAtALimit);
    };
    let (Some(loader), Some((_, sections)), Ok(length)) = (
        Loader::within(&recognised),
        layout.sections.split_last(),
        usize::try_from(file_length),
    ) else {
        return Ok(PespinAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(length, object);
    object.read_at(0, image.bytes_mut())?;
    let bitmaps = loader.unlayered(object, sections, &mut image)?;
    let file = settled(image)?;
    let Some(bitmaps) = bitmaps else {
        return Ok(PespinAttempt::NotUnpacked);
    };
    let mut held = vec![file_memory];
    let child_sections =
        match child_sections(object, &file, sections, &bitmaps, context, &mut held)? {
            Sections::Unpacked(child_sections) => child_sections,
            Sections::NotUnpacked => return Ok(PespinAttempt::NotUnpacked),
            Sections::SizeExceeded => return Ok(PespinAttempt::RefusedAtALimit),
            Sections::DecoderMemoryRefused => {
                context.reached_silently(Limit::LargestDecoderHistory);
                return Ok(PespinAttempt::RefusedAtALimit);
            }
        };
    let Some(child) = rebuilt(object, &file, &child_sections, context)? else {
        return Ok(PespinAttempt::NotUnpacked);
    };
    drop(held);
    Ok(PespinAttempt::Unpacked(child))
}

fn settled(image: WorkingImage<'_, '_>) -> Result<Vec<u8>, ModuleError> {
    let work_ran_out = image.work_ran_out();
    let settled = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            settled.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    Ok(settled?)
}

fn child_sections(
    object: &Object<'_>,
    file: &[u8],
    sections: &[PackingSection],
    bitmaps: &Bitmaps,
    context: &mut ModuleContext,
    held: &mut Vec<HistoryCharged>,
) -> Result<Sections, ModuleError> {
    let compressed_room = named(sections, bitmaps.compressed).fold(0u64, |total, (_, section)| {
        total.saturating_add(u64::from(section.virtual_size))
    });
    if context
        .largest_file()
        .is_some_and(|largest| compressed_room > largest)
    {
        context.reached(Limit::LargestFile);
        return Ok(Sections::SizeExceeded);
    }
    let compressed = |index: usize| {
        named(sections, bitmaps.compressed).any(|(named_index, _)| named_index == index)
    };
    let mut child = Vec::with_capacity(sections.len());
    let mut data_length = 0u64;
    for (index, section) in sections.iter().enumerate() {
        if !compressed(index) {
            data_length = data_length.saturating_add(u64::from(section.length));
            if data_length > LARGEST_SECTION_DATA {
                return Ok(Sections::NotUnpacked);
            }
            child.push(ChildSection {
                section: *section,
                data: Data::InTheFile,
            });
            continue;
        }
        data_length = data_length.saturating_add(u64::from(section.virtual_size));
        if data_length > LARGEST_SECTION_DATA || section.virtual_size == 0 {
            return Ok(Sections::NotUnpacked);
        }
        let Ok(memory) = context.decoder_memory_charged(u64::from(section.virtual_size)) else {
            return Ok(Sections::DecoderMemoryRefused);
        };
        held.push(memory);
        let Some(decoded) = decoded_into(object, file, section, 0)? else {
            return Ok(Sections::NotUnpacked);
        };
        child.push(ChildSection {
            section: *section,
            data: Data::Grown(decoded),
        });
    }
    match grown_resources(object, file, sections, bitmaps, &mut child, context, held)? {
        Grown::Kept => {}
        Grown::Grew { from, to } => {
            data_length = data_length.saturating_sub(from).saturating_add(to);
        }
        Grown::DecoderMemoryRefused => return Ok(Sections::DecoderMemoryRefused),
    }
    if data_length == 0 || data_length > LARGEST_SECTION_DATA {
        return Ok(Sections::NotUnpacked);
    }
    Ok(Sections::Unpacked(child))
}

enum Grown {
    Kept,
    Grew { from: u64, to: u64 },
    DecoderMemoryRefused,
}

fn grown_resources(
    object: &Object<'_>,
    file: &[u8],
    sections: &[PackingSection],
    bitmaps: &Bitmaps,
    child: &mut [ChildSection],
    context: &mut ModuleContext,
    held: &mut Vec<HistoryCharged>,
) -> Result<Grown, ModuleError> {
    let resources = bitmaps.resources;
    if resources == 0 {
        return Ok(Grown::Kept);
    }
    let found = sections.iter().enumerate().find_map(|(index, section)| {
        let kept = resources.checked_sub(section.virtual_address)?;
        (kept > 0 && kept < section.virtual_size && kept <= section.length)
            .then_some((index, *section, kept))
    });
    let Some((index, section, kept)) = found else {
        return Ok(Grown::Kept);
    };
    let compressed =
        named(sections, bitmaps.compressed).any(|(named_index, _)| named_index == index);
    if index >= SECTIONS_WITH_BITS
        || compressed
        || u64::from(section.virtual_size) > LARGEST_SECTION_DATA
    {
        return Ok(Grown::Kept);
    }
    let Ok(memory) = context.decoder_memory_charged(u64::from(section.virtual_size)) else {
        return Ok(Grown::DecoderMemoryRefused);
    };
    held.push(memory);
    let (Ok(kept), Some(place)) = (usize::try_from(kept), child.get_mut(index)) else {
        return Ok(Grown::Kept);
    };
    let Some(grown) = decoded_into(object, file, &section, kept)? else {
        return Ok(Grown::Kept);
    };
    place.data = Data::Grown(grown);
    Ok(Grown::Grew {
        from: u64::from(section.length),
        to: u64::from(section.virtual_size),
    })
}

fn decoded_into(
    object: &Object<'_>,
    file: &[u8],
    section: &PackingSection,
    kept: usize,
) -> Result<Option<Vec<u8>>, ModuleError> {
    let (Ok(start), Ok(length), Ok(room)) = (
        usize::try_from(section.start),
        usize::try_from(section.length),
        usize::try_from(section.virtual_size),
    ) else {
        return Ok(None);
    };
    let (Some(input_start), Some(end)) = (start.checked_add(kept), start.checked_add(length))
    else {
        return Ok(None);
    };
    let (Some(input), Some(prefix), Some(output_room)) = (
        file.get(input_start..end),
        file.get(start..input_start),
        room.checked_sub(kept),
    ) else {
        return Ok(None);
    };
    let mut output = WorkingImage::zeroed(room, object);
    if output.copied_from(prefix, 0).is_none() {
        return settled(output).map(|_| None);
    }
    let made = decompressed(Input::Apart(input), &mut output, kept, output_room);
    let bytes = settled(output)?;
    Ok(made.map(|_| bytes))
}

fn rebuilt<'o>(
    object: &Object<'_>,
    file: &[u8],
    child_sections: &[ChildSection],
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    let mut rebuilt_sections = Vec::with_capacity(child_sections.len());
    let mut datas = Vec::with_capacity(child_sections.len());
    for child in child_sections {
        let data = match &child.data {
            Data::Grown(bytes) => Some(bytes.as_slice()),
            Data::InTheFile => usize::try_from(child.section.start)
                .ok()
                .zip(usize::try_from(child.section.length).ok())
                .and_then(|(start, length)| file.get(start..start.checked_add(length)?)),
        };
        let (Some(data), Ok(length)) = (data, u32::try_from(data.map_or(0, <[u8]>::len))) else {
            return Ok(None);
        };
        rebuilt_sections.push(RebuiltSection {
            address: child.section.virtual_address,
            virtual_length: child.section.virtual_size,
            length,
        });
        datas.push(data);
    }
    let Some(headers) = rebuilt_headers(
        REBUILT_IMAGE_BASE,
        REBUILT_ENTRY_POINT,
        &rebuilt_sections,
        SectionPlacement::AsGiven,
    ) else {
        return Ok(None);
    };
    let mut pieces = vec![Piece::Bytes(&headers.headers)];
    for (data, &padding) in datas.iter().zip(&headers.paddings) {
        pieces.push(Piece::Bytes(data));
        pieces.push(Piece::Zeros(padding));
    }
    Ok(Some(unpacked_child(object, &pieces, context)?))
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const KEPT_BYTES: u32 = 8 << 20;
    const PACKED_BYTES: u32 = 16;
    const ROOM_BYTES: u32 = KEPT_BYTES + 1024;
    const ALLOWED_UNITS: u64 = 4_096;
    const UNITS_FOR_A_PIECE: u64 = 256;

    #[test]
    fn copying_the_kept_start_stops_within_one_piece_of_its_allowance() {
        let object = Object::held(Vec::new(), WorkMeter::allowing(ALLOWED_UNITS));
        let file = vec![0u8; usize::try_from(KEPT_BYTES + PACKED_BYTES).unwrap()];
        let section = PackingSection {
            virtual_address: 0,
            virtual_size: ROOM_BYTES,
            start: 0,
            length: KEPT_BYTES + PACKED_BYTES,
            declared_start: 0,
            declared_length: KEPT_BYTES + PACKED_BYTES,
        };
        assert!(
            decoded_into(
                &object,
                &file,
                &section,
                usize::try_from(KEPT_BYTES).unwrap()
            )
            .is_err()
        );
        let unspent = ALLOWED_UNITS - object.work().spent();
        assert!(unspent < UNITS_FOR_A_PIECE, "{unspent} units left unspent");
    }
}
