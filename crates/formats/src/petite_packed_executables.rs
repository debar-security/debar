mod decompressor;
mod entry;
mod original_entry;
mod records;
mod table;

use debar_platform::input::{InputError, ObjectBytes};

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
use crate::petite_packed_executables::entry::{
    Version, compressed_at_level_zero, reaches_petite, recognised,
};
use crate::petite_packed_executables::original_entry::{EntryFacts, original_entry_point};
use crate::petite_packed_executables::records::{PlacedRecord, compacted, in_address_order};
use crate::petite_packed_executables::table::walked;

const LARGEST_IMAGE: u64 = 1 << 30;

pub enum PetiteAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotPetite,
    SwitchedOff,
    NotUnpacked,
    RefusedAtALimit,
    ScanEnds,
}

struct Unpacked {
    records: Vec<PlacedRecord>,
    entry_point: u32,
}

pub fn petite_recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    Ok(recognised(object, layout)?.is_some())
}

pub fn petite_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<PetiteAttempt<'o>, ModuleError> {
    let Some(version) = recognised(object, layout)? else {
        return Ok(PetiteAttempt::NotPetite);
    };
    if !reaches_petite(object, layout) {
        return Ok(PetiteAttempt::NotUnpacked);
    }
    if !switched_on.is_on(Unpacker::Petite) {
        return Ok(PetiteAttempt::SwitchedOff);
    }
    if compressed_at_level_zero(object, layout)? {
        return Ok(PetiteAttempt::NotUnpacked);
    }
    let (lowest, span) = image_span(&layout.sections);
    if context.admit(span).is_err() {
        return Ok(PetiteAttempt::ScanEnds);
    }
    let raw_offset_without_raw_size = layout
        .sections
        .iter()
        .any(|section| section.start != 0 && section.length == 0);
    if span == 0 || span > LARGEST_IMAGE || raw_offset_without_raw_size {
        context.reached_silently(Limit::DamagedStructure);
        return Ok(PetiteAttempt::ScanEnds);
    }
    let Ok(_image_memory) = context.decoder_memory_charged(span) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(PetiteAttempt::RefusedAtALimit);
    };
    let Ok(length) = usize::try_from(span) else {
        return Ok(PetiteAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(length, object);
    if !loaded(object, &layout.sections, lowest, &mut image)? {
        return Ok(PetiteAttempt::NotUnpacked);
    }
    let unpacked = unpacked(&mut image, layout, version, lowest);
    let image = settled(image)?;
    let Some(unpacked) = unpacked else {
        return Ok(PetiteAttempt::NotUnpacked);
    };
    match rebuilt(&image, layout, &unpacked, context)? {
        Some(child) => Ok(PetiteAttempt::Unpacked(child)),
        None => Ok(PetiteAttempt::NotUnpacked),
    }
}

fn image_span(sections: &[PackingSection]) -> (u32, u64) {
    let lowest = sections
        .iter()
        .map(|section| section.virtual_address)
        .min()
        .unwrap_or(0);
    let highest = sections
        .iter()
        .map(|section| u64::from(section.virtual_address).saturating_add(u64::from(section.length)))
        .max()
        .unwrap_or(0);
    (lowest, highest.saturating_sub(u64::from(lowest)))
}

fn loaded(
    object: &Object<'_>,
    sections: &[PackingSection],
    lowest: u32,
    image: &mut WorkingImage<'_, '_>,
) -> Result<bool, InputError> {
    for section in sections.iter().filter(|section| section.start != 0) {
        let (Some(position), Ok(length)) = (
            ImagePosition::of(section.virtual_address, lowest).within_or_empty(image),
            usize::try_from(section.declared_length),
        ) else {
            return Ok(false);
        };
        let file_end = u64::from(section.start).saturating_add(u64::from(section.declared_length));
        let place = position
            .checked_add(length)
            .and_then(|end| image.bytes_mut().get_mut(position..end));
        let Some(place) = place.filter(|_| file_end <= object.length()) else {
            return Ok(false);
        };
        object.read_at(u64::from(section.start), place)?;
    }
    Ok(true)
}

fn unpacked(
    image: &mut WorkingImage<'_, '_>,
    layout: &PackingLayout,
    version: Version,
    lowest: u32,
) -> Option<Unpacked> {
    let given = version.sections_given(&layout.sections)?;
    let packer = given.last()?;
    let walked = walked(image, lowest, given, version)?;
    let records = in_address_order(walked.records);
    let facts = EntryFacts {
        lowest,
        image_base: layout.image_base,
        entry_point_address: layout.entry_point_address,
        packer_address: packer.virtual_address,
        first_record_address: records.first()?.address,
    };
    let entry_point =
        original_entry_point(image, walked.code, version.walks_the_imports(), &facts)?;
    let records = compacted(image, lowest, &records)?;
    Some(Unpacked {
        records,
        entry_point,
    })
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

fn rebuilt<'o>(
    image: &[u8],
    layout: &PackingLayout,
    unpacked: &Unpacked,
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    let sections: Vec<RebuiltSection> = unpacked
        .records
        .iter()
        .map(|placed| RebuiltSection {
            address: placed.record.address,
            virtual_length: placed.record.memory,
            length: placed.record.length,
        })
        .collect();
    let resources = layout
        .resource_directory
        .as_ref()
        .map_or((0, 0), |resources| (resources.address, resources.size));
    let Some(headers) = rebuilt_headers(
        layout.image_base,
        unpacked.entry_point,
        &sections,
        SectionPlacement::AsGiven,
    )
    .and_then(|headers| headers.with_resources_entry(resources.0, resources.1)) else {
        return Ok(None);
    };
    let mut pieces = vec![Piece::Bytes(&headers.headers)];
    for (placed, &padding) in unpacked.records.iter().zip(&headers.paddings) {
        let data = usize::try_from(placed.at)
            .ok()
            .zip(usize::try_from(placed.record.length).ok())
            .and_then(|(start, length)| image.get(start..start.checked_add(length)?));
        let Some(data) = data else {
            return Ok(None);
        };
        pieces.push(Piece::Bytes(data));
        pieces.push(Piece::Zeros(padding));
    }
    Ok(Some(unpacked_child(&pieces, context)?))
}

#[derive(Debug, Clone, Copy)]
struct ImagePosition(i64);

impl ImagePosition {
    fn of(address: u32, lowest: u32) -> Self {
        Self(i64::from(address).saturating_sub(i64::from(lowest)))
    }

    fn of_signed(address: i32, lowest: u32) -> Self {
        Self(i64::from(address).saturating_sub(i64::from(lowest)))
    }

    fn at(position: usize) -> Option<Self> {
        i64::try_from(position).ok().map(Self)
    }

    fn after(self, bytes: u32) -> Self {
        Self(self.0.saturating_add(i64::from(bytes)))
    }

    fn before(self, bytes: u32) -> Self {
        Self(self.0.saturating_sub(i64::from(bytes)))
    }

    fn within(self, image: &WorkingImage<'_, '_>, length: u32) -> Option<usize> {
        let start = usize::try_from(self.0).ok()?;
        let length = usize::try_from(length).ok()?;
        (length > 0 && start.checked_add(length)? <= image.length()).then_some(start)
    }

    fn within_or_empty(self, image: &WorkingImage<'_, '_>) -> Option<usize> {
        usize::try_from(self.0)
            .ok()
            .filter(|start| *start <= image.length())
    }
}

fn word_at(image: &WorkingImage<'_, '_>, at: ImagePosition) -> Option<u32> {
    image.word(at.within(image, 4)?)
}
