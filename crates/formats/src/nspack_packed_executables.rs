mod decoder;
mod packer_data;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::PackingLayout;
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput};
use crate::nspack_packed_executables::decoder::{Properties, decoded};
use crate::nspack_packed_executables::packer_data::{
    PackerData, STREAM_AT, Stub, original_entry_point, packer_data, reaches_the_last_packer,
    recognised,
};
use crate::object::Object;
use crate::packed_executables::rebuilt_executable::{
    RebuiltSection, SectionPlacement, rebuilt_headers,
};
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;

pub enum NspackAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotNspack,
    SwitchedOff,
    NotUnpacked,
    RefusedAtALimit,
    ScanEnds,
}

struct Unpacking {
    data: PackerData,
    properties: Properties,
    original_entry_point: u32,
    unpacked_address: u32,
    unpacked_length: usize,
}

enum Planned {
    Plan(Unpacking),
    NotUnpacked,
    RefusedAtALimit,
    ScanEnds,
}

pub fn nspack_recognised(object: &Object<'_>, layout: &PackingLayout) -> Result<bool, InputError> {
    Ok(recognised(object, layout)?.is_some())
}

pub fn nspack_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<NspackAttempt<'o>, ModuleError> {
    let Some(stub) = recognised(object, layout)? else {
        return Ok(NspackAttempt::NotNspack);
    };
    if !reaches_the_last_packer(object, layout) {
        return Ok(NspackAttempt::NotUnpacked);
    }
    if !switched_on.is_on(Unpacker::Nspack) {
        return Ok(NspackAttempt::SwitchedOff);
    }
    let plan = match planned(object, layout, &stub, context)? {
        Planned::Plan(plan) => plan,
        Planned::NotUnpacked => return Ok(NspackAttempt::NotUnpacked),
        Planned::RefusedAtALimit => return Ok(NspackAttempt::RefusedAtALimit),
        Planned::ScanEnds => return Ok(NspackAttempt::ScanEnds),
    };
    let stream_bytes = u64::from(plan.data.source_end.saturating_sub(STREAM_AT));
    let held_together = u64::from(plan.data.unpacked_length)
        .saturating_add(plan.properties.table_bytes())
        .saturating_add(stream_bytes);
    let Ok(_decoder_memory) = context.decoder_memory_charged(held_together) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(NspackAttempt::ScanEnds);
    };
    let Some(stream) = read_within(
        object,
        u64::from(plan.data.at).saturating_add(u64::from(STREAM_AT)),
        stream_bytes,
    )?
    else {
        return Ok(NspackAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(plan.unpacked_length, object);
    let whole = decoded(plan.properties, &stream, &mut image, plan.unpacked_length);
    drop(stream);
    let work_ran_out = image.work_ran_out();
    let image = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            image.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let unpacked = image?;
    if whole.is_none() {
        return Ok(NspackAttempt::NotUnpacked);
    }
    let Some(headers) = rebuilt_headers(
        layout.image_base,
        plan.original_entry_point,
        &[RebuiltSection {
            address: plan.unpacked_address,
            virtual_length: plan.data.unpacked_length,
            length: plan.data.unpacked_length,
        }],
        SectionPlacement::AsGiven,
    ) else {
        return Ok(NspackAttempt::NotUnpacked);
    };
    let Some(&padding) = headers.paddings.first() else {
        return Ok(NspackAttempt::NotUnpacked);
    };
    Ok(NspackAttempt::Unpacked(unpacked_child(
        &[
            Piece::Bytes(&headers.headers),
            Piece::Bytes(&unpacked),
            Piece::Zeros(padding),
        ],
        context,
    )?))
}

fn planned(
    object: &Object<'_>,
    layout: &PackingLayout,
    stub: &Stub,
    context: &mut ModuleContext,
) -> Result<Planned, ModuleError> {
    let Some(data) = packer_data(object, stub)? else {
        return Ok(Planned::NotUnpacked);
    };
    let largest = data.mapped_source_bytes().max(data.unpacked_length);
    if context.admit(u64::from(largest)).is_err() {
        return Ok(Planned::ScanEnds);
    }
    let Some(first) = layout.sections.first() else {
        return Ok(Planned::NotUnpacked);
    };
    if data.unpacked_length == 0 || data.unpacked_length != first.virtual_size {
        return Ok(Planned::NotUnpacked);
    }
    let mapped_end = u64::from(data.at).saturating_add(u64::from(data.mapped_source_bytes()));
    if mapped_end > object.length() {
        return Ok(Planned::NotUnpacked);
    }
    let Some(original_entry_point) = original_entry_point(object, layout, stub)? else {
        return Ok(Planned::NotUnpacked);
    };
    let Some(properties) = Properties::of(data.properties) else {
        return Ok(Planned::NotUnpacked);
    };
    if context.admit(properties.table_bytes()).is_err() {
        return Ok(Planned::RefusedAtALimit);
    }
    if data.source_end <= STREAM_AT {
        return Ok(Planned::NotUnpacked);
    }
    let Ok(unpacked_length) = usize::try_from(data.unpacked_length) else {
        return Ok(Planned::NotUnpacked);
    };
    Ok(Planned::Plan(Unpacking {
        unpacked_address: first.virtual_address,
        data,
        properties,
        original_entry_point,
        unpacked_length,
    }))
}
