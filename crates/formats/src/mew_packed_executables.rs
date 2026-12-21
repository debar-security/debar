mod loader;
mod lzma_blocks;
mod passes;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::PackingLayout;
use crate::limits::Limit;
use crate::mew_packed_executables::loader::{Form, Plan, Planned, loader_jumped_to, planned};
use crate::mew_packed_executables::lzma_blocks::{Variant, decoded};
use crate::mew_packed_executables::passes::{Kept, Page, passed, word};
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::packed_executables::rebuilt_executable::{
    RebuiltSection, SectionPlacement, rebuilt_headers,
};
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;

const ORIGINAL_ENTRY_IN_THE_HEADER: usize = 4;
const FIRST_DESTINATION_IN_THE_HEADER: usize = 8;
const FIRST_STREAM_IN_THE_HEADER: usize = 12;
const SPECIAL_TAG_PAST_THE_PROCEDURE: i64 = 8;
const PUSHES_A_REGISTER: u8 = 0x50;
const LZMA_DATA_PAST_THE_PASSES: usize = 4;
const LZMA_DATA_NEEDED: usize = 29;

pub enum MewAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotMew,
    SwitchedOff,
    NotUnpacked,
    ScanEnds,
}

struct Unpacked {
    original_entry_point: u32,
    pages: Vec<Page>,
}

pub fn mew_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<MewAttempt<'o>, ModuleError> {
    let Some(loader_at) = loader_jumped_to(object, layout)? else {
        return Ok(MewAttempt::NotMew);
    };
    if !switched_on.is_on(Unpacker::Mew) {
        return Ok(MewAttempt::SwitchedOff);
    }
    let plan = match planned(object, layout, loader_at, context)? {
        Planned::Plan(plan) => plan,
        Planned::NotUnpacked => return Ok(MewAttempt::NotUnpacked),
        Planned::ScanEnds => return Ok(MewAttempt::ScanEnds),
    };
    let Ok(_decoder_memory) = context.decoder_memory_charged(u64::from(plan.buffer_length)) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(MewAttempt::ScanEnds);
    };
    let Some(mut image) = loaded(object, &plan)? else {
        return Ok(MewAttempt::NotUnpacked);
    };
    let unpacked = unpacked(&plan, layout.image_base, &mut image);
    let work_ran_out = image.work_ran_out();
    let image = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            image.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let buffer = image?;
    let Some(unpacked) = unpacked else {
        return Ok(MewAttempt::NotUnpacked);
    };
    let sections = unpacked
        .pages
        .iter()
        .map(|page| {
            Some(RebuiltSection {
                address: plan
                    .image_address
                    .wrapping_add(u32::try_from(page.start).ok()?),
                virtual_length: u32::try_from(page.length).ok()?,
                length: u32::try_from(page.length).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>();
    let Some(headers) = sections.and_then(|sections| {
        rebuilt_headers(
            layout.image_base,
            unpacked
                .original_entry_point
                .wrapping_sub(layout.image_base),
            &sections,
            SectionPlacement::OnPages,
        )
    }) else {
        return Ok(MewAttempt::NotUnpacked);
    };
    let mut pieces = vec![Piece::Bytes(&headers.headers)];
    for (page, &padding) in unpacked.pages.iter().zip(&headers.paddings) {
        let Some(bytes) = page
            .start
            .checked_add(page.length)
            .and_then(|end| buffer.get(page.start..end))
        else {
            return Ok(MewAttempt::NotUnpacked);
        };
        pieces.push(Piece::Bytes(bytes));
        pieces.push(Piece::Zeros(padding));
    }
    Ok(MewAttempt::Unpacked(unpacked_child(
        object, &pieces, context,
    )?))
}

fn loaded<'w, 'o>(
    object: &'w Object<'o>,
    plan: &Plan,
) -> Result<Option<WorkingImage<'w, 'o>>, InputError> {
    let packed_start = u64::from(plan.full.start);
    let packed_end = packed_start.saturating_add(u64::from(plan.full.length));
    let (Ok(buffer_length), Ok(packed_at), Ok(packed_length)) = (
        usize::try_from(plan.buffer_length),
        usize::try_from(plan.unpacked_length),
        usize::try_from(plan.full.length),
    ) else {
        return Ok(None);
    };
    if packed_end > object.length() {
        return Ok(None);
    }
    let mut image = WorkingImage::zeroed(buffer_length, object);
    let Some(room) = packed_at
        .checked_add(packed_length)
        .and_then(|end| image.bytes_mut().get_mut(packed_at..end))
    else {
        return Ok(None);
    };
    object.read_at(packed_start, room)?;
    Ok(Some(image))
}

fn unpacked(plan: &Plan, image_base: u32, image: &mut WorkingImage<'_, '_>) -> Option<Unpacked> {
    let image_address = image_base.checked_add(plan.image_address)?;
    let header_at = usize::try_from(plan.header_at).ok()?;
    let original_entry_point = word(image, header_at.checked_add(ORIGINAL_ENTRY_IN_THE_HEADER)?)?;
    let first_destination = word(
        image,
        header_at.checked_add(FIRST_DESTINATION_IN_THE_HEADER)?,
    )?;
    let unpacked_length = usize::try_from(plan.unpacked_length).ok()?;
    let kept = match plan.form {
        Form::Passes => Kept::Pages { unpacked_length },
        Form::Lzma { .. } => Kept::Nothing,
    };
    let passed = passed(
        image,
        image_address,
        header_at.checked_add(FIRST_STREAM_IN_THE_HEADER)?,
        first_destination,
        kept,
    )?;
    let pages = match plan.form {
        Form::Passes => passed.pages,
        Form::Lzma {
            procedure_in_the_image,
        } => {
            let data_at = passed.input_end.checked_add(LZMA_DATA_PAST_THE_PASSES)?;
            let variant = variant(image, procedure_in_the_image)?;
            if data_at.checked_add(LZMA_DATA_NEEDED)? > image.length() {
                return None;
            }
            decoded(image, u64::try_from(data_at).ok()?, image_address, variant)?;
            vec![Page {
                start: 0,
                length: unpacked_length,
            }]
        }
    };
    Some(Unpacked {
        original_entry_point,
        pages,
    })
}

fn variant(image: &WorkingImage<'_, '_>, procedure_in_the_image: u32) -> Option<Variant> {
    let tag_at = i64::from(procedure_in_the_image.cast_signed())
        .checked_add(SPECIAL_TAG_PAST_THE_PROCEDURE)?;
    let tag = image.byte(usize::try_from(tag_at).ok()?)?;
    Some(if tag == PUSHES_A_REGISTER {
        Variant::Special
    } else {
        Variant::Normal
    })
}
