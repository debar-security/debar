mod forms;
mod list_entries;
mod section_addresses;

use debar_platform::input::InputError;

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::PackingLayout;
use crate::fsg_packed_executables::forms::{Ending, Plan, Planned, planned, recognised};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::packed_executables::rebuilt_executable::{
    RebuiltHeaders, RebuiltSection, SectionPlacement, rebuilt_headers,
};
use crate::packed_executables::tag_bit_stream::{Input, decompressed};
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::packed_executables::working_image::WorkingImage;

pub const ENTRY_CODE_BYTES: u64 = 168;

pub enum FsgAttempt<'o> {
    Unpacked(ModuleOutput<'o>),
    NotFsg,
    SwitchedOff,
    NotUnpacked,
    ScanEnds,
}

#[derive(Clone, Copy)]
struct SectionBytes {
    start: usize,
    length: usize,
}

struct DecompressedSection {
    address: u32,
    bytes: SectionBytes,
}

pub fn fsg_attempt<'o>(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<FsgAttempt<'o>, ModuleError> {
    let Some(entry_code) = read_within(object, u64::from(layout.entry_point), ENTRY_CODE_BYTES)?
    else {
        return Ok(FsgAttempt::NotFsg);
    };
    let Some(recognised) = recognised(layout, &entry_code) else {
        return Ok(FsgAttempt::NotFsg);
    };
    if !switched_on.is_on(Unpacker::Fsg) {
        return Ok(FsgAttempt::SwitchedOff);
    }
    let plan = match planned(object, layout, &entry_code, &recognised, context)? {
        Planned::Plan(plan) => plan,
        Planned::Next => return Ok(FsgAttempt::NotUnpacked),
        Planned::Ended(Ending::Refused) => return Ok(FsgAttempt::ScanEnds),
        Planned::Ended(Ending::Damaged) => {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(FsgAttempt::ScanEnds);
        }
    };
    let held_together = u64::from(plan.room)
        .saturating_add(u64::try_from(plan.second_section.len()).unwrap_or(u64::MAX));
    let Ok(_decoder_memory) = context.decoder_memory_charged(held_together) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(FsgAttempt::ScanEnds);
    };
    let Ok(room) = usize::try_from(plan.room) else {
        return Ok(FsgAttempt::NotUnpacked);
    };
    let mut image = WorkingImage::zeroed(room, object);
    let sections = decompressed_sections(&plan, &mut image, room);
    let work_ran_out = image.work_ran_out();
    let image = image.settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            image.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let decompressed = image?;
    let Some(sections) = sections else {
        return Ok(FsgAttempt::NotUnpacked);
    };
    let rebuilt = if plan.addresses.too_many_to_rebuild() {
        None
    } else {
        rebuilt(layout.image_base, plan.entry_point, plan.room, sections)
    };
    let child = match rebuilt {
        Some((headers, sections)) => {
            let Some(pieces) = rebuilt_pieces(&headers, &sections, &decompressed) else {
                return Ok(FsgAttempt::NotUnpacked);
            };
            unpacked_child(object, &pieces, context)?
        }
        None => unpacked_child(object, &[Piece::Bytes(&decompressed)], context)?,
    };
    Ok(FsgAttempt::Unpacked(child))
}

fn rebuilt_pieces<'p>(
    headers: &'p RebuiltHeaders,
    sections: &[SectionBytes],
    decompressed: &'p [u8],
) -> Option<Vec<Piece<'p>>> {
    if sections.len() != headers.paddings.len() {
        return None;
    }
    let mut pieces = vec![Piece::Bytes(&headers.headers)];
    for (section, &padding) in sections.iter().zip(&headers.paddings) {
        let end = section.start.checked_add(section.length)?;
        pieces.push(Piece::Bytes(decompressed.get(section.start..end)?));
        pieces.push(Piece::Zeros(padding));
    }
    Some(pieces)
}

fn decompressed_sections(
    plan: &Plan,
    image: &mut WorkingImage<'_, '_>,
    room: usize,
) -> Option<Vec<DecompressedSection>> {
    let mut input = plan
        .second_section
        .get(usize::try_from(plan.input_at).ok()?..)?;
    let mut produced = 0usize;
    let mut sections = Vec::new();
    for index in 0..plan.addresses.count() {
        let made = decompressed(
            Input::Apart(input),
            image,
            produced,
            room.checked_sub(produced)?,
        )?;
        input = input.get(made.consumed..)?;
        if let Some(address) = plan.addresses.address(index) {
            sections.push(DecompressedSection {
                address,
                bytes: SectionBytes {
                    start: produced,
                    length: made.produced,
                },
            });
        }
        produced = produced.checked_add(made.produced)?;
    }
    if plan.whole_room {
        for section in &mut sections {
            section.bytes = SectionBytes {
                start: 0,
                length: room,
            };
        }
    }
    Some(sections)
}

fn rebuilt(
    image_base: u32,
    entry_point: u32,
    room: u32,
    mut sections: Vec<DecompressedSection>,
) -> Option<(RebuiltHeaders, Vec<SectionBytes>)> {
    sections.sort_by_key(|section| section.address);
    let mut rebuilt_sections = Vec::with_capacity(sections.len());
    let mut room_left = room;
    let mut following = sections.iter().skip(1);
    for section in &sections {
        let virtual_length = match following.next() {
            Some(next) => {
                let between = next.address.wrapping_sub(section.address);
                room_left = room_left.wrapping_sub(between);
                between
            }
            None => room_left,
        };
        rebuilt_sections.push(RebuiltSection {
            address: section.address,
            virtual_length,
            length: u32::try_from(section.bytes.length).ok()?,
        });
    }
    let headers = rebuilt_headers(
        image_base,
        entry_point,
        &rebuilt_sections,
        SectionPlacement::AsGiven,
    )?;
    Some((
        headers,
        sections.iter().map(|section| section.bytes).collect(),
    ))
}
