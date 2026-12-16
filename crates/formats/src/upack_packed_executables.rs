mod call_fixups;
mod decoder;
mod entry_walk;
mod locations;

use debar_platform::input::InputError;

use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::decoder_history::HistoryCharged;
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::ModuleError;
use crate::object::Object;
use crate::packed_executables::rebuilt_executable::{
    RebuiltHeaders, RebuiltSection, rebuilt_headers,
};
use crate::packed_executables::working_image::WorkingImage;
use crate::upack_packed_executables::call_fixups::calls_restored;
use crate::upack_packed_executables::entry_walk::{
    EntryCode, Form, ThreeSectionVersion, Walked, walked_and_decoded,
};
use crate::upack_packed_executables::locations::{UpackImage, cut_to_32_bits};

pub const ENTRY_CODE_BYTES: u64 = 168;
const UPACK_OPTIONAL_HEADER_BYTES: u64 = 0x148;
const LOADS_THE_TABLE: u8 = 0xbe;
const LOADS_A_TABLE_WORD: [u8; 2] = [0xad, 0x50];
const PUSHES_A_TABLE_WORD: [u8; 2] = [0xff, 0x36];
const LOADS_THE_DESTINATION_WORD: [u8; 3] = [0xad, 0x8b, 0xf8];
const SAVES_AND_CALLS: [u8; 2] = [0x60, 0xe8];
const CALLED_PAST: i32 = 9;

pub struct UnpackedUpack {
    pub headers: Vec<u8>,
    pub section: Vec<u8>,
    pub padding: usize,
    _decoder_memory: HistoryCharged,
}

pub enum UpackAttempt {
    Unpacked(UnpackedUpack),
    NotUpack,
    SwitchedOff,
    NotUnpacked,
    ScanEnds,
}

struct Sizes {
    room: u32,
    first_section_bytes: u32,
    vma: u32,
    second_at_in_the_image: u32,
    third_at_in_the_image: Option<u32>,
}

pub fn upack_attempt(
    object: &Object<'_>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<UpackAttempt, ModuleError> {
    let Some(entry_code) = read_within(object, u64::from(layout.entry_point), ENTRY_CODE_BYTES)?
    else {
        return Ok(UpackAttempt::NotUpack);
    };
    let form = match recognised(layout, &entry_code, switched_on) {
        Recognised::Form(form) => form,
        Recognised::SwitchedOff => return Ok(UpackAttempt::SwitchedOff),
        Recognised::Nothing => return Ok(UpackAttempt::NotUpack),
    };
    let three_sections = matches!(form, Form::ThreeSections(_));
    let [first, second, ..] = layout.sections.as_slice() else {
        return Ok(UpackAttempt::NotUpack);
    };
    let sizes = sizes(layout, three_sections);
    let needed = sizes
        .room
        .max(sizes.first_section_bytes)
        .max(second.declared_length);
    if needed != 0 && context.admit(u64::from(needed)).is_err() {
        return Ok(UpackAttempt::ScanEnds);
    }
    let Some(sizes) = sizes.well_formed(second) else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    let held_together = u64::from(sizes.room).saturating_add(u64::from(
        sizes.first_section_bytes.max(second.declared_length),
    ));
    let Ok(decoder_memory) = context.decoder_memory_charged(held_together) else {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(UpackAttempt::ScanEnds);
    };
    let Some(image) = loaded(object, &sizes, second)? else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    let Some(table_address) = entry_code
        .get(1..5)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    let mut image = UpackImage::over(image, sizes.room);
    let entry = EntryCode {
        table_address,
        vma: sizes.vma,
        entry_point: layout.entry_point,
        image_base: layout.image_base,
    };
    let walked = walked_and_decoded(&mut image, form, &entry)
        .and_then(|walked| calls_restored(&mut image, &walked).map(|()| walked));
    let unpacked = walked.and_then(|walked| {
        rebuilt_section(&image, &walked, three_sections, first.virtual_address)
            .map(|section| (walked, section))
    });
    let work_ran_out = image.work_ran_out();
    let image = image.into_working().settled();
    if work_ran_out {
        return Err(ModuleError::Input(
            image.err().unwrap_or(InputError::WorkSpent),
        ));
    }
    let mut image = image?;
    let Some((walked, section)) = unpacked else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    let Some(RebuiltHeaders { headers, paddings }) =
        rebuilt_headers(layout.image_base, walked.entry_point, &[section])
    else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    let &[padding] = paddings.as_slice() else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    let section_range = usize::try_from(section_start(three_sections, first.virtual_address))
        .ok()
        .and_then(|start| Some(start..start.checked_add(usize::try_from(section.length).ok()?)?));
    let Some(section_range) = section_range.filter(|range| range.end <= image.len()) else {
        return Ok(UpackAttempt::NotUnpacked);
    };
    image.truncate(section_range.end);
    image.drain(..section_range.start);
    Ok(UpackAttempt::Unpacked(UnpackedUpack {
        headers,
        section: image,
        padding,
        _decoder_memory: decoder_memory,
    }))
}

enum Recognised {
    Form(Form),
    SwitchedOff,
    Nothing,
}

fn recognised(
    layout: &PackingLayout,
    entry_code: &[u8],
    switched_on: UnpackersSwitchedOn,
) -> Recognised {
    let Some(lowest_address) = layout
        .sections
        .iter()
        .map(|section| section.virtual_address)
        .min()
    else {
        return Recognised::Nothing;
    };
    let table_address = entry_code
        .get(1..5)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes);
    let past_the_base = table_address.map(|address| address.wrapping_sub(layout.image_base));
    let upack_header = layout.optional_header_bytes == UPACK_OPTIONAL_HEADER_BYTES;
    let three_section_form = (upack_header && layout.sections.len() == 3)
        .then(|| three_section_version(entry_code, past_the_base?, lowest_address))
        .flatten();
    if upack_header && !switched_on.is_on(Unpacker::Upack) {
        return match three_section_form {
            Some(_) => Recognised::SwitchedOff,
            None => two_section_form(layout, entry_code, lowest_address)
                .map_or(Recognised::Nothing, |form| searched(form, switched_on)),
        };
    }
    if upack_header {
        return three_section_form.map_or(Recognised::Nothing, |version| {
            Recognised::Form(Form::ThreeSections(version))
        });
    }
    two_section_form(layout, entry_code, lowest_address)
        .map_or(Recognised::Nothing, |form| searched(form, switched_on))
}

fn searched(two_section_form: Form, switched_on: UnpackersSwitchedOn) -> Recognised {
    let empty_section_searched = [Unpacker::Upx, Unpacker::Fsg, Unpacker::Mew]
        .into_iter()
        .any(|unpacker| switched_on.is_on(unpacker));
    if empty_section_searched {
        Recognised::Form(two_section_form)
    } else {
        Recognised::SwitchedOff
    }
}

fn three_section_version(
    entry_code: &[u8],
    past_the_base: u32,
    lowest_address: u32,
) -> Option<ThreeSectionVersion> {
    if entry_code.first() != Some(&LOADS_THE_TABLE) || past_the_base <= lowest_address {
        return None;
    }
    match entry_code.get(5..7)? {
        bytes if bytes == LOADS_A_TABLE_WORD => Some(ThreeSectionVersion::LoadsItsTableWord),
        bytes if bytes == PUSHES_A_TABLE_WORD => Some(ThreeSectionVersion::PushesItsTableWord),
        _ => None,
    }
}

fn two_section_form(
    layout: &PackingLayout,
    entry_code: &[u8],
    lowest_address: u32,
) -> Option<Form> {
    if layout.sections.len() != 2 || !has_an_empty_section_before_a_full_one(&layout.sections) {
        return None;
    }
    let table_address = u32::from_le_bytes(entry_code.get(1..5)?.try_into().ok()?);
    if entry_code.get(..2)? == SAVES_AND_CALLS
        && i32::from_le_bytes(entry_code.get(2..6)?.try_into().ok()?) == CALLED_PAST
    {
        return Some(Form::TwoSections039);
    }
    let loads_below_the_lowest_section = entry_code.first() == Some(&LOADS_THE_TABLE)
        && entry_code.get(5..8)? == LOADS_THE_DESTINATION_WORD
        && table_address.wrapping_sub(layout.image_base) < lowest_address
        && table_address.cast_signed() > layout.image_base.cast_signed();
    loads_below_the_lowest_section.then_some(Form::TwoSections11)
}

fn has_an_empty_section_before_a_full_one(sections: &[PackingSection]) -> bool {
    sections.windows(2).any(|pair| {
        matches!(pair, [empty, full]
            if empty.length == 0
                && empty.virtual_size != 0
                && full.length != 0
                && full.virtual_size != 0)
    })
}

fn sizes(layout: &PackingLayout, three_sections: bool) -> Sizes {
    let sections = &layout.sections;
    let section = |index: usize| sections.get(index).copied();
    let first = section(0);
    let second = section(1);
    let address = |section: Option<PackingSection>| section.map_or(0, |s| s.virtual_address);
    let room_of = |section: Option<PackingSection>| section.map_or(0, |s| s.virtual_size);
    if three_sections {
        let third = section(2);
        Sizes {
            room: room_of(first)
                .wrapping_add(room_of(second))
                .wrapping_add(room_of(third)),
            first_section_bytes: first
                .map_or(0, |s| s.declared_length.wrapping_add(s.declared_start)),
            vma: layout.image_base.wrapping_add(address(first)),
            second_at_in_the_image: address(second).wrapping_sub(address(first)),
            third_at_in_the_image: Some(address(third).wrapping_sub(address(first))),
        }
    } else {
        let second_start = second.map_or(0, |s| s.declared_start);
        Sizes {
            room: room_of(first)
                .wrapping_add(room_of(second))
                .wrapping_add(address(second)),
            first_section_bytes: second_start,
            vma: address(second).wrapping_sub(second_start),
            second_at_in_the_image: address(second),
            third_at_in_the_image: None,
        }
    }
}

impl Sizes {
    fn well_formed(self, second: &PackingSection) -> Option<Self> {
        let fits = |at: u32, length: u32| {
            self.room > 0
                && length > 0
                && length <= self.room
                && u64::from(at).saturating_add(u64::from(length)) <= u64::from(self.room)
                && at < self.room
        };
        let third_fits = self
            .third_at_in_the_image
            .is_none_or(|at| fits(at, self.first_section_bytes));
        (fits(self.second_at_in_the_image, second.declared_length)
            && third_fits
            && self.first_section_bytes <= self.room)
            .then_some(self)
    }
}

fn loaded<'w, 'o>(
    object: &'w Object<'o>,
    sizes: &Sizes,
    second: &PackingSection,
) -> Result<Option<WorkingImage<'w, 'o>>, ModuleError> {
    let Ok(room) = usize::try_from(sizes.room) else {
        return Ok(None);
    };
    let Some(first_bytes) = read_within(object, 0, u64::from(sizes.first_section_bytes))? else {
        return Ok(None);
    };
    let mut image = UpackImage::over(WorkingImage::zeroed(room, object), sizes.room);
    let placed = image
        .place(0, &first_bytes)
        .and_then(|()| match sizes.third_at_in_the_image {
            Some(at) => image.place(at, &first_bytes),
            None => Some(()),
        });
    drop(first_bytes);
    let Some(second_bytes) = read_within(
        object,
        u64::from(second.declared_start),
        u64::from(second.declared_length),
    )?
    else {
        return Ok(None);
    };
    let placed = placed.and_then(|()| image.place(sizes.second_at_in_the_image, &second_bytes));
    if placed.is_none() && !image.work_ran_out() {
        return Ok(None);
    }
    Ok(Some(image.into_working()))
}

fn section_start(three_sections: bool, first_address: u32) -> u32 {
    if three_sections { 0 } else { first_address }
}

fn rebuilt_section(
    image: &UpackImage<'_, '_>,
    walked: &Walked,
    three_sections: bool,
    first_address: u32,
) -> Option<RebuiltSection> {
    let length = cut_to_32_bits(walked.end.wrapping_sub(walked.out));
    let end = section_start(three_sections, first_address).wrapping_add(length);
    let fits = if three_sections {
        u64::from(length) <= image.size()
    } else {
        u64::from(end) <= image.size()
    };
    fits.then_some(RebuiltSection {
        address: first_address,
        virtual_length: length,
        length,
    })
}
