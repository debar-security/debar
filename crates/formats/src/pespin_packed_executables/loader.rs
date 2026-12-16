use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::{PackingLayout, PackingSection};
use crate::little_endian::read_within;
use crate::object::Object;
use crate::packed_executables::working_image::WorkingImage;
use crate::pespin_packed_executables::layers::{
    Checksum, KeyStep, KeyStream, programmed, xored_by_stream, xored_downward,
};

const ENTRY_BYTES_BEFORE_PESPIN: u64 = 200;
const ENTRY_TEST_AT: u64 = 4;
const ENTRY_TEST: [u8; 10] = [0xe8, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x1c, 0x24, 0x83, 0xc3];
const SMALLEST_LAST_SECTION_END: u32 = 0x3213;
const LOADER_BYTES: u32 = 0x321b;
const MOVES_TO_EBX_AT: u32 = 0xdb;
const MOVES_TO_EBX: u8 = 0xbb;
const FIRST_KEY_AT: u32 = 0xdc;
const MOVES_TO_ECX_AT: u32 = 0xe0;
const MOVES_TO_ECX: u8 = 0xb9;
const FIRST_LENGTH_AT: u32 = 0xe1;
const FIRST_LENGTH: u32 = 0x11fe;
const FIRST_TOP: u32 = 0x31e2;
const SECOND_KEY_AT: u32 = 0x26eb;
const SECOND_LENGTH_AT: u32 = 0x26f0;
const SECOND_LENGTH: u32 = 0x5a0;
const SECOND_START: u32 = 0x2d5;
const SECOND_MIXED_IN: u32 = 0x8c32_8834;
const CHECKED_LENGTH_COMPLEMENT_AT: u32 = 0x429;
const CHECKSUMMED_KEY_AT: u32 = 0x3217;
const SECTION_KEY_BITMAP_AT: u32 = 0x3207;
const SECTION_MIXED_IN: u32 = 0xed43_af31;
const FOURTH_LENGTH_AT: u32 = 0x644;
const FOURTH_LENGTH: u32 = 0x180;
const FOURTH_KEY_AT: u32 = 0x650;
const FOURTH_START: u32 = 0x28d3;
const FOURTH_MIXED_IN: u32 = 0xed43_af32;
const LOADER_PROGRAM_LENGTH_AT: u32 = 0x28dd;
const LOADER_PROGRAM_LENGTH: u32 = 0x1a1;
const LOADER_PROGRAM_AT: u32 = 0x28ec;
const LOADER_PROGRAM_START: u32 = 0x6d4;
const SECTION_PROGRAM_BITMAP_AT: u32 = 0x6f1;
const SECTION_PROGRAM_AT: u32 = 0x755;
pub const COMPRESSION_BITMAP_AT: u32 = 0x3061;
pub const RESOURCES_AT: u32 = 0x2fee;
pub const SECTIONS_WITH_BITS: usize = 32;
pub const CHECKSUM_PIECE: u64 = 64 * 1024;

pub struct Recognised {
    pub loader: PackingSection,
    pub entry_offset: u32,
}

pub fn recognised(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<Option<Recognised>, InputError> {
    let (Some(&loader), true) = (layout.sections.last(), layout.sections.len() > 1) else {
        return Ok(None);
    };
    let entry_bytes = object
        .length()
        .saturating_sub(u64::from(layout.entry_point));
    let end = loader.virtual_address.wrapping_add(loader.length);
    let entry = layout.entry_point_address;
    if entry_bytes < ENTRY_BYTES_BEFORE_PESPIN
        || entry < loader.virtual_address
        || end < SMALLEST_LAST_SECTION_END
        || entry >= end.wrapping_sub(LOADER_BYTES)
    {
        return Ok(None);
    }
    let tested = read_within(
        object,
        u64::from(layout.entry_point).saturating_add(ENTRY_TEST_AT),
        u64::try_from(ENTRY_TEST.len()).unwrap_or(u64::MAX),
    )?;
    if tested.as_deref() != Some(&ENTRY_TEST[..]) {
        return Ok(None);
    }
    Ok(Some(Recognised {
        loader,
        entry_offset: entry.wrapping_sub(loader.virtual_address),
    }))
}

pub struct Loader {
    at: usize,
}

pub struct Bitmaps {
    pub compressed: u32,
    pub resources: u32,
}

impl Loader {
    pub fn within(recognised: &Recognised) -> Option<Self> {
        let past_the_loader = recognised.entry_offset.checked_add(LOADER_BYTES)?;
        if past_the_loader >= recognised.loader.length {
            return None;
        }
        Some(Self {
            at: usize::try_from(
                recognised
                    .loader
                    .start
                    .checked_add(recognised.entry_offset)?,
            )
            .ok()?,
        })
    }

    fn place(&self, offset: u32) -> Option<usize> {
        self.at.checked_add(usize::try_from(offset).ok()?)
    }

    fn byte(&self, image: &WorkingImage<'_, '_>, offset: u32) -> Option<u8> {
        image.byte(self.place(offset)?)
    }

    pub fn word(&self, image: &WorkingImage<'_, '_>, offset: u32) -> Option<u32> {
        let at = self.place(offset)?;
        let mut bytes = [0u8; 4];
        for (step, byte) in (0usize..).zip(&mut bytes) {
            *byte = image.byte(at.checked_add(step)?)?;
        }
        Some(u32::from_le_bytes(bytes))
    }

    pub fn unlayered(
        &self,
        object: &Object<'_>,
        sections: &[PackingSection],
        image: &mut WorkingImage<'_, '_>,
    ) -> Result<Option<Bitmaps>, InputError> {
        let Some(key3) = self.loader_opened(object, image)? else {
            return Ok(None);
        };
        Ok(self.sections_opened(sections, image, key3))
    }

    fn loader_opened(
        &self,
        object: &Object<'_>,
        image: &mut WorkingImage<'_, '_>,
    ) -> Result<Option<u32>, InputError> {
        if self.first_layer_opened(image).is_none() {
            return Ok(None);
        }
        let (Some(key2), Some(SECOND_LENGTH)) = (
            self.word(image, SECOND_KEY_AT),
            self.word(image, SECOND_LENGTH_AT),
        ) else {
            return Ok(None);
        };
        let second = KeyStream {
            key: key2,
            mixed_in: SECOND_MIXED_IN,
            step: KeyStep::OnOdd,
        };
        let (Some(start), Ok(length)) = (self.place(SECOND_START), usize::try_from(SECOND_LENGTH))
        else {
            return Ok(None);
        };
        if xored_by_stream(image, start, length, second).is_none() {
            return Ok(None);
        }
        let Some(complement) = self.word(image, CHECKED_LENGTH_COMPLEMENT_AT) else {
            return Ok(None);
        };
        let file_length = object.length();
        if complement == 0 || complement >= 0x8000_0000 || u64::from(complement) > file_length {
            return Ok(None);
        }
        let checked_length = file_length.saturating_sub(u64::from(complement));
        let Some(checksum) = checksum_of(object, checked_length, image)? else {
            return Ok(None);
        };
        Ok(self
            .word(image, CHECKSUMMED_KEY_AT)
            .map(|stored| stored.wrapping_sub(checksum)))
    }

    fn first_layer_opened(&self, image: &mut WorkingImage<'_, '_>) -> Option<()> {
        if self.byte(image, MOVES_TO_EBX_AT)? != MOVES_TO_EBX
            || self.byte(image, MOVES_TO_ECX_AT)? != MOVES_TO_ECX
            || self.word(image, FIRST_LENGTH_AT)? != FIRST_LENGTH
        {
            return None;
        }
        let key = self.byte(image, FIRST_KEY_AT)?;
        xored_downward(
            image,
            self.place(FIRST_TOP)?,
            usize::try_from(FIRST_LENGTH).ok()?,
            key,
        )
    }

    fn sections_opened(
        &self,
        sections: &[PackingSection],
        image: &mut WorkingImage<'_, '_>,
        key3: u32,
    ) -> Option<Bitmaps> {
        let keyed = self.word(image, SECTION_KEY_BITMAP_AT)?;
        for (_, section) in named(sections, keyed) {
            if section.length == 0 {
                return None;
            }
            let stream = KeyStream {
                key: key3,
                mixed_in: SECTION_MIXED_IN,
                step: KeyStep::OnEven,
            };
            xored_by_stream(
                image,
                usize::try_from(section.start).ok()?,
                usize::try_from(section.length).ok()?,
                stream,
            )?;
        }
        if self.word(image, FOURTH_LENGTH_AT)? != FOURTH_LENGTH {
            return None;
        }
        let fourth = KeyStream {
            key: self.word(image, FOURTH_KEY_AT)?,
            mixed_in: FOURTH_MIXED_IN,
            step: KeyStep::OnOdd,
        };
        xored_by_stream(
            image,
            self.place(FOURTH_START)?,
            usize::try_from(FOURTH_LENGTH).ok()?,
            fourth,
        )?;
        if self.word(image, LOADER_PROGRAM_LENGTH_AT)? != LOADER_PROGRAM_LENGTH {
            return None;
        }
        let length = usize::try_from(LOADER_PROGRAM_LENGTH).ok()?;
        programmed(
            image,
            self.place(LOADER_PROGRAM_START)?,
            length,
            length,
            self.place(LOADER_PROGRAM_AT)?,
        )?;
        let programs = self.word(image, SECTION_PROGRAM_BITMAP_AT)?;
        for (_, section) in named(sections, programs) {
            let length = usize::try_from(section.length).ok()?;
            programmed(
                image,
                usize::try_from(section.start).ok()?,
                length,
                length,
                self.place(SECTION_PROGRAM_AT)?,
            )?;
        }
        Some(Bitmaps {
            compressed: self.word(image, COMPRESSION_BITMAP_AT)?,
            resources: self.word(image, RESOURCES_AT)?,
        })
    }
}

pub fn named(
    sections: &[PackingSection],
    bitmap: u32,
) -> impl Iterator<Item = (usize, PackingSection)> + '_ {
    sections
        .iter()
        .take(SECTIONS_WITH_BITS)
        .enumerate()
        .filter(move |&(index, _)| {
            bitmap
                .checked_shr(u32::try_from(index).unwrap_or(u32::MAX))
                .is_some_and(|bits| bits & 1 == 1)
        })
        .map(|(index, section)| (index, *section))
}

fn checksum_of(
    object: &Object<'_>,
    length: u64,
    image: &mut WorkingImage<'_, '_>,
) -> Result<Option<u32>, InputError> {
    let mut checksum = Checksum::started();
    let mut at = 0u64;
    let mut piece = Vec::new();
    while at < length {
        let size = CHECKSUM_PIECE.min(length.saturating_sub(at));
        let Ok(size) = usize::try_from(size) else {
            return Ok(None);
        };
        piece.resize(size, 0);
        object.read_at(at, &mut piece)?;
        let Some(next) = checksum.with(&piece, image) else {
            return Ok(None);
        };
        checksum = next;
        at = at.saturating_add(u64::try_from(size).unwrap_or(u64::MAX));
    }
    Ok(Some(checksum.value()))
}
