use crate::executable_layout::PackingSection;
use crate::packed_executables::working_image::WorkingImage;

const SECTION_COUNT_AT: usize = 6;
const OPTIONAL_HEADER_BYTES_AT: usize = 0x14;
const OPTIONAL_HEADER_AT: usize = 0x18;
const ENTRY_POINT_AT: usize = 0x28;
const SIZE_OF_IMAGE_AT: usize = 0x50;
const STORED_ENTRY_POINT_AT: usize = 0x295;
const STORED_ENTRY_POINT_ADDEND: u32 = 0x299;
const SECTION_HEADER_BYTES: usize = 0x28;
const SECTION_SIZES_AT: usize = 8;
const OPTIONAL_HEADER_BYTES_MASK: u32 = 0xffff;

pub struct Packer<'p> {
    pub bytes: &'p [u8],
    pub section: &'p PackingSection,
}

pub fn patched(
    image: &mut WorkingImage<'_, '_>,
    new_header_at: usize,
    packer: &Packer<'_>,
    kept: &[PackingSection],
) -> Option<()> {
    let at = |offset: usize| new_header_at.checked_add(offset);
    let size_of_image = image.word(at(SIZE_OF_IMAGE_AT)?)?;
    let stored_entry_point = packer
        .bytes
        .get(STORED_ENTRY_POINT_AT..STORED_ENTRY_POINT_AT.checked_add(4)?)?;
    let stored_entry_point = u32::from_le_bytes(stored_entry_point.try_into().ok()?);
    let section_count = u16::try_from(kept.len()).ok()?;
    put_bytes(image, at(SECTION_COUNT_AT)?, &section_count.to_le_bytes())?;
    let entry_point = stored_entry_point
        .wrapping_add(packer.section.virtual_address)
        .wrapping_add(STORED_ENTRY_POINT_ADDEND);
    put_bytes(image, at(ENTRY_POINT_AT)?, &entry_point.to_le_bytes())?;
    let size_of_image = size_of_image.wrapping_sub(packer.section.virtual_size);
    put_bytes(image, at(SIZE_OF_IMAGE_AT)?, &size_of_image.to_le_bytes())?;
    let optional_header_bytes =
        image.word(at(OPTIONAL_HEADER_BYTES_AT)?)? & OPTIONAL_HEADER_BYTES_MASK;
    let mut entry_at =
        at(OPTIONAL_HEADER_AT)?.checked_add(usize::try_from(optional_header_bytes).ok()?)?;
    for section in kept {
        within(image, entry_at)?;
        let mut sizes = Vec::with_capacity(16);
        for value in [
            section.virtual_size,
            section.virtual_address,
            section.virtual_size,
            section.virtual_address,
        ] {
            sizes.extend_from_slice(&value.to_le_bytes());
        }
        put_bytes(image, entry_at.checked_add(SECTION_SIZES_AT)?, &sizes)?;
        entry_at = entry_at.checked_add(SECTION_HEADER_BYTES)?;
    }
    within(image, entry_at)?;
    put_bytes(image, entry_at, &[0; SECTION_HEADER_BYTES])
}

fn within(image: &WorkingImage<'_, '_>, entry_at: usize) -> Option<()> {
    (entry_at.checked_add(SECTION_HEADER_BYTES)? <= image.length()).then_some(())
}

fn put_bytes(image: &mut WorkingImage<'_, '_>, at: usize, bytes: &[u8]) -> Option<()> {
    for (step, &byte) in (0usize..).zip(bytes) {
        image.put(at.checked_add(step)?, byte)?;
    }
    Some(())
}
