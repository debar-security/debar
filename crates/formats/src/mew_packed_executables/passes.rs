use crate::packed_executables::rebuilt_executable::MOST_REBUILT_SECTIONS;
use crate::packed_executables::tag_bit_stream::{Input, decompressed};
use crate::packed_executables::working_image::WorkingImage;

const PAGE: usize = 0x1000;
const LAST_PASS: u32 = 0;
const NEXT_DESTINATION_BYTES: usize = 4;

#[derive(Clone, Copy)]
pub enum Kept {
    Pages { unpacked_length: usize },
    Nothing,
}

pub struct Page {
    pub start: usize,
    pub length: usize,
}

pub struct Passed {
    pub input_end: usize,
    pub pages: Vec<Page>,
}

pub fn passed(
    image: &mut WorkingImage<'_, '_>,
    image_address: u32,
    first_input: usize,
    first_destination: u32,
    kept: Kept,
) -> Option<Passed> {
    let buffer_length = image.length();
    let mut input_at = first_input;
    let mut destination = first_destination;
    let mut pages = Vec::new();
    let mut written_pages_end = 0usize;
    loop {
        let output_at = usize::try_from(destination.wrapping_sub(image_address)).ok()?;
        if input_at >= buffer_length || output_at >= buffer_length {
            return None;
        }
        let made = decompressed(
            Input::InTheImage {
                start: input_at,
                length: buffer_length.checked_sub(input_at)?,
            },
            image,
            output_at,
            buffer_length.checked_sub(output_at)?,
        )?;
        let input_end = input_at.checked_add(made.consumed)?;
        let output_end = output_at.checked_add(made.produced)?;
        destination = word(image, input_end)?;
        input_at = input_end.checked_add(NEXT_DESTINATION_BYTES)?;
        if let Kept::Pages { unpacked_length } = kept {
            let pass_page_end = output_end.checked_next_multiple_of(PAGE)?;
            if (!pages.is_empty() && pass_page_end < written_pages_end)
                || pass_page_end > unpacked_length
            {
                return None;
            }
            pages.push(Page {
                start: written_pages_end,
                length: pass_page_end.checked_sub(written_pages_end)?,
            });
            written_pages_end = pass_page_end;
            if pages.len() > MOST_REBUILT_SECTIONS {
                return None;
            }
        }
        if destination == LAST_PASS {
            return Some(Passed { input_end, pages });
        }
    }
}

pub fn word(image: &WorkingImage<'_, '_>, at: usize) -> Option<u32> {
    let mut bytes = [0u8; 4];
    for (offset, byte) in (0usize..).zip(&mut bytes) {
        *byte = image.byte(at.checked_add(offset)?)?;
    }
    Some(u32::from_le_bytes(bytes))
}
