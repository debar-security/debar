use std::io::Read;

use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;
use zune_jpeg::errors::DecodeErrors;

use crate::fingerprint_bits::fingerprint_of;
use crate::pixel_colours::{PixelLayout, grey_in_place};
use crate::shrinking::{PictureSize, ShrinkingPlan};
use crate::{NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, allowance_after, paid};

const MOST_COMPONENTS: u64 = 4;
const BLOCK_SIDE: u64 = 8;
const LARGEST_PADDING: u64 = 31;
const COEFFICIENT_BYTES: u64 = 2;
const ROW_BUFFER_BYTES_PER_PADDED_COLUMN: u64 = 256;
const HELD_COPIES_OF_THE_OBJECT: u64 = 3;
const DECODER_FIXED_BYTES: u64 = 256 * 1024;
const SCAN_MARK: [u8; 2] = [0xff, 0xda];
const FINISHING_PASSES: u64 = 1;
const MOST_SCANS_DECODED: u64 = 101;
const MOST_BLOCK_ROWS_IN_A_UNIT: u64 = 4;
const PRECISION_READ: u8 = 8;
const SEGMENT_HEAD_LENGTH: usize = 4;

pub(crate) fn jpeg_fingerprint<R: Read, E>(
    mut reader: R,
    object_length: u64,
    memory: Option<u64>,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let held_object = object_length.saturating_mul(HELD_COPIES_OF_THE_OBJECT);
    allowance_after(memory, held_object.saturating_add(DECODER_FIXED_BYTES))?;
    let mut object = Vec::new();
    reader
        .read_to_end(&mut object)
        .map_err(|_| NoFingerprint::Damaged)?;

    let header = Header::read(&object)?;
    let picture_bytes = header
        .size
        .pixels()
        .checked_mul(header.layout_bytes())
        .ok_or(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))?;
    if picture_bytes > REFERENCE_PICTURE_BOUND {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }

    let plan = ShrinkingPlan::new(header.size, false);
    let need = header
        .decoder_bytes()
        .saturating_add(picture_bytes)
        .saturating_add(held_object)
        .saturating_add(plan.working_bytes())
        .saturating_add(DECODER_FIXED_BYTES);
    allowance_after(memory, need)?;
    paid(&mut pay, header.work(&object, &plan))?;

    let mut picture = vec![0_u8; usize_of(picture_bytes)];
    let options = decoder_options().jpeg_set_out_colorspace(header.output);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(object.as_slice()), options);
    decoder
        .decode_into(&mut picture)
        .map_err(|error| refusal_of(&error, &object))?;
    drop(decoder);
    drop(object);
    let plane = grey_in_place(header.layout, picture);
    Ok(fingerprint_of(&plan.shrink_held_picture(plane)))
}

struct Header {
    size: PictureSize,
    components: u64,
    output: ColorSpace,
    layout: PixelLayout,
}

impl Header {
    fn read<E>(object: &[u8]) -> Result<Self, NoFingerprint<E>> {
        let mut decoder = JpegDecoder::new_with_options(ZCursor::new(object), decoder_options());
        decoder
            .decode_headers()
            .map_err(|error| refusal_of(&error, object))?;
        let (Some((width, height)), Some(input), Some(info)) = (
            decoder.dimensions(),
            decoder.input_colorspace(),
            decoder.info(),
        ) else {
            return Err(NoFingerprint::Damaged);
        };
        let (output, layout) = output_for(input);
        Ok(Self {
            size: PictureSize {
                width: u32::try_from(width).unwrap_or(u32::MAX),
                height: u32::try_from(height).unwrap_or(u32::MAX),
            },
            components: u64::from(info.components).min(MOST_COMPONENTS),
            output,
            layout,
        })
    }

    fn layout_bytes(&self) -> u64 {
        u64::try_from(self.layout.bytes_per_pixel()).unwrap_or(u64::MAX)
    }

    fn padded_columns(&self) -> u64 {
        u64::from(self.size.width).saturating_add(LARGEST_PADDING)
    }

    fn padded_rows(&self) -> u64 {
        u64::from(self.size.height).saturating_add(LARGEST_PADDING)
    }

    fn decoder_bytes(&self) -> u64 {
        let coefficients = self
            .padded_columns()
            .saturating_mul(self.padded_rows())
            .saturating_mul(COEFFICIENT_BYTES);
        let rows = self
            .padded_columns()
            .saturating_mul(ROW_BUFFER_BYTES_PER_PADDED_COLUMN);
        self.components
            .saturating_mul(coefficients.saturating_add(rows))
    }

    fn blocks_across(&self) -> u64 {
        self.components
            .saturating_mul(self.padded_columns().div_ceil(BLOCK_SIDE))
    }

    fn blocks(&self) -> u64 {
        self.blocks_across()
            .saturating_mul(self.padded_rows().div_ceil(BLOCK_SIDE))
    }

    fn blocks_scanned(&self, scan_marks: u64) -> u64 {
        let whole_passes = scan_marks
            .min(MOST_SCANS_DECODED)
            .saturating_add(FINISHING_PASSES);
        let unit_rows = self
            .blocks_across()
            .saturating_mul(MOST_BLOCK_ROWS_IN_A_UNIT)
            .saturating_mul(scan_marks);
        self.blocks()
            .saturating_mul(whole_passes)
            .saturating_add(unit_rows)
    }

    fn work(&self, object: &[u8], plan: &ShrinkingPlan) -> PictureWork {
        PictureWork {
            decoded_pixels: self.size.pixels(),
            picture_pixels: self.size.pixels(),
            rows: u64::from(self.size.height),
            shrinking_terms: plan.weighted_terms(),
            kernel_evaluations: plan.kernel_evaluations(),
            blocks_scanned: self.blocks_scanned(scan_marks(object)),
            ..PictureWork::NONE
        }
    }
}

fn decoder_options() -> DecoderOptions {
    DecoderOptions::default()
        .set_strict_mode(false)
        .set_max_width(usize::MAX)
        .set_max_height(usize::MAX)
}

fn output_for(input: ColorSpace) -> (ColorSpace, PixelLayout) {
    match input {
        ColorSpace::Luma => (ColorSpace::Luma, PixelLayout::Grey8),
        ColorSpace::LumaA => (ColorSpace::LumaA, PixelLayout::GreyAlpha8),
        ColorSpace::RGBA => (ColorSpace::RGBA, PixelLayout::Rgba8),
        _ => (ColorSpace::RGB, PixelLayout::Rgb8),
    }
}

fn scan_marks(object: &[u8]) -> u64 {
    let count = object
        .windows(SCAN_MARK.len())
        .filter(|pair| *pair == SCAN_MARK)
        .count();
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn refusal_of<E>(error: &DecodeErrors, object: &[u8]) -> NoFingerprint<E> {
    match error {
        DecodeErrors::Unsupported(_) => NoFingerprint::Refused(Refusal::VariantNotRead),
        _ if first_frame_is_a_variant_not_read(object) => {
            NoFingerprint::Refused(Refusal::VariantNotRead)
        }
        _ => NoFingerprint::Damaged,
    }
}

fn first_frame_is_a_variant_not_read(object: &[u8]) -> bool {
    let mut position = 2_usize;
    while let Some([0xff, marker, high, low, precision, ..]) = object
        .get(position..)
        .and_then(|rest| rest.get(..SEGMENT_HEAD_LENGTH.saturating_add(1)))
    {
        match FrameMarker::of(*marker) {
            FrameMarker::Read => return *precision != PRECISION_READ,
            FrameMarker::NotRead => return true,
            FrameMarker::EndOfHeaders => return false,
            FrameMarker::Other => {}
        }
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        position = position.saturating_add(2).saturating_add(length);
    }
    false
}

#[derive(Clone, Copy)]
enum FrameMarker {
    Read,
    NotRead,
    EndOfHeaders,
    Other,
}

impl FrameMarker {
    const fn of(marker: u8) -> Self {
        match marker {
            0xc0..=0xc2 => Self::Read,
            0xc3 | 0xc5..=0xc7 | 0xc9..=0xcc | 0xcd..=0xcf => Self::NotRead,
            0xd9 | 0xda => Self::EndOfHeaders,
            _ => Self::Other,
        }
    }
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}
