use std::io::{BufRead, Read, Seek, SeekFrom};

use png::{BitDepth, ColorType, Decoder, DecodingError, Limits, Transformations};

use crate::fingerprint_bits::fingerprint_of;
use crate::pixel_colours::{PixelLayout, grey_row};
use crate::shrinking::{PictureSize, ShrinkingPlan};
use crate::{
    NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, TermShares, allowance_after, paid,
};

const SIGNATURE_LENGTH: u64 = 8;
const CHUNK_HEAD_LENGTH: u64 = 8;
const CHUNK_TAIL_LENGTH: u64 = 4;
const PROFILE_CHUNK: [u8; 4] = *b"iCCP";
const PICTURE_DATA_CHUNK: [u8; 4] = *b"IDAT";
const LARGEST_INFLATION: u64 = 1032;
const LARGEST_PIXEL_BYTES: u64 = 8;
const HELD_FOR_A_BYTE_CHARGED: u64 = 3;
const RAW_ROWS_HELD: u64 = 18;
const RECORD_OF_A_CHUNK_BYTES: u64 = 512;
const DECODER_FIXED_BYTES: u64 = 768 * 1024;
const PALETTE_ENTRY_BYTES: usize = 3;
const MOST_PALETTE_ENTRIES: usize = 256;

struct PassGeometry {
    column_step: u32,
    first_column: u32,
    row_step: u32,
    first_row: u32,
}

const INTERLACE_PASSES: [PassGeometry; 7] = [
    PassGeometry {
        column_step: 8,
        first_column: 0,
        row_step: 8,
        first_row: 0,
    },
    PassGeometry {
        column_step: 8,
        first_column: 4,
        row_step: 8,
        first_row: 0,
    },
    PassGeometry {
        column_step: 4,
        first_column: 0,
        row_step: 8,
        first_row: 4,
    },
    PassGeometry {
        column_step: 4,
        first_column: 2,
        row_step: 4,
        first_row: 0,
    },
    PassGeometry {
        column_step: 2,
        first_column: 0,
        row_step: 4,
        first_row: 2,
    },
    PassGeometry {
        column_step: 2,
        first_column: 1,
        row_step: 2,
        first_row: 0,
    },
    PassGeometry {
        column_step: 1,
        first_column: 0,
        row_step: 2,
        first_row: 1,
    },
];

impl PassGeometry {
    fn count(length: u32, first: u32, step: u32) -> u32 {
        length.saturating_sub(first).div_ceil(step)
    }
}

pub(crate) fn png_fingerprint<R: BufRead + Seek, E>(
    mut reader: R,
    object_length: u64,
    memory: Option<u64>,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let chunks = ChunksBeforeThePicture::of(&mut reader, object_length);
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| NoFingerprint::Damaged)?;
    let header_need = chunks.held_for_the_header();
    allowance_after(memory, header_need)?;

    let mut decoder = Decoder::new_with_limits(
        reader,
        Limits {
            bytes: usize_of(REFERENCE_PICTURE_BOUND),
        },
    );
    let header = decoder
        .read_header_info()
        .map_err(|error| refusal_within(&error, false))?;
    let size = PictureSize {
        width: header.width,
        height: header.height,
    };
    let interlaced = header.interlaced;
    let row_bytes = u64::try_from(header.raw_row_length()).unwrap_or(u64::MAX);
    if size.pixels().saturating_mul(least_expanded_bytes_per_pixel(
        header.color_type,
        header.bit_depth,
    )) > REFERENCE_PICTURE_BOUND
    {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }
    let plan = ShrinkingPlan::new(size, !interlaced);
    let line_bytes = u64::from(size.width).saturating_mul(LARGEST_PIXEL_BYTES);
    let metadata_decides =
        chunks.charged_at_most(true).saturating_add(line_bytes) > REFERENCE_PICTURE_BOUND;
    decoder.set_ignore_text_chunk(!metadata_decides);
    decoder.set_ignore_iccp_chunk(!metadata_decides);
    let records = if metadata_decides { chunks.count } else { 0 };
    let own_need = header_need
        .saturating_add(plan.working_bytes())
        .saturating_add(line_bytes)
        .saturating_add(u64::from(size.width))
        .saturating_add(row_bytes.saturating_mul(RAW_ROWS_HELD))
        .saturating_add(records.saturating_mul(RECORD_OF_A_CHUNK_BYTES));
    let left = allowance_after(memory, own_need)?;
    let decoder_limit =
        REFERENCE_PICTURE_BOUND.min(left.saturating_sub(1) / HELD_FOR_A_BYTE_CHARGED);
    decoder.set_limits(Limits {
        bytes: usize_of(decoder_limit),
    });
    let charged = decoder_limit.min(chunks.charged_at_most(metadata_decides));
    allowance_after(
        memory,
        own_need.saturating_add(charged.saturating_mul(HELD_FOR_A_BYTE_CHARGED)),
    )?;
    let inflated_bytes = decoder_limit.min(chunks.inflated_profile_bytes());
    paid(
        &mut pay,
        PictureWork {
            kernel_evaluations: plan.kernel_evaluations(),
            inflated_bytes,
            ..PictureWork::NONE
        },
    )?;

    decoder.set_transformations(Transformations::EXPAND);
    let limited = decoder_limit < REFERENCE_PICTURE_BOUND;
    let reader = decoder
        .read_info()
        .map_err(|error| refusal_within(&error, limited))?;
    refuse_a_palette_the_decoder_cannot_expand(reader.info())?;
    let layout = layout_of(reader.output_color_type())?;
    let picture_bytes = size
        .pixels()
        .checked_mul(u64::try_from(layout.bytes_per_pixel()).unwrap_or(u64::MAX))
        .ok_or(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))?;
    if picture_bytes > REFERENCE_PICTURE_BOUND {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }
    let line_bytes = reader
        .output_line_size(size.width)
        .ok_or(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))?;
    let mut rows = RowSource {
        reader,
        line: vec![0_u8; line_bytes],
        grey: vec![0_u8; usize_of(u64::from(size.width))],
        layout,
        limited,
    };
    if interlaced {
        held_fingerprint(&mut rows, size, plan, &mut pay)
    } else {
        streamed_fingerprint(&mut rows, size, plan, &mut pay)
    }
}

struct RowSource<R: BufRead + Seek> {
    reader: png::Reader<R>,
    line: Vec<u8>,
    grey: Vec<u8>,
    layout: PixelLayout,
    limited: bool,
}

impl<R: BufRead + Seek> RowSource<R> {
    fn next_grey<E>(&mut self) -> Result<&[u8], NoFingerprint<E>> {
        read_one_row(&mut self.reader, &mut self.line, self.limited)?;
        grey_row(self.layout, &self.line, &mut self.grey);
        Ok(&self.grey)
    }

    fn finish<E>(&mut self) -> Result<(), NoFingerprint<E>> {
        finish_rows(&mut self.reader, &mut self.line, self.limited)
    }
}

fn streamed_fingerprint<R: BufRead + Seek, E>(
    rows: &mut RowSource<R>,
    size: PictureSize,
    plan: ShrinkingPlan,
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let mut terms = TermShares::over_rows(plan.weighted_terms(), size.height);
    let mut shrinking = plan.start();
    for _ in 0..size.height {
        paid(
            pay,
            PictureWork {
                decoded_pixels: u64::from(size.width),
                picture_pixels: u64::from(size.width),
                rows: 2,
                shrinking_terms: terms.next_row(),
                ..PictureWork::NONE
            },
        )?;
        shrinking.take_row(rows.next_grey()?);
    }
    rows.finish()?;
    paid(
        pay,
        PictureWork {
            shrinking_terms: terms.rest(),
            ..PictureWork::NONE
        },
    )?;
    Ok(fingerprint_of(&shrinking.finish()))
}

fn held_fingerprint<R: BufRead + Seek, E>(
    rows: &mut RowSource<R>,
    size: PictureSize,
    plan: ShrinkingPlan,
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let width = usize_of(u64::from(size.width));
    let mut plane = vec![0_u8; usize_of(size.pixels())];
    for pass in &INTERLACE_PASSES {
        let samples = PassGeometry::count(size.width, pass.first_column, pass.column_step);
        let lines = PassGeometry::count(size.height, pass.first_row, pass.row_step);
        if samples == 0 || lines == 0 {
            continue;
        }
        for pass_line in 0..lines {
            paid(
                pay,
                PictureWork {
                    decoded_pixels: u64::from(samples),
                    rows: 1,
                    ..PictureWork::NONE
                },
            )?;
            let grey = rows.next_grey()?;
            let row = pass_line
                .saturating_mul(pass.row_step)
                .saturating_add(pass.first_row);
            place_pass_row(&mut plane, width, row, pass, grey, samples);
        }
    }
    rows.finish()?;
    paid(
        pay,
        PictureWork {
            picture_pixels: size.pixels(),
            rows: u64::from(size.height),
            shrinking_terms: plan.weighted_terms(),
            ..PictureWork::NONE
        },
    )?;
    Ok(fingerprint_of(&plan.shrink_held_picture(plane)))
}

fn read_one_row<R: BufRead + Seek, E>(
    reader: &mut png::Reader<R>,
    line: &mut [u8],
    limited: bool,
) -> Result<(), NoFingerprint<E>> {
    match reader.read_row(line) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(NoFingerprint::Damaged),
        Err(error) => Err(refusal_within(&error, limited)),
    }
}

fn finish_rows<R: BufRead + Seek, E>(
    reader: &mut png::Reader<R>,
    line: &mut [u8],
    limited: bool,
) -> Result<(), NoFingerprint<E>> {
    match reader.read_row(line) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(NoFingerprint::Damaged),
        Err(error) => Err(refusal_within(&error, limited)),
    }
}

fn place_pass_row(
    plane: &mut [u8],
    width: usize,
    row: u32,
    pass: &PassGeometry,
    grey: &[u8],
    samples: u32,
) {
    let start = usize_of(u64::from(row)).saturating_mul(width);
    let Some(target) = plane.get_mut(start..start.saturating_add(width)) else {
        return;
    };
    let columns = target
        .iter_mut()
        .skip(usize_of(u64::from(pass.first_column)))
        .step_by(usize_of(u64::from(pass.column_step)));
    for (slot, value) in columns.zip(grey).take(usize_of(u64::from(samples))) {
        *slot = *value;
    }
}

#[derive(Default)]
struct ChunksBeforeThePicture {
    header_bytes: u64,
    largest_bytes: u64,
    bytes: u64,
    profile_bytes: u64,
    count: u64,
}

impl ChunksBeforeThePicture {
    fn of<R: Read + Seek>(reader: &mut R, object_length: u64) -> Self {
        let mut chunks = Self::default();
        let mut position = SIGNATURE_LENGTH;
        loop {
            if reader.seek(SeekFrom::Start(position)).is_err() {
                return chunks;
            }
            let mut head = [0_u8; 8];
            if reader.read_exact(&mut head).is_err() {
                return chunks;
            }
            let [l0, l1, l2, l3, kind @ ..] = head;
            let length = u64::from(u32::from_be_bytes([l0, l1, l2, l3]));
            let present = length.min(object_length.saturating_sub(position));
            if kind == PICTURE_DATA_CHUNK {
                return chunks;
            }
            if kind == PROFILE_CHUNK {
                chunks.profile_bytes = chunks.profile_bytes.saturating_add(length);
            }
            if position == SIGNATURE_LENGTH {
                chunks.header_bytes = present;
            }
            chunks.count = chunks.count.saturating_add(1);
            chunks.largest_bytes = chunks.largest_bytes.max(present);
            chunks.bytes = chunks.bytes.saturating_add(present);
            position = position
                .saturating_add(CHUNK_HEAD_LENGTH)
                .saturating_add(length)
                .saturating_add(CHUNK_TAIL_LENGTH);
        }
    }

    fn held_for_the_header(&self) -> u64 {
        self.header_bytes
            .min(REFERENCE_PICTURE_BOUND)
            .next_power_of_two()
            .saturating_mul(HELD_FOR_A_BYTE_CHARGED)
            .saturating_add(DECODER_FIXED_BYTES)
    }

    fn inflated_profile_bytes(&self) -> u64 {
        self.profile_bytes.saturating_mul(LARGEST_INFLATION)
    }

    fn charged_at_most(&self, profile_is_kept: bool) -> u64 {
        let inflated = if profile_is_kept {
            self.inflated_profile_bytes()
        } else {
            0
        };
        self.largest_bytes
            .next_power_of_two()
            .saturating_add(self.bytes)
            .saturating_add(inflated)
    }
}

fn refuse_a_palette_the_decoder_cannot_expand<E>(
    info: &png::Info<'_>,
) -> Result<(), NoFingerprint<E>> {
    let cannot_expand = info.palette.as_deref().is_some_and(|palette| {
        palette.len() % PALETTE_ENTRY_BYTES != 0
            || palette.len() / PALETTE_ENTRY_BYTES > MOST_PALETTE_ENTRIES
    });
    if info.color_type == ColorType::Indexed && cannot_expand {
        Err(NoFingerprint::Damaged)
    } else {
        Ok(())
    }
}

fn least_expanded_bytes_per_pixel(colour: ColorType, depth: BitDepth) -> u64 {
    let samples = match colour {
        ColorType::Grayscale => 1_u64,
        ColorType::GrayscaleAlpha => 2,
        ColorType::Rgb | ColorType::Indexed => 3,
        ColorType::Rgba => 4,
    };
    let sample_bytes = match depth {
        BitDepth::Sixteen if colour != ColorType::Indexed => 2,
        BitDepth::One | BitDepth::Two | BitDepth::Four | BitDepth::Eight | BitDepth::Sixteen => 1,
    };
    samples.saturating_mul(sample_bytes)
}

fn layout_of<E>((colour, depth): (ColorType, BitDepth)) -> Result<PixelLayout, NoFingerprint<E>> {
    match (colour, depth) {
        (ColorType::Grayscale, BitDepth::Eight) => Ok(PixelLayout::Grey8),
        (ColorType::Grayscale, BitDepth::Sixteen) => Ok(PixelLayout::Grey16),
        (ColorType::GrayscaleAlpha, BitDepth::Eight) => Ok(PixelLayout::GreyAlpha8),
        (ColorType::GrayscaleAlpha, BitDepth::Sixteen) => Ok(PixelLayout::GreyAlpha16),
        (ColorType::Rgb, BitDepth::Eight) => Ok(PixelLayout::Rgb8),
        (ColorType::Rgb, BitDepth::Sixteen) => Ok(PixelLayout::Rgb16),
        (ColorType::Rgba, BitDepth::Eight) => Ok(PixelLayout::Rgba8),
        (ColorType::Rgba, BitDepth::Sixteen) => Ok(PixelLayout::Rgba16),
        (
            ColorType::Grayscale
            | ColorType::GrayscaleAlpha
            | ColorType::Rgb
            | ColorType::Rgba
            | ColorType::Indexed,
            BitDepth::One | BitDepth::Two | BitDepth::Four | BitDepth::Eight | BitDepth::Sixteen,
        ) => Err(NoFingerprint::Refused(Refusal::VariantNotRead)),
    }
}

fn refusal_within<E>(error: &DecodingError, limited: bool) -> NoFingerprint<E> {
    match error {
        DecodingError::LimitsExceeded if limited => NoFingerprint::Refused(Refusal::MemoryLimit),
        DecodingError::LimitsExceeded => NoFingerprint::Refused(Refusal::BeyondTheReferenceBound),
        DecodingError::IoError(_) | DecodingError::Format(_) | DecodingError::Parameter(_) => {
            NoFingerprint::Damaged
        }
    }
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}
