use std::io::Read;

use gif::{ColorOutput, DecodeOptions, Decoder};

use crate::fingerprint_bits::fingerprint_of;
use crate::pixel_colours::{PixelLayout, grey_row};
use crate::shrinking::{PictureSize, ShrinkingPlan};
use crate::{
    NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, TermShares, allowance_after,
    held_beyond_what_a_size_counts, paid,
};

const SCREEN_BYTES_PER_PIXEL: u64 = 4;
const LINE_BYTES_PER_PIXEL: u64 = 5;
const DECODER_FIXED_BYTES: u64 = 64 * 1024;
const DECODER_METADATA_CEILING: u64 = 200_000_000;
const METADATA_GROWTH: u64 = 2;

struct Frame {
    left: u32,
    top: u32,
    width: u32,
    height: u32,
    interlaced: bool,
}

impl Frame {
    fn pixels(&self) -> u64 {
        u64::from(self.width).saturating_mul(u64::from(self.height))
    }

    fn row_of_screen_row(&self, screen_row: u32) -> Option<u32> {
        let row = screen_row.wrapping_sub(self.top);
        (row < self.height).then_some(row)
    }
}

pub(crate) fn gif_fingerprint<R: Read, E>(
    reader: R,
    object_length: u64,
    memory: Option<u64>,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let decoder_need = object_length
        .saturating_mul(METADATA_GROWTH)
        .min(DECODER_METADATA_CEILING)
        .saturating_add(DECODER_FIXED_BYTES)
        .saturating_add(held_beyond_what_a_size_counts(memory, object_length));
    allowance_after(memory, decoder_need)?;

    let mut options = DecodeOptions::new();
    options.set_color_output(ColorOutput::RGBA);
    let mut decoder = options
        .read_info(reader)
        .map_err(|_| NoFingerprint::Damaged)?;
    let screen = PictureSize {
        width: u32::from(decoder.width()),
        height: u32::from(decoder.height()),
    };
    let screen_bytes = screen.pixels().saturating_mul(SCREEN_BYTES_PER_PIXEL);
    if screen_bytes > REFERENCE_PICTURE_BOUND {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }
    let frame = match decoder.next_frame_info() {
        Ok(Some(frame)) => Frame {
            left: u32::from(frame.left),
            top: u32::from(frame.top),
            width: u32::from(frame.width),
            height: u32::from(frame.height),
            interlaced: frame.interlaced,
        },
        Ok(None) | Err(_) => return Err(NoFingerprint::Damaged),
    };
    let fills_screen_rows = frame.left == 0
        && frame.width == screen.width
        && u64::from(frame.top).saturating_add(u64::from(frame.height)) <= u64::from(screen.height);
    if !fills_screen_rows {
        let frame_bytes = frame.pixels().saturating_mul(SCREEN_BYTES_PER_PIXEL);
        if frame_bytes > REFERENCE_PICTURE_BOUND.saturating_sub(screen_bytes) {
            return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
        }
    }
    if !frame.interlaced && frame.pixels() == 0 {
        return Err(NoFingerprint::Damaged);
    }

    let plan = ShrinkingPlan::new(screen, true);
    let frame_rows_held = if frame.interlaced { frame.pixels() } else { 0 };
    let own_need = plan
        .working_bytes(memory)
        .saturating_add(u64::from(frame.width).saturating_mul(LINE_BYTES_PER_PIXEL))
        .saturating_add(u64::from(screen.width))
        .saturating_add(frame_rows_held)
        .saturating_add(decoder_need);
    allowance_after(memory, own_need)?;
    paid(
        &mut pay,
        PictureWork {
            kernel_evaluations: plan.kernel_evaluations(),
            ..PictureWork::NONE
        },
    )?;
    let mut terms = TermShares::over_rows(plan.weighted_terms(), screen.height);
    let screen_pixels = u64::from(screen.width);

    let frame_width = usize_of(u64::from(frame.width));
    let mut line = vec![0_u8; frame_width.saturating_mul(4)];
    let mut frame_grey = vec![0_u8; frame_width];
    let mut screen_grey = vec![0_u8; usize_of(u64::from(screen.width))];
    let mut shrinking = plan.start();
    if frame.interlaced {
        let held = held_frame(&mut decoder, &mut line, &frame, &mut pay)?;
        for screen_row in 0..screen.height {
            paid(&mut pay, screen_row_work(screen_pixels, terms.next_row()))?;
            let frame_row = frame.row_of_screen_row(screen_row).and_then(|row| {
                let start = usize_of(u64::from(row)).saturating_mul(frame_width);
                held.get(start..start.saturating_add(frame_width))
            });
            compose_screen_row(&frame, frame_row, &mut screen_grey);
            shrinking.take_row(&screen_grey);
        }
        paid(&mut pay, screen_row_work(0, terms.rest()))?;
        return Ok(fingerprint_of(&shrinking.finish()));
    }
    let mut frame_rows_read = 0_u32;
    for screen_row in 0..screen.height {
        paid(&mut pay, screen_row_work(screen_pixels, terms.next_row()))?;
        let frame_row = if frame.row_of_screen_row(screen_row).is_some() {
            paid(&mut pay, frame_row_work(&frame))?;
            fill_line(&mut decoder, &mut line)?;
            frame_rows_read = frame_rows_read.saturating_add(1);
            grey_row(PixelLayout::Rgba8, &line, &mut frame_grey);
            Some(frame_grey.as_slice())
        } else {
            None
        };
        compose_screen_row(&frame, frame_row, &mut screen_grey);
        shrinking.take_row(&screen_grey);
    }
    for _ in frame_rows_read..frame.height {
        paid(&mut pay, frame_row_work(&frame))?;
        fill_line(&mut decoder, &mut line)?;
    }
    paid(&mut pay, screen_row_work(0, terms.rest()))?;
    Ok(fingerprint_of(&shrinking.finish()))
}

fn held_frame<R: Read, E>(
    decoder: &mut Decoder<R>,
    line: &mut [u8],
    frame: &Frame,
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<Vec<u8>, NoFingerprint<E>> {
    let frame_width = usize_of(u64::from(frame.width));
    let mut held = vec![0_u8; usize_of(frame.pixels())];
    for row in interlaced_row_order(frame.height) {
        paid(pay, frame_row_work(frame))?;
        fill_line(decoder, line)?;
        let start = usize_of(u64::from(row)).saturating_mul(frame_width);
        if let Some(target) = held.get_mut(start..start.saturating_add(frame_width)) {
            grey_row(PixelLayout::Rgba8, line, target);
        }
    }
    Ok(held)
}

fn frame_row_work(frame: &Frame) -> PictureWork {
    PictureWork {
        decoded_pixels: u64::from(frame.width),
        rows: 1,
        ..PictureWork::NONE
    }
}

fn screen_row_work(screen_pixels: u64, shrinking_terms: u64) -> PictureWork {
    PictureWork {
        picture_pixels: screen_pixels,
        rows: 1,
        shrinking_terms,
        ..PictureWork::NONE
    }
}

fn fill_line<R: Read, E>(
    decoder: &mut Decoder<R>,
    line: &mut [u8],
) -> Result<(), NoFingerprint<E>> {
    line.fill(0);
    match decoder.fill_buffer(line) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(NoFingerprint::Damaged),
    }
}

fn compose_screen_row(frame: &Frame, frame_row: Option<&[u8]>, screen_grey: &mut [u8]) {
    screen_grey.fill(0);
    let Some(frame_row) = frame_row else {
        return;
    };
    for (column, slot) in (0_u32..).zip(screen_grey.iter_mut()) {
        let frame_column = column.wrapping_sub(frame.left);
        if frame_column < frame.width
            && let Some(value) = frame_row.get(usize_of(u64::from(frame_column)))
        {
            *slot = *value;
        }
    }
}

fn interlaced_row_order(height: u32) -> impl Iterator<Item = u32> {
    [(0_u32, 8_usize), (4, 8), (2, 4), (1, 2)]
        .into_iter()
        .flat_map(move |(first, step)| (first..height).step_by(step))
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}
