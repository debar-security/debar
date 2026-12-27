use std::io::Read;

use crate::fingerprint_bits::fingerprint_of;
use crate::gif_frames::{DECODER_BYTES, FirstFrame, Frame, GreyRows, UnreadableGif, first_frame};
use crate::shrinking::ShrinkingPlan;
use crate::{
    NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, TermShares, allowance_after, paid,
};

const SCREEN_BYTES_PER_PIXEL: u64 = 4;

pub(crate) fn gif_fingerprint<R: Read, E>(
    reader: R,
    memory: Option<u64>,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    allowance_after(memory, DECODER_BYTES)?;
    let FirstFrame {
        screen,
        frame,
        mut rows,
    } = first_frame(reader).map_err(|_| NoFingerprint::Damaged)?;
    let screen_bytes = screen.pixels().saturating_mul(SCREEN_BYTES_PER_PIXEL);
    if screen_bytes > REFERENCE_PICTURE_BOUND {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }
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
        .working_bytes()
        .saturating_add(u64::from(frame.width))
        .saturating_add(u64::from(screen.width))
        .saturating_add(frame_rows_held)
        .saturating_add(rows.bytes_beside_the_decoder())
        .saturating_add(DECODER_BYTES);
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
    let mut frame_grey = vec![0_u8; frame_width];
    let mut screen_grey = vec![0_u8; usize_of(u64::from(screen.width))];
    let mut shrinking = plan.start();
    if frame.interlaced {
        let held = held_frame(&mut rows, &frame, &mut pay)?;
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
            next_row(&mut rows, &mut frame_grey, &mut pay)?;
            frame_rows_read = frame_rows_read.saturating_add(1);
            Some(frame_grey.as_slice())
        } else {
            None
        };
        compose_screen_row(&frame, frame_row, &mut screen_grey);
        shrinking.take_row(&screen_grey);
    }
    for _ in frame_rows_read..frame.height {
        paid(&mut pay, frame_row_work(&frame))?;
        next_row(&mut rows, &mut frame_grey, &mut pay)?;
    }
    paid(&mut pay, screen_row_work(0, terms.rest()))?;
    Ok(fingerprint_of(&shrinking.finish()))
}

fn held_frame<R: Read, E>(
    rows: &mut GreyRows<R>,
    frame: &Frame,
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<Vec<u8>, NoFingerprint<E>> {
    let frame_width = usize_of(u64::from(frame.width));
    let mut held = vec![0_u8; usize_of(frame.pixels())];
    for row in interlaced_row_order(frame.height) {
        paid(pay, frame_row_work(frame))?;
        let start = usize_of(u64::from(row)).saturating_mul(frame_width);
        if let Some(target) = held.get_mut(start..start.saturating_add(frame_width)) {
            next_row(rows, target, pay)?;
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

fn next_row<R: Read, E>(
    rows: &mut GreyRows<R>,
    grey: &mut [u8],
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<(), NoFingerprint<E>> {
    let Err(why) = rows.next_row(grey) else {
        return Ok(());
    };
    if let UnreadableGif::Refused {
        pixels_perhaps_decoded,
    } = why
    {
        paid(
            pay,
            PictureWork {
                picture_pixels: pixels_perhaps_decoded,
                ..PictureWork::NONE
            },
        )?;
    }
    Err(NoFingerprint::Damaged)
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
