use std::collections::VecDeque;
use std::f32::consts::PI;
use std::ops::Range;

use crate::cosine_transform::SIDE;
use crate::fingerprint_bits::ShrunkenPicture;
use crate::float_conversions::{saturated_byte, saturated_whole, single_of_count};
use crate::held_beyond_what_a_size_counts;
use crate::kernel_sine::kernel_sine;

const SHRUNKEN_SIDE: u32 = 32;
const KERNEL_REACH: f32 = 3.0;
const BYTES_PER_SUM: u64 = 4;
const SHRUNKEN_PIXELS: u64 = 1024;
const ROWS_ADDED_AT_ONCE: usize = 4;
const COLUMNS_ADDED_AT_ONCE: usize = 512;
const ROWS_WAITING: u64 = 4;
const ROWS_OPENED_TOGETHER: u32 = 4;
const LIST_OF_OPEN_ROWS_BYTES: u64 = 8 * 1024;
const _: () = assert!(ROWS_ADDED_AT_ONCE == 4 && ROWS_WAITING == 4 && ROWS_OPENED_TOGETHER == 4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PictureSize {
    pub(crate) width: u32,
    pub(crate) height: u32,
}

impl PictureSize {
    pub(crate) fn pixels(self) -> u64 {
        u64::from(self.width).saturating_mul(u64::from(self.height))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Empty,
    Copied,
    Streamed,
    Held,
}

#[derive(Clone, Copy)]
struct Axis {
    length: u32,
    ratio: f32,
    stretch: f32,
}

#[derive(Clone, Copy)]
struct Span {
    first: u32,
    end: u32,
    centre: f32,
}

const NO_SPAN: Span = Span {
    first: 0,
    end: 0,
    centre: 0.0,
};

impl Span {
    fn length(self) -> u64 {
        u64::from(self.end.saturating_sub(self.first))
    }
}

impl Axis {
    fn new(length: u32) -> Self {
        let ratio = single_of_count(length) / single_of_count(SHRUNKEN_SIDE);
        let stretch = if ratio < 1.0 { 1.0 } else { ratio };
        Self {
            length,
            ratio,
            stretch,
        }
    }

    fn spans(self) -> [Span; SIDE] {
        let reach = KERNEL_REACH * self.stretch;
        let last = i64::from(self.length).saturating_sub(1);
        let mut spans = [NO_SPAN; SIDE];
        for (output, span) in (0..SHRUNKEN_SIDE).zip(spans.iter_mut()) {
            let centre = (single_of_count(output) + 0.5) * self.ratio;
            let first = saturated_whole((centre - reach).floor()).clamp(0, last);
            let end = saturated_whole((centre + reach).ceil())
                .clamp(first.saturating_add(1), i64::from(self.length));
            *span = Span {
                first: u32::try_from(first).unwrap_or(0),
                end: u32::try_from(end).unwrap_or(0),
                centre: centre - 0.5,
            };
        }
        spans
    }

    fn weights(self, span: Span) -> Vec<f32> {
        let mut weights: Vec<f32> = (span.first..span.end)
            .map(|position| lanczos3((single_of_count(position) - span.centre) / self.stretch))
            .collect();
        let mut total = 0.0_f32;
        for weight in &weights {
            total += weight;
        }
        for weight in &mut weights {
            *weight /= total;
        }
        weights
    }
}

fn lanczos3(distance: f32) -> f32 {
    if distance.abs() < KERNEL_REACH {
        sinc(distance) * sinc(distance / KERNEL_REACH)
    } else {
        0.0
    }
}

fn sinc(distance: f32) -> f32 {
    let angle = distance * PI;
    if distance == 0.0 {
        1.0
    } else {
        kernel_sine(angle) / angle
    }
}

fn total_length(spans: &[Span; SIDE]) -> u64 {
    spans
        .iter()
        .map(|span| span.length())
        .fold(0, u64::saturating_add)
}

fn most_open_at_once(spans: &[Span; SIDE], rows_opened_together: u32) -> (u64, u64) {
    let mut most_rows = 0_u64;
    let mut most_weights = 0_u64;
    for (opening, span) in spans.iter().enumerate() {
        let into_the_rows = span.first.checked_rem(rows_opened_together).unwrap_or(0);
        let opened_from = span.first.saturating_sub(into_the_rows);
        let open = spans
            .iter()
            .take(opening.saturating_add(1))
            .filter(|earlier| earlier.end > opened_from);
        let rows = u64::try_from(open.clone().count()).unwrap_or(u64::MAX);
        let weights = open
            .map(|earlier| earlier.length())
            .fold(0, u64::saturating_add);
        most_rows = most_rows.max(rows);
        most_weights = most_weights.max(weights);
    }
    (most_rows, most_weights)
}

fn weighted_sum(first: u32, weights: &[f32], samples: impl Iterator<Item = f32>) -> f32 {
    let mut total = 0.0_f32;
    for (sample, weight) in samples
        .skip(usize::try_from(first).unwrap_or(usize::MAX))
        .zip(weights)
    {
        total += sample * weight;
    }
    total
}

fn add_weighted_rows(
    sums: &mut [f32],
    levels: &[[f32; COLUMNS_ADDED_AT_ONCE]; ROWS_ADDED_AT_ONCE],
    weights: &[f32],
    first_weighted: u32,
    rows: Range<u32>,
) {
    let mut every_row = [None; ROWS_ADDED_AT_ONCE];
    for (slot, row) in every_row.iter_mut().zip(rows) {
        *slot = row
            .checked_sub(first_weighted)
            .and_then(|place| weights.get(usize::try_from(place).ok()?))
            .copied();
    }
    let [first, second, third, fourth] = levels;
    if let [Some(one), Some(two), Some(three), Some(four)] = every_row {
        for ((((sum, first), second), third), fourth) in sums
            .iter_mut()
            .zip(first)
            .zip(second)
            .zip(third)
            .zip(fourth)
        {
            *sum = *sum + first * one + second * two + third * three + fourth * four;
        }
        return;
    }
    for (levels, weight) in levels.iter().zip(every_row) {
        if let Some(weight) = weight {
            for (sum, level) in sums.iter_mut().zip(levels) {
                *sum += level * weight;
            }
        }
    }
}

pub(crate) struct ShrinkingPlan {
    size: PictureSize,
    path: Path,
    downward: Axis,
    across: Axis,
    downward_spans: [Span; SIDE],
    across_spans: [Span; SIDE],
}

impl ShrinkingPlan {
    pub(crate) fn new(size: PictureSize, rows_arrive_in_order: bool) -> Self {
        let path = if size.width == 0 || size.height == 0 {
            Path::Empty
        } else if size.width == SHRUNKEN_SIDE && size.height == SHRUNKEN_SIDE {
            Path::Copied
        } else if rows_arrive_in_order && size.height >= SHRUNKEN_SIDE {
            Path::Streamed
        } else {
            Path::Held
        };
        let downward = Axis::new(size.height);
        let across = Axis::new(size.width);
        let resampled = matches!(path, Path::Streamed | Path::Held);
        let downward_spans = if resampled {
            downward.spans()
        } else {
            [NO_SPAN; SIDE]
        };
        let across_spans = if resampled {
            across.spans()
        } else {
            [NO_SPAN; SIDE]
        };
        Self {
            size,
            path,
            downward,
            across,
            downward_spans,
            across_spans,
        }
    }

    pub(crate) fn working_bytes(&self, memory: Option<u64>) -> u64 {
        let counted = self.working_bytes_opening(1);
        let held = self
            .working_bytes_opening(ROWS_OPENED_TOGETHER)
            .saturating_add(LIST_OF_OPEN_ROWS_BYTES);
        counted.saturating_add(held_beyond_what_a_size_counts(
            memory,
            held.saturating_sub(counted),
        ))
    }

    fn working_bytes_opening(&self, rows_opened_together: u32) -> u64 {
        let width = u64::from(self.size.width);
        let across_weights = total_length(&self.across_spans).saturating_mul(BYTES_PER_SUM);
        match self.path {
            Path::Empty => 0,
            Path::Copied => SHRUNKEN_PIXELS,
            Path::Streamed => {
                let (rows, weights) = most_open_at_once(&self.downward_spans, rows_opened_together);
                rows.saturating_mul(width)
                    .saturating_mul(BYTES_PER_SUM)
                    .saturating_add(ROWS_WAITING.saturating_mul(width))
                    .saturating_add(weights.saturating_mul(BYTES_PER_SUM))
                    .saturating_add(across_weights)
            }
            Path::Held => {
                let longest = self
                    .downward_spans
                    .iter()
                    .map(|span| span.length())
                    .max()
                    .unwrap_or(0);
                self.size
                    .pixels()
                    .saturating_add(width.saturating_mul(BYTES_PER_SUM))
                    .saturating_add(longest.saturating_mul(BYTES_PER_SUM))
                    .saturating_add(across_weights)
            }
        }
    }

    pub(crate) fn weighted_terms(&self) -> u64 {
        total_length(&self.downward_spans)
            .saturating_mul(u64::from(self.size.width))
            .saturating_add(
                total_length(&self.across_spans).saturating_mul(u64::from(SHRUNKEN_SIDE)),
            )
    }

    pub(crate) fn kernel_evaluations(&self) -> u64 {
        total_length(&self.downward_spans).saturating_add(total_length(&self.across_spans))
    }

    pub(crate) fn start(self) -> Shrinking {
        let held = match self.path {
            Path::Held => Vec::with_capacity(usize::try_from(self.size.pixels()).unwrap_or(0)),
            Path::Empty | Path::Copied | Path::Streamed => Vec::new(),
        };
        self.start_holding(held)
    }

    pub(crate) fn shrink_held_picture(self, grey_picture: Vec<u8>) -> ShrunkenPicture {
        if self.path == Path::Held {
            return self.start_holding(grey_picture).finish();
        }
        let width = usize::try_from(self.size.width)
            .unwrap_or(usize::MAX)
            .max(1);
        let mut shrinking = self.start();
        for row in grey_picture.chunks_exact(width) {
            shrinking.take_row(row);
        }
        shrinking.finish()
    }

    fn start_holding(self, held: Vec<u8>) -> Shrinking {
        let across_weights = self.across_spans.map(|span| self.across.weights(span));
        Shrinking {
            plan: self,
            across_weights,
            next_row: 0,
            waiting: Vec::new(),
            open: VecDeque::new(),
            next_output: 0,
            held,
            shrunken: [[0; SIDE]; SIDE],
        }
    }
}

struct OpenRow {
    weights: Vec<f32>,
    sums: Vec<f32>,
}

pub(crate) struct Shrinking {
    plan: ShrinkingPlan,
    across_weights: [Vec<f32>; SIDE],
    next_row: u32,
    waiting: Vec<u8>,
    open: VecDeque<OpenRow>,
    next_output: usize,
    held: Vec<u8>,
    shrunken: ShrunkenPicture,
}

impl Shrinking {
    pub(crate) fn take_row(&mut self, grey: &[u8]) {
        let row = self.next_row;
        self.next_row = self.next_row.saturating_add(1);
        match self.plan.path {
            Path::Empty => {}
            Path::Copied => {
                if let Some(target) = self
                    .shrunken
                    .get_mut(usize::try_from(row).unwrap_or(usize::MAX))
                {
                    for (value, grey) in target.iter_mut().zip(grey) {
                        *value = *grey;
                    }
                }
            }
            Path::Held => self.held.extend_from_slice(grey),
            Path::Streamed => self.add_streamed_row(grey),
        }
    }

    fn width(&self) -> usize {
        usize::try_from(self.plan.size.width).unwrap_or(usize::MAX)
    }

    fn add_streamed_row(&mut self, grey: &[u8]) {
        let width = self.width();
        if self.waiting.capacity() == 0 {
            self.waiting
                .reserve_exact(width.saturating_mul(ROWS_ADDED_AT_ONCE));
        }
        self.waiting.extend(grey.iter().take(width));
        if self.waiting.len() >= width.saturating_mul(ROWS_ADDED_AT_ONCE) {
            self.add_the_rows_waiting();
        }
    }

    fn add_the_rows_waiting(&mut self) {
        let width = self.width();
        let count = u32::try_from(self.waiting.len().checked_div(width).unwrap_or(0)).unwrap_or(0);
        let rows = self.next_row.saturating_sub(count)..self.next_row;
        let opened = self.next_output.saturating_add(self.open.len());
        for span in self.plan.downward_spans.iter().skip(opened) {
            if span.first >= rows.end {
                break;
            }
            self.open.push_back(OpenRow {
                weights: self.plan.downward.weights(*span),
                sums: vec![0.0; width],
            });
        }
        let mut levels = [[0.0_f32; COLUMNS_ADDED_AT_ONCE]; ROWS_ADDED_AT_ONCE];
        for start in (0..width).step_by(COLUMNS_ADDED_AT_ONCE) {
            let end = start.saturating_add(COLUMNS_ADDED_AT_ONCE).min(width);
            for (levels, row) in levels.iter_mut().zip(self.waiting.chunks_exact(width)) {
                for (level, grey) in levels
                    .iter_mut()
                    .zip(row.get(start..end).unwrap_or_default())
                {
                    *level = f32::from(*grey);
                }
            }
            for (span, open) in self
                .plan
                .downward_spans
                .iter()
                .skip(self.next_output)
                .zip(self.open.iter_mut())
            {
                add_weighted_rows(
                    open.sums.get_mut(start..end).unwrap_or_default(),
                    &levels,
                    &open.weights,
                    span.first,
                    rows.clone(),
                );
            }
        }
        self.waiting.clear();
        while let Some(span) = self.plan.downward_spans.get(self.next_output) {
            if span.end > rows.end {
                break;
            }
            let Some(finished) = self.open.pop_front() else {
                break;
            };
            self.finish_output_row(&finished.sums);
        }
    }

    fn finish_output_row(&mut self, sums: &[f32]) {
        if let Some(target) = self.shrunken.get_mut(self.next_output) {
            for ((value, span), weights) in target
                .iter_mut()
                .zip(&self.plan.across_spans)
                .zip(&self.across_weights)
            {
                let total = weighted_sum(span.first, weights, sums.iter().copied());
                *value = saturated_byte(total.clamp(0.0, 255.0).round());
            }
        }
        self.next_output = self.next_output.saturating_add(1);
    }

    pub(crate) fn finish(mut self) -> ShrunkenPicture {
        if !self.waiting.is_empty() {
            self.add_the_rows_waiting();
        }
        if self.plan.path == Path::Held {
            let width = usize::try_from(self.plan.size.width).unwrap_or(usize::MAX);
            let held = std::mem::take(&mut self.held);
            for span in self.plan.downward_spans {
                let weights = self.plan.downward.weights(span);
                let mut sums = vec![0.0_f32; width];
                let rows = held
                    .chunks_exact(width.max(1))
                    .skip(usize::try_from(span.first).unwrap_or(usize::MAX));
                for (row, weight) in rows.zip(&weights) {
                    for (sum, value) in sums.iter_mut().zip(row) {
                        *sum += f32::from(*value) * weight;
                    }
                }
                self.finish_output_row(&sums);
            }
        }
        self.shrunken
    }
}

#[cfg(test)]
mod held_pictures {
    use super::{PictureSize, ShrinkingPlan};

    #[test]
    fn a_held_picture_is_shrunk_in_the_plane_it_arrives_in_without_reserving_another() {
        let size = PictureSize {
            width: 300,
            height: 200,
        };
        let plane = vec![7_u8; 300 * 200];
        let plane_address = plane.as_ptr();
        let shrinking = ShrinkingPlan::new(size, false).start_holding(plane);
        assert_eq!(shrinking.held.as_ptr(), plane_address);
        assert_eq!(shrinking.held.capacity(), 300 * 200);
    }
}
