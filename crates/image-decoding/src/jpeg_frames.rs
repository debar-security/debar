use std::ops::Range;

use crate::jpeg_entropy::{BLOCK_SAMPLES, BitReader, Block, BlockTables, CoefficientsRead};
use crate::jpeg_inverse_transform::{BLOCK_SIDE, samples_of};
use crate::jpeg_segments::{
    ByteCursor, Corrupt, DecoderState, InputColours, MOST_COMPONENTS, Marker,
    only_scans_and_their_tables_follow,
};
use crate::luma_as_grey::{
    ColourOffsets, Extremes, grey_of_coloured_luma, luma_is_the_grey_within,
};
use crate::pixel_colours::{PixelLayout, grey_row};
use crate::shrinking::PictureSize;

mod progressive_scans;
mod sample_plane;

use progressive_scans::KeptBlocks;
use sample_plane::SamplePlane;

const DAMAGED_ROW_LEVEL: u8 = 128;
const UNWRITTEN_ROW_LEVEL: u8 = 0;
const LARGEST_LEVEL: i32 = 255;
const NEAR_WEIGHT: u16 = 3;
const BLEND_ROUNDING: u16 = 2;
const BLEND_SHIFT: u32 = 2;
const BLINN_ROUNDING: i32 = 128;
const BLINN_SHIFT: u32 = 8;
const RGB_BYTES: usize = 3;
const CHROMA_AND_LUMA: usize = 3;
const UNIT_COLUMN_BYTES: usize = 2 * size_of::<Extremes>() + 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Upsampling {
    None,
    Horizontal,
    Vertical,
    Both,
}

impl Upsampling {
    const fn of(horizontal: usize, vertical: usize) -> Option<Self> {
        match (horizontal, vertical) {
            (1, 1) => Some(Self::None),
            (2, 1) => Some(Self::Horizontal),
            (1, 2) => Some(Self::Vertical),
            (2, 2) => Some(Self::Both),
            _ => None,
        }
    }

    fn is_vertical(self) -> bool {
        matches!(self, Self::Vertical | Self::Both)
    }

    fn is_horizontal(self) -> bool {
        matches!(self, Self::Horizontal | Self::Both)
    }
}

struct ComponentLayout {
    blocks_across: usize,
    blocks_down: usize,
    stride: usize,
    rows: usize,
    upsampling: Upsampling,
    quantisation: [i32; BLOCK_SAMPLES],
}

pub(crate) struct JpegFrame {
    state: DecoderState,
    entropy_start: usize,
    width: usize,
    height: usize,
    padded_width: usize,
    mcu_columns: usize,
    mcu_rows: usize,
    largest_vertical: usize,
    vertically_sampled: bool,
    components: Vec<ComponentLayout>,
    output: PixelLayout,
    grey_from: GreyFrom,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GreyFrom {
    TheLumaWhereNoChannelIsClamped,
    EveryColour,
}

impl GreyFrom {
    fn of(colours: FinalColours, components: &[ComponentLayout]) -> Self {
        match (colours, components) {
            (FinalColours::Known(InputColours::YCbCr), [luma, _, _, ..])
                if luma.upsampling == Upsampling::None =>
            {
                Self::TheLumaWhereNoChannelIsClamped
            }
            _ => Self::EveryColour,
        }
    }
}

#[derive(Clone, Copy)]
enum FinalColours {
    Known(InputColours),
    NamedLater,
}

pub(crate) enum Stopped<Unpaid> {
    Corrupt,
    Unpaid(Unpaid),
}

impl<Unpaid> From<Corrupt> for Stopped<Unpaid> {
    fn from(Corrupt: Corrupt) -> Self {
        Self::Corrupt
    }
}

enum RowEnd {
    Continue,
    AnotherScan,
    Terminate,
}

impl JpegFrame {
    pub(crate) fn of(mut state: DecoderState, object: &[u8], entropy_start: usize) -> Option<Self> {
        let count = state.components.len();
        if state.motion_jpeg || !(state.progressive || state.every_component_is_in_the_first_scan())
        {
            return None;
        }
        state.colours = resolved_colours(state.colours, count)?;
        let output = output_of(count, state.colours)?;
        let colours = if only_scans_and_their_tables_follow(object, entropy_start) {
            FinalColours::Known(state.colours)
        } else {
            FinalColours::NamedLater
        };
        if state.progressive && !every_component_has_a_colour(count, colours) {
            return None;
        }
        if !state.progressive && !tables_present(&state) {
            return None;
        }
        let width = usize::from(state.width);
        let height = usize::from(state.height);
        let largest_horizontal = state
            .components
            .iter()
            .map(|component| usize::from(component.horizontal))
            .max()?;
        let largest_vertical = state
            .components
            .iter()
            .map(|component| usize::from(component.vertical))
            .max()?;
        let interleaved = (largest_horizontal != 1 || largest_vertical != 1) && count != 1;
        let (largest_across, largest_down) = if interleaved {
            (largest_horizontal, largest_vertical)
        } else {
            (1, 1)
        };
        let components = component_layouts(&state, interleaved, largest_across, largest_down)?;
        let mcu_width = largest_across.checked_mul(BLOCK_SIDE)?;
        let padded_width = width.div_ceil(mcu_width).checked_mul(mcu_width)?;
        let vertically_sampled = components
            .iter()
            .any(|component| component.upsampling.is_vertical());
        Some(Self {
            entropy_start,
            width,
            height,
            padded_width,
            mcu_columns: width.div_ceil(mcu_width),
            mcu_rows: height.div_ceil(largest_down.checked_mul(BLOCK_SIDE)?),
            largest_vertical: largest_down,
            vertically_sampled,
            grey_from: GreyFrom::of(colours, &components),
            components,
            output,
            state,
        })
    }

    #[cfg(test)]
    pub(crate) fn takes_the_luma_where_no_channel_is_clamped(&self) -> bool {
        self.grey_from == GreyFrom::TheLumaWhereNoChannelIsClamped
    }

    pub(crate) const fn output(&self) -> PixelLayout {
        self.output
    }

    pub(crate) const fn is_progressive(&self) -> bool {
        self.state.progressive
    }

    fn blocks_kept(&self, component: &ComponentLayout) -> usize {
        if self.state.progressive {
            (component.stride / BLOCK_SIDE)
                .saturating_mul(component.blocks_down)
                .saturating_mul(self.mcu_rows)
        } else {
            0
        }
    }

    fn unit_width(&self) -> usize {
        self.padded_width.checked_div(self.mcu_columns).unwrap_or(0)
    }

    pub(crate) fn size(&self) -> PictureSize {
        PictureSize {
            width: u32::from(self.state.width),
            height: u32::from(self.state.height),
        }
    }

    pub(crate) fn held_bytes(&self) -> u64 {
        let planes: usize = self
            .components
            .iter()
            .map(|component| SamplePlane::held_bytes(component.stride, component.rows))
            .fold(0, usize::saturating_add);
        let carried: usize = self
            .components
            .iter()
            .map(|component| {
                let rows = if component.upsampling.is_vertical() {
                    2
                } else {
                    self.largest_vertical
                };
                component.stride.saturating_mul(rows)
            })
            .fold(0, usize::saturating_add);
        let widest_stride = self
            .components
            .iter()
            .map(|component| component.stride)
            .max()
            .unwrap_or(0);
        let row_scratch = self
            .padded_width
            .saturating_mul(self.components.len())
            .saturating_add(widest_stride);
        let output_row = self
            .width
            .saturating_mul(self.output.bytes_per_pixel().saturating_add(1));
        let unit_columns = self
            .mcu_columns
            .saturating_mul(self.components.len())
            .saturating_mul(UNIT_COLUMN_BYTES);
        let coefficients = self
            .components
            .iter()
            .map(|component| {
                self.blocks_kept(component)
                    .saturating_mul(KeptBlocks::BYTES_OF_A_BLOCK)
            })
            .fold(0, usize::saturating_add);
        u64::try_from(
            planes
                .saturating_add(carried)
                .saturating_add(row_scratch)
                .saturating_add(output_row)
                .saturating_add(unit_columns)
                .saturating_add(coefficients),
        )
        .unwrap_or(u64::MAX)
    }

    pub(crate) fn decode<Unpaid>(
        self,
        object: &[u8],
        pay_for_symbols: impl FnMut(u64) -> Result<(), Unpaid>,
        emit: impl FnMut(&[u8]),
    ) -> Result<(), Stopped<Unpaid>> {
        let progressive = self.state.progressive;
        let mut decoding = Decoding::start(self, object, emit);
        if progressive {
            decoding.every_progressive_scan(pay_for_symbols)
        } else {
            Ok(decoding.every_mcu_row()?)
        }
    }
}

const fn every_component_has_a_colour(count: usize, colours: FinalColours) -> bool {
    match colours {
        FinalColours::Known(colours) => colours.components() == count,
        FinalColours::NamedLater => false,
    }
}

fn resolved_colours(colours: InputColours, count: usize) -> Option<InputColours> {
    let colours = if count == 3 && colours == InputColours::Cmyk {
        InputColours::Rgb
    } else {
        colours
    };
    if colours.components() <= count {
        Some(colours)
    } else if colours == InputColours::Ycck {
        Some(InputColours::YCbCr)
    } else {
        None
    }
}

struct Carried {
    last_rows: Vec<u8>,
    second_last_row: Vec<u8>,
}

struct Decoding<'object, Emit: FnMut(&[u8])> {
    frame: JpegFrame,
    cursor: ByteCursor<'object>,
    reader: BitReader,
    dc_predictions: [i32; MOST_COMPONENTS],
    planes: Vec<SamplePlane>,
    kept: Vec<KeptBlocks>,
    carried: Vec<Carried>,
    component_rows: Vec<Vec<u8>>,
    vertical_row: Vec<u8>,
    colour_row: Vec<u8>,
    grey_row: Vec<u8>,
    colour_matters: Option<ColourMatters>,
    rows_emitted: usize,
    emit: Emit,
}

impl<'object, Emit: FnMut(&[u8])> Decoding<'object, Emit> {
    fn start(frame: JpegFrame, object: &'object [u8], emit: Emit) -> Self {
        let planes = frame
            .components
            .iter()
            .map(|component| SamplePlane::dark(component.stride, component.rows))
            .collect();
        let carried = frame
            .components
            .iter()
            .map(|component| {
                let rows = if component.upsampling.is_vertical() {
                    1
                } else {
                    frame.largest_vertical
                };
                Carried {
                    last_rows: vec![0; component.stride.saturating_mul(rows)],
                    second_last_row: if component.upsampling.is_vertical() {
                        vec![0; component.stride]
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect();
        let widest_stride = frame
            .components
            .iter()
            .map(|component| component.stride)
            .max()
            .unwrap_or(0);
        Self {
            cursor: ByteCursor::at(object, frame.entropy_start),
            reader: BitReader::new(),
            dc_predictions: [0; MOST_COMPONENTS],
            planes,
            kept: frame
                .components
                .iter()
                .map(|component| KeptBlocks::all_zero(frame.blocks_kept(component)))
                .collect(),
            carried,
            component_rows: frame
                .components
                .iter()
                .map(|_| vec![0; frame.padded_width])
                .collect(),
            vertical_row: vec![0; widest_stride],
            colour_row: vec![0; frame.width.saturating_mul(frame.output.bytes_per_pixel())],
            grey_row: vec![0; frame.width],
            colour_matters: ColourMatters::in_the_units_of(&frame),
            rows_emitted: 0,
            emit,
            frame,
        }
    }

    fn every_mcu_row(&mut self) -> Result<(), Corrupt> {
        let last = self.frame.mcu_rows.saturating_sub(1);
        for mcu_row in 0..self.frame.mcu_rows {
            if self.reader.overread {
                self.fill_the_rest(DAMAGED_ROW_LEVEL);
                return Ok(());
            }
            let end = self.decode_mcu_row()?;
            self.emit_the_unit_row(mcu_row, mcu_row == last)?;
            match end {
                RowEnd::Continue => {}
                RowEnd::AnotherScan => {
                    self.fill_the_rest(UNWRITTEN_ROW_LEVEL);
                    return Ok(());
                }
                RowEnd::Terminate => {
                    self.fill_the_rest(DAMAGED_ROW_LEVEL);
                    return Ok(());
                }
            }
        }
        self.fill_the_rest(UNWRITTEN_ROW_LEVEL);
        Ok(())
    }

    fn decode_mcu_row(&mut self) -> Result<RowEnd, Corrupt> {
        let mut block: Block = [0; BLOCK_SAMPLES];
        let scanned = usize::from(self.frame.state.scan.components);
        let subsampled = self.frame.state.scan.subsampled;
        for mcu_column in 0..self.frame.mcu_columns {
            for order in 0..scanned {
                let position = self
                    .frame
                    .state
                    .scan
                    .order
                    .get(order)
                    .copied()
                    .ok_or(Corrupt)?;
                let (across, down) = match self.frame.components.get(position) {
                    Some(layout) if subsampled => (layout.blocks_across, layout.blocks_down),
                    Some(_) => (1, 1),
                    None => return Err(Corrupt),
                };
                for block_row in 0..down {
                    for block_column in 0..across {
                        block.fill(0);
                        let Ok(decoded) = self.decode_block(position, &mut block) else {
                            return Ok(RowEnd::Terminate);
                        };
                        self.place_block(
                            position,
                            mcu_column,
                            block_row,
                            block_column,
                            &block,
                            decoded,
                        );
                    }
                }
            }
            self.frame.state.units_left = self.frame.state.units_left.wrapping_sub(1);
            if self.frame.state.units_left == 0 {
                self.restart_where_due()?;
                continue;
            }
            if self.reader.marker.is_some() && self.reader.has_used_every_bit() {
                break;
            }
        }
        self.marker_after_the_row()
    }

    fn decode_block(
        &mut self,
        position: usize,
        block: &mut Block,
    ) -> Result<CoefficientsRead, Corrupt> {
        let state = &self.frame.state;
        let component = state.components.get(position).ok_or(Corrupt)?;
        let layout = self.frame.components.get(position).ok_or(Corrupt)?;
        let tables = BlockTables {
            dc: state
                .dc_tables
                .get(component.dc_table % MOST_COMPONENTS)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?,
            ac: state
                .ac_tables
                .get(component.ac_table % MOST_COMPONENTS)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?,
            quantisation: &layout.quantisation,
        };
        let prediction = self.dc_predictions.get_mut(position).ok_or(Corrupt)?;
        self.reader
            .decode_block(&mut self.cursor, tables, prediction, block)
    }

    fn place_block(
        &mut self,
        position: usize,
        mcu_column: usize,
        block_row: usize,
        block_column: usize,
        block: &Block,
        read: CoefficientsRead,
    ) {
        let (Some(layout), Some(plane)) = (
            self.frame.components.get(position),
            self.planes.get_mut(position),
        ) else {
            return;
        };
        let column = mcu_column
            .saturating_mul(layout.blocks_across)
            .saturating_add(block_column);
        plane.place(block_row, column, &samples_of(block, read));
    }

    fn restart_where_due(&mut self) -> Result<(), Corrupt> {
        self.reader.refill_at_a_restart(&mut self.cursor)?;
        if self.frame.state.restart_interval != 0
            && self.reader.marker.is_none()
            && !self.reader.seen_the_end_of_image
            && let Some(marker) = self.cursor.next_marker()
        {
            self.reader.marker = Some(marker);
        }
        self.restart()
    }

    fn restart(&mut self) -> Result<(), Corrupt> {
        self.frame.state.units_left = self.frame.state.restart_interval;
        match self.reader.marker {
            Some(Marker::Restart) => {
                self.reader.restart();
                self.dc_predictions = [0; MOST_COMPONENTS];
                Ok(())
            }
            Some(Marker::EndOfImage) | None => Ok(()),
            Some(_) => Err(Corrupt),
        }
    }

    fn marker_after_the_row(&mut self) -> Result<RowEnd, Corrupt> {
        match self.reader.marker {
            None => Ok(RowEnd::Continue),
            Some(Marker::EndOfImage) => {
                self.reader.marker = None;
                self.reader.seen_the_end_of_image = true;
                Ok(RowEnd::Continue)
            }
            Some(Marker::Restart) => {
                if self.frame.state.units_left == 0 {
                    self.restart()?;
                }
                Ok(RowEnd::Continue)
            }
            Some(marker) => {
                self.frame.state.read_segment(marker, &mut self.cursor)?;
                self.reader.restart();
                if marker == Marker::StartOfScan {
                    Ok(RowEnd::AnotherScan)
                } else {
                    Ok(RowEnd::Terminate)
                }
            }
        }
    }

    fn emit_the_unit_row(&mut self, mcu_row: usize, last: bool) -> Result<(), Corrupt> {
        if let Some(matters) = &mut self.colour_matters {
            matters.judge(&self.frame, &self.planes, mcu_row == 0);
        }
        let rows_of_a_unit = self.frame.largest_vertical.saturating_mul(BLOCK_SIDE);
        if !self.frame.vertically_sampled {
            for row in 0..rows_of_a_unit {
                self.emit_row(RowSource::Current { row, mcu_row })?;
            }
            return Ok(());
        }
        if mcu_row > 0 {
            for row in 0..self.frame.largest_vertical {
                self.emit_row(RowSource::Carried { row })?;
            }
        }
        let held_back = if last { 0 } else { self.frame.largest_vertical };
        for row in 0..rows_of_a_unit.saturating_sub(held_back) {
            self.emit_row(RowSource::Current { row, mcu_row })?;
        }
        self.carry_the_last_rows();
        if let Some(matters) = &mut self.colour_matters {
            matters.carry();
        }
        Ok(())
    }

    fn carry_the_last_rows(&mut self) {
        for ((layout, plane), carried) in self
            .frame
            .components
            .iter()
            .zip(&self.planes)
            .zip(&mut self.carried)
        {
            if layout.upsampling.is_vertical() {
                copy_into(
                    plane.row(layout.rows.saturating_sub(1)),
                    &mut carried.last_rows,
                );
                copy_into(
                    plane.row(layout.rows.saturating_sub(2)),
                    &mut carried.second_last_row,
                );
            } else {
                let rows = carried
                    .last_rows
                    .len()
                    .checked_div(layout.stride)
                    .unwrap_or(0);
                copy_into(plane.last_rows(rows), &mut carried.last_rows);
            }
        }
    }

    fn emit_row(&mut self, source: RowSource) -> Result<(), Corrupt> {
        if self.rows_emitted >= self.frame.height {
            return Ok(());
        }
        if self.colour_matters.is_some() {
            self.take_luma_as_the_grey(source);
            let unit_width = self.frame.unit_width();
            let mut column = 0;
            while let Some(run) = self
                .colour_matters
                .as_ref()
                .and_then(|matters| matters.next_run(source, column))
            {
                column = run.end;
                self.make_grey_of_the_colours(
                    source,
                    run.start.saturating_mul(unit_width)..run.end.saturating_mul(unit_width),
                )?;
            }
        } else {
            self.make_grey_of_the_colours(source, 0..self.frame.padded_width)?;
        }
        (self.emit)(&self.grey_row);
        self.rows_emitted = self.rows_emitted.saturating_add(1);
        Ok(())
    }

    fn take_luma_as_the_grey(&mut self, source: RowSource) {
        if let (Some(layout), Some(plane), Some(carried)) = (
            self.frame.components.first(),
            self.planes.first(),
            self.carried.first(),
        ) {
            let luma = match source {
                RowSource::Carried { row } => row_of(&carried.last_rows, layout.stride, row),
                RowSource::Current { row, .. } => plane.row(row),
            };
            copy_into(luma, &mut self.grey_row);
        }
    }

    fn make_grey_of_the_colours(
        &mut self,
        source: RowSource,
        columns: Range<usize>,
    ) -> Result<(), Corrupt> {
        for position in 0..self.frame.components.len() {
            self.fill_component_row(position, source, columns.clone());
        }
        let columns = columns.start..columns.end.min(self.frame.width);
        let grey = self.grey_row.get_mut(columns.clone()).ok_or(Corrupt)?;
        if self.frame.state.colours == InputColours::YCbCr
            && let [luma, blue, red, ..] = self.component_rows.as_slice()
        {
            grey_of_coloured_luma(
                luma.get(columns.clone()).ok_or(Corrupt)?,
                blue.get(columns.clone()).ok_or(Corrupt)?,
                red.get(columns).ok_or(Corrupt)?,
                grey,
            );
            return Ok(());
        }
        let pixel_bytes = self.frame.output.bytes_per_pixel();
        let bytes =
            columns.start.saturating_mul(pixel_bytes)..columns.end.saturating_mul(pixel_bytes);
        let colours = self.colour_row.get_mut(bytes).ok_or(Corrupt)?;
        let written = convert_colours(
            self.frame.state.colours,
            &self.component_rows,
            columns,
            colours,
        )?;
        if written {
            grey_row(self.frame.output, colours, grey);
        } else {
            grey.fill(UNWRITTEN_ROW_LEVEL);
        }
        Ok(())
    }

    fn fill_component_row(&mut self, position: usize, source: RowSource, columns: Range<usize>) {
        let (Some(layout), Some(plane), Some(carried), Some(target)) = (
            self.frame.components.get(position),
            self.planes.get(position),
            self.carried.get(position),
            self.component_rows.get_mut(position),
        ) else {
            return;
        };
        let stride = layout.stride;
        let samples = if layout.upsampling.is_horizontal() {
            columns.start / 2..columns.end.div_ceil(2)
        } else {
            columns.clone()
        };
        let read = samples.start.saturating_sub(1)..samples.end.saturating_add(1).min(stride);
        let row = if layout.upsampling.is_vertical() {
            let (centre, neighbour) = rows_blended(layout, plane, carried, source);
            blend_down(
                centre.get(read.clone()).unwrap_or_default(),
                neighbour.get(read.clone()).unwrap_or_default(),
                self.vertical_row.get_mut(read).unwrap_or_default(),
            );
            self.vertical_row.get(..stride).unwrap_or_default()
        } else {
            match source {
                RowSource::Carried { row } => row_of(&carried.last_rows, stride, row),
                RowSource::Current { row, .. } => plane.row(row),
            }
        };
        if layout.upsampling.is_horizontal() {
            upsample_across(row, samples, target);
        } else {
            copy_into(
                row.get(columns.clone()).unwrap_or_default(),
                target.get_mut(columns).unwrap_or_default(),
            );
        }
    }

    fn fill_the_rest(&mut self, level: u8) {
        self.grey_row.fill(level);
        while self.rows_emitted < self.frame.height {
            (self.emit)(&self.grey_row);
            self.rows_emitted = self.rows_emitted.saturating_add(1);
        }
    }
}

#[derive(Clone, Copy)]
enum RowSource {
    Carried { row: usize },
    Current { row: usize, mcu_row: usize },
}

fn row_of(rows: &[u8], stride: usize, row: usize) -> &[u8] {
    let start = row.saturating_mul(stride);
    rows.get(start..start.saturating_add(stride))
        .unwrap_or_default()
}

fn copy_into(samples: &[u8], target: &mut [u8]) {
    for (slot, sample) in target.iter_mut().zip(samples) {
        *slot = *sample;
    }
}

fn rows_blended<'rows>(
    layout: &ComponentLayout,
    plane: &'rows SamplePlane,
    carried: &'rows Carried,
    source: RowSource,
) -> (&'rows [u8], &'rows [u8]) {
    match source {
        RowSource::Carried { row } => {
            let neighbour = if row == 0 {
                &carried.second_last_row[..]
            } else {
                plane.row(0)
            };
            (&carried.last_rows[..], neighbour)
        }
        RowSource::Current { row, mcu_row } => {
            let sample_row = row / 2;
            let upper = row % 2 == 0;
            let neighbour = if upper {
                match (sample_row, mcu_row) {
                    (0, 0) => plane.row(0),
                    (0, _) => &carried.last_rows[..],
                    _ => plane.row(sample_row.saturating_sub(1)),
                }
            } else if sample_row.saturating_add(1) >= layout.rows {
                plane.row(sample_row)
            } else {
                plane.row(sample_row.saturating_add(1))
            };
            (plane.row(sample_row), neighbour)
        }
    }
}

#[inline]
fn blend(near: u8, far: u8) -> u8 {
    let level = NEAR_WEIGHT
        .wrapping_mul(u16::from(near))
        .wrapping_add(u16::from(far))
        .wrapping_add(BLEND_ROUNDING)
        .wrapping_shr(BLEND_SHIFT);
    u8::try_from(level).unwrap_or(u8::MAX)
}

fn blend_down(centre: &[u8], neighbour: &[u8], blended: &mut [u8]) {
    for ((slot, near), far) in blended.iter_mut().zip(centre).zip(neighbour) {
        *slot = blend(*near, *far);
    }
}

fn upsample_across(row: &[u8], samples: Range<usize>, target: &mut [u8]) {
    let last = row.len().saturating_sub(1);
    let inner = samples.start.max(1)..samples.end.min(last);
    let pairs = target.as_chunks_mut::<2>().0;
    for index in [samples.start, samples.end.saturating_sub(1)] {
        if inner.contains(&index) {
            continue;
        }
        let near = row.get(index).copied().unwrap_or(0);
        let beside = |index: usize| row.get(index).map_or(near, |far| blend(near, *far));
        if let Some(pair) = pairs.get_mut(index) {
            *pair = [
                if index == 0 {
                    near
                } else {
                    beside(index.saturating_sub(1))
                },
                if index >= last {
                    near
                } else {
                    beside(index.saturating_add(1))
                },
            ];
        }
    }
    let read = inner.start.saturating_sub(1)..inner.end.saturating_add(1);
    for (pair, window) in pairs
        .get_mut(inner)
        .unwrap_or_default()
        .iter_mut()
        .zip(row.get(read).unwrap_or_default().windows(3))
    {
        if let [left, near, right] = window {
            *pair = [blend(*near, *left), blend(*near, *right)];
        }
    }
}

struct ColourMatters {
    extremes: Vec<Vec<Extremes>>,
    carried_extremes: Vec<Vec<Extremes>>,
    in_the_current_rows: Vec<bool>,
    in_the_carried_rows: Vec<bool>,
}

impl ColourMatters {
    fn in_the_units_of(frame: &JpegFrame) -> Option<Self> {
        match frame.grey_from {
            GreyFrom::EveryColour => None,
            GreyFrom::TheLumaWhereNoChannelIsClamped => {
                let extremes = vec![vec![Extremes::NONE; frame.mcu_columns]; CHROMA_AND_LUMA];
                Some(Self {
                    carried_extremes: extremes.clone(),
                    extremes,
                    in_the_current_rows: vec![true; frame.mcu_columns],
                    in_the_carried_rows: vec![true; frame.mcu_columns],
                })
            }
        }
    }

    fn judge(&mut self, frame: &JpegFrame, planes: &[SamplePlane], first: bool) {
        for ((layout, plane), extremes) in
            frame.components.iter().zip(planes).zip(&mut self.extremes)
        {
            plane.extremes_of_unit_columns(layout.blocks_across, extremes);
        }
        let [luma, blue, red] = self.extremes.as_slice() else {
            return;
        };
        let [carried_luma, carried_blue, carried_red] = self.carried_extremes.as_slice() else {
            return;
        };
        let widened = |upsampled: fn(Upsampling) -> bool| {
            frame
                .components
                .iter()
                .any(|component| upsampled(component.upsampling))
        };
        let reach = usize::from(widened(Upsampling::is_horizontal));
        let above = !first && widened(Upsampling::is_vertical);
        for (column, (current, carried)) in self
            .in_the_current_rows
            .iter_mut()
            .zip(&mut self.in_the_carried_rows)
            .enumerate()
        {
            let around = |current: &[Extremes], carried: &[Extremes]| {
                let near = beside(current, column, reach);
                if above {
                    near.joined_with(beside(carried, column, reach))
                } else {
                    near
                }
            };
            let (blue, red) = (around(blue, carried_blue), around(red, carried_red));
            let matters = |luma: &[Extremes]| {
                luma.get(column)
                    .is_none_or(|luma| !luma_is_the_grey_within(*luma, blue, red))
            };
            *current = matters(luma);
            *carried = above && matters(carried_luma);
        }
    }

    fn carry(&mut self) {
        std::mem::swap(&mut self.extremes, &mut self.carried_extremes);
    }

    fn next_run(&self, source: RowSource, from: usize) -> Option<Range<usize>> {
        let matters = match source {
            RowSource::Carried { .. } => &self.in_the_carried_rows,
            RowSource::Current { .. } => &self.in_the_current_rows,
        };
        let rest = matters.get(from..)?;
        let start = from.saturating_add(rest.iter().position(|matters| *matters)?);
        let length = matters
            .get(start..)?
            .iter()
            .take_while(|matters| **matters)
            .count();
        Some(start..start.saturating_add(length))
    }
}

fn beside(extremes: &[Extremes], column: usize, reach: usize) -> Extremes {
    let columns = column.saturating_sub(reach)
        ..column
            .saturating_add(reach)
            .saturating_add(1)
            .min(extremes.len());
    extremes
        .get(columns)
        .unwrap_or_default()
        .iter()
        .fold(Extremes::NONE, |joined, extremes| {
            joined.joined_with(*extremes)
        })
}

fn convert_colours(
    colours: InputColours,
    rows: &[Vec<u8>],
    columns: Range<usize>,
    output: &mut [u8],
) -> Result<bool, Corrupt> {
    let row = |index: usize| {
        rows.get(index)
            .and_then(|row| row.get(columns.clone()))
            .unwrap_or_default()
    };
    let has_a_fourth = rows.len() > 3;
    if rows.len() == 1 {
        return match colours {
            InputColours::Grey | InputColours::YCbCr => {
                copy_into(row(0), output);
                Ok(true)
            }
            InputColours::Cmyk | InputColours::Ycck | InputColours::Rgb => Err(Corrupt),
        };
    }
    let pixels = output.as_chunks_mut::<RGB_BYTES>().0.iter_mut();
    match colours {
        InputColours::Rgb => {
            for (((pixel, red), green), blue) in pixels.zip(row(0)).zip(row(1)).zip(row(2)) {
                pixel.copy_from_slice(&[*red, *green, *blue]);
            }
            Ok(true)
        }
        InputColours::YCbCr => {
            for (((pixel, luma), blue), red) in pixels.zip(row(0)).zip(row(1)).zip(row(2)) {
                pixel.copy_from_slice(&ColourOffsets::of(*blue, *red).colour_of(*luma));
            }
            Ok(true)
        }
        InputColours::Grey => {
            for (pixel, luma) in pixels.zip(row(0)) {
                pixel.copy_from_slice(&[*luma; RGB_BYTES]);
            }
            Ok(true)
        }
        InputColours::Ycck => {
            for (((pixel, luma), blue), red) in pixels.zip(row(0)).zip(row(1)).zip(row(2)) {
                pixel.copy_from_slice(&ColourOffsets::of(*blue, *red).colour_of(*luma));
            }
            if has_a_fourth {
                let pixels = output.as_chunks_mut::<RGB_BYTES>().0.iter_mut();
                for (pixel, black) in pixels.zip(row(3)) {
                    for channel in pixel {
                        *channel = blinn(u8::MAX.wrapping_sub(*channel), *black);
                    }
                }
            }
            Ok(true)
        }
        InputColours::Cmyk => {
            if !has_a_fourth {
                return Ok(false);
            }
            for ((((pixel, cyan), magenta), yellow), black) in
                pixels.zip(row(0)).zip(row(1)).zip(row(2)).zip(row(3))
            {
                pixel.copy_from_slice(&[
                    blinn(*cyan, *black),
                    blinn(*magenta, *black),
                    blinn(*yellow, *black),
                ]);
            }
            Ok(true)
        }
    }
}

fn blinn(level: u8, black: u8) -> u8 {
    let product = i32::from(level)
        .wrapping_mul(i32::from(black))
        .wrapping_add(BLINN_ROUNDING);
    level_byte(
        product
            .wrapping_add(product.wrapping_shr(BLINN_SHIFT))
            .wrapping_shr(BLINN_SHIFT),
    )
}

fn level_byte(level: i32) -> u8 {
    u8::try_from(level.clamp(0, LARGEST_LEVEL)).unwrap_or(u8::MAX)
}

fn output_of(count: usize, colours: InputColours) -> Option<PixelLayout> {
    match (count, colours) {
        (1, InputColours::Grey) => Some(PixelLayout::Grey8),
        (3, InputColours::YCbCr | InputColours::Rgb)
        | (4, InputColours::Cmyk | InputColours::Ycck | InputColours::YCbCr) => {
            Some(PixelLayout::Rgb8)
        }
        _ => None,
    }
}

fn tables_present(state: &DecoderState) -> bool {
    state.components.iter().all(|component| {
        state
            .dc_tables
            .get(component.dc_table)
            .is_some_and(Option::is_some)
            && state
                .ac_tables
                .get(component.ac_table)
                .is_some_and(Option::is_some)
    })
}

fn component_layouts(
    state: &DecoderState,
    interleaved: bool,
    largest_across: usize,
    largest_down: usize,
) -> Option<Vec<ComponentLayout>> {
    let count = state.components.len();
    let width = usize::from(state.width);
    let mut components = Vec::new();
    for (position, component) in state.components.iter().enumerate() {
        let quantisation = (*state
            .quantisation_tables
            .get(usize::from(component.quantisation_table))?)?;
        let (blocks_across, blocks_down) = if interleaved {
            (
                usize::from(component.horizontal),
                usize::from(component.vertical),
            )
        } else {
            (1, 1)
        };
        let first_or_unsampled = position == 0 || (blocks_across, blocks_down) == (1, 1);
        if count != 1 && (!first_or_unsampled || blocks_across > 2 || blocks_down > 2) {
            return None;
        }
        let mcu_columns = width.div_ceil(largest_across.checked_mul(BLOCK_SIDE)?);
        components.push(ComponentLayout {
            blocks_across,
            blocks_down,
            stride: blocks_across
                .checked_mul(mcu_columns)?
                .checked_mul(BLOCK_SIDE)?,
            rows: blocks_down.checked_mul(BLOCK_SIDE)?,
            upsampling: Upsampling::of(
                largest_across.checked_div(blocks_across)?,
                largest_down.checked_div(blocks_down)?,
            )?,
            quantisation,
        });
    }
    Some(components)
}
