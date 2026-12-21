use crate::jpeg_entropy::{BLOCK_SAMPLES, BitReader, Block, BlockTables};
use crate::jpeg_inverse_transform::{BLOCK_SIDE, samples_of};
use crate::jpeg_segments::{
    ByteCursor, Corrupt, DecoderState, InputColours, MOST_COMPONENTS, Marker,
};
use crate::picture_planes::PicturePlanes;
use crate::pixel_colours::PixelLayout;
use crate::shrinking::PictureSize;

mod scans_kept;

pub(crate) use scans_kept::Stopped;

const MARK: u8 = 0xff;
const STUFFING: u8 = 0x00;
const DAMAGED_ROW_LEVEL: u8 = 128;
const UNWRITTEN_ROW_LEVEL: u8 = 0;
const LUMA_WEIGHT: i32 = 16384;
const RED_FROM_CR: i32 = 22970;
const BLUE_FROM_CB: i32 = 29032;
const GREEN_FROM_CR: i32 = -11700;
const GREEN_FROM_CB: i32 = -5638;
const COLOUR_PRECISION: u32 = 14;
const COLOUR_ROUNDING: i32 = (1 << (COLOUR_PRECISION - 1)) - 1;
const CHROMA_CENTRE: i32 = 128;
const LARGEST_LEVEL: i32 = 255;
const NEAR_WEIGHT: i16 = 3;
const BLEND_ROUNDING: i16 = 2;
const BLEND_SHIFT: u32 = 2;
const BLINN_ROUNDING: i32 = 128;
const BLINN_SHIFT: u32 = 8;
const RGB_BYTES: usize = 3;
const COEFFICIENT_BYTES: usize = 2;
const SAMPLE_BYTES: usize = 1;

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

    const fn is_vertical(self) -> bool {
        matches!(self, Self::Vertical | Self::Both)
    }

    const fn is_horizontal(self) -> bool {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameCoding {
    OneScan,
    ScanPerComponent,
    Progressive,
}

impl FrameCoding {
    const fn kept_bytes_per_sample(self) -> usize {
        match self {
            Self::OneScan => 0,
            Self::ScanPerComponent => SAMPLE_BYTES,
            Self::Progressive => COEFFICIENT_BYTES,
        }
    }

    const fn coefficient_bytes_per_sample(self) -> usize {
        match self {
            Self::OneScan | Self::ScanPerComponent => 0,
            Self::Progressive => COEFFICIENT_BYTES,
        }
    }
}

pub(crate) struct JpegFrame {
    state: DecoderState,
    coding: FrameCoding,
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
}

enum RowEnd {
    Continue,
    AnotherScan,
    Terminate,
}

impl JpegFrame {
    pub(crate) fn of(object: &[u8]) -> Option<Self> {
        let (mut state, entropy_start) =
            DecoderState::through_the_first_scan_header(object).ok()?;
        let count = state.components.len();
        if state.motion_jpeg {
            return None;
        }
        let coding = if state.progressive {
            FrameCoding::Progressive
        } else if usize::from(state.scan.components) == count {
            FrameCoding::OneScan
        } else {
            FrameCoding::ScanPerComponent
        };
        state.colours = resolved_colours(state.colours, count)?;
        let output = output_of(count, state.colours)?;
        if coding != FrameCoding::Progressive && !tables_present(&state) {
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
            coding,
            width,
            height,
            padded_width,
            mcu_columns: width.div_ceil(mcu_width),
            mcu_rows: height.div_ceil(largest_down.checked_mul(BLOCK_SIDE)?),
            largest_vertical: largest_down,
            vertically_sampled,
            components,
            output,
            state,
        })
    }

    pub(crate) const fn output(&self) -> PixelLayout {
        self.output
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
            .map(|component| component.stride.saturating_mul(component.rows))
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
        let output_row = self.width.saturating_mul(self.output.bytes_per_pixel());
        let coefficient_bands = planes.saturating_mul(self.coding.coefficient_bytes_per_sample());
        u64::try_from(
            planes
                .saturating_add(coefficient_bands)
                .saturating_add(carried)
                .saturating_add(row_scratch)
                .saturating_add(output_row),
        )
        .unwrap_or(u64::MAX)
    }

    pub(crate) fn plane_bytes(&self) -> u64 {
        let samples: usize = self
            .components
            .iter()
            .map(|component| {
                component
                    .stride
                    .saturating_mul(component.rows)
                    .saturating_mul(self.mcu_rows)
            })
            .fold(0, usize::saturating_add);
        u64::try_from(samples.saturating_mul(self.coding.kept_bytes_per_sample()))
            .unwrap_or(u64::MAX)
    }

    pub(crate) fn decode<E>(
        self,
        object: &[u8],
        planes: &mut impl PicturePlanes<E>,
        emit: impl FnMut(&[u8]),
    ) -> Result<(), Stopped<E>> {
        let coding = self.coding;
        let mut decoding = Decoding::start(self, object, emit);
        match coding {
            FrameCoding::OneScan => decoding.every_mcu_row().map_err(Stopped::from),
            FrameCoding::ScanPerComponent | FrameCoding::Progressive => {
                decoding.every_scan_kept(planes)
            }
        }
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
    planes: Vec<Vec<u8>>,
    coefficient_bands: Vec<Vec<u8>>,
    carried: Vec<Carried>,
    component_rows: Vec<Vec<u8>>,
    vertical_row: Vec<u8>,
    output_row: Vec<u8>,
    rows_emitted: usize,
    emit: Emit,
}

impl<'object, Emit: FnMut(&[u8])> Decoding<'object, Emit> {
    fn start(frame: JpegFrame, object: &'object [u8], emit: Emit) -> Self {
        let planes = frame
            .components
            .iter()
            .map(|component| vec![0_u8; component.stride.saturating_mul(component.rows)])
            .collect();
        let coefficient_bands = frame
            .components
            .iter()
            .map(|component| {
                let samples = component.stride.saturating_mul(component.rows);
                vec![0_u8; samples.saturating_mul(frame.coding.coefficient_bytes_per_sample())]
            })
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
            coefficient_bands,
            carried,
            component_rows: frame
                .components
                .iter()
                .map(|_| vec![0; frame.padded_width])
                .collect(),
            vertical_row: vec![0; widest_stride],
            output_row: vec![0; frame.width.saturating_mul(frame.output.bytes_per_pixel())],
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
            self.emit_mcu_row(mcu_row, mcu_row == last)?;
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
                if !self.has_tables_for(position) {
                    return Err(Corrupt);
                }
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
            if self.reader.marker.is_some() && self.reader.bits_left() == 0 {
                break;
            }
        }
        self.marker_after_the_row()
    }

    fn has_tables_for(&self, position: usize) -> bool {
        let state = &self.frame.state;
        state.components.get(position).is_some_and(|component| {
            state
                .dc_tables
                .get(component.dc_table % MOST_COMPONENTS)
                .is_some_and(Option::is_some)
                && state
                    .ac_tables
                    .get(component.ac_table % MOST_COMPONENTS)
                    .is_some_and(Option::is_some)
        })
    }

    fn decode_block(&mut self, position: usize, block: &mut Block) -> Result<usize, Corrupt> {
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
        decoded: usize,
    ) {
        let (Some(layout), Some(plane)) = (
            self.frame.components.get(position),
            self.planes.get_mut(position),
        ) else {
            return;
        };
        let samples = samples_of(block, decoded);
        let column = mcu_column
            .saturating_mul(layout.blocks_across)
            .saturating_add(block_column)
            .saturating_mul(BLOCK_SIDE);
        let first_row = block_row.saturating_mul(BLOCK_SIDE);
        for (row, block_samples) in samples.as_chunks::<BLOCK_SIDE>().0.iter().enumerate() {
            let start = first_row
                .saturating_add(row)
                .saturating_mul(layout.stride)
                .saturating_add(column);
            if let Some(slot) = plane.get_mut(start..start.saturating_add(BLOCK_SIDE)) {
                slot.copy_from_slice(block_samples);
            }
        }
    }

    fn restart_where_due(&mut self) -> Result<(), Corrupt> {
        self.reader.refill(&mut self.cursor)?;
        if self.frame.state.restart_interval != 0
            && self.reader.marker.is_none()
            && !self.reader.seen_the_end_of_image
            && let Some(marker) = next_marker(&mut self.cursor)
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

    fn emit_mcu_row(&mut self, mcu_row: usize, last: bool) -> Result<(), Corrupt> {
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
                copy_row(
                    plane,
                    layout.stride,
                    layout.rows.saturating_sub(1),
                    &mut carried.last_rows,
                );
                copy_row(
                    plane,
                    layout.stride,
                    layout.rows.saturating_sub(2),
                    &mut carried.second_last_row,
                );
            } else {
                let length = carried.last_rows.len();
                let start = plane.len().saturating_sub(length);
                if let Some(rows) = plane.get(start..) {
                    carried.last_rows.copy_from_slice(rows);
                }
            }
        }
    }

    fn emit_row(&mut self, source: RowSource) -> Result<(), Corrupt> {
        if self.rows_emitted >= self.frame.height {
            return Ok(());
        }
        for position in 0..self.frame.components.len() {
            self.fill_component_row(position, source);
        }
        let written = convert_colours(
            self.frame.state.colours,
            &self.component_rows,
            self.frame.width,
            &mut self.output_row,
        )?;
        if !written {
            self.output_row.fill(UNWRITTEN_ROW_LEVEL);
        }
        (self.emit)(&self.output_row);
        self.rows_emitted = self.rows_emitted.saturating_add(1);
        Ok(())
    }

    fn fill_component_row(&mut self, position: usize, source: RowSource) {
        let (Some(layout), Some(plane), Some(carried), Some(target)) = (
            self.frame.components.get(position),
            self.planes.get(position),
            self.carried.get(position),
            self.component_rows.get_mut(position),
        ) else {
            return;
        };
        let stride = layout.stride;
        if !layout.upsampling.is_vertical() {
            let samples = match source {
                RowSource::Carried { row } => row_of(&carried.last_rows, stride, row),
                RowSource::Current { row, .. } => row_of(plane, stride, row),
            };
            if layout.upsampling.is_horizontal() {
                upsample_across(samples, target);
            } else {
                copy_into(samples, target);
            }
            return;
        }
        let (centre, neighbour) = match source {
            RowSource::Carried { row } => {
                let neighbour = if row == 0 {
                    &carried.second_last_row[..]
                } else {
                    row_of(plane, stride, 0)
                };
                (&carried.last_rows[..], neighbour)
            }
            RowSource::Current { row, mcu_row } => {
                let sample_row = row / 2;
                let upper = row % 2 == 0;
                let neighbour = if upper {
                    match (sample_row, mcu_row) {
                        (0, 0) => row_of(plane, stride, 0),
                        (0, _) => &carried.last_rows[..],
                        _ => row_of(plane, stride, sample_row.saturating_sub(1)),
                    }
                } else if sample_row.saturating_add(1) >= layout.rows {
                    row_of(plane, stride, sample_row)
                } else {
                    row_of(plane, stride, sample_row.saturating_add(1))
                };
                (row_of(plane, stride, sample_row), neighbour)
            }
        };
        let blended = &mut self.vertical_row;
        for ((slot, near), far) in blended.iter_mut().zip(centre).zip(neighbour) {
            let level = NEAR_WEIGHT
                .wrapping_mul(i16::from(*near))
                .wrapping_add(BLEND_ROUNDING)
                .wrapping_add(i16::from(*far))
                .wrapping_shr(BLEND_SHIFT);
            *slot = u8::try_from(level).unwrap_or(u8::MAX);
        }
        let blended = blended.get(..stride).unwrap_or_default();
        if layout.upsampling.is_horizontal() {
            upsample_across(blended, target);
        } else {
            copy_into(blended, target);
        }
    }

    fn fill_the_rest(&mut self, level: u8) {
        self.output_row.fill(level);
        while self.rows_emitted < self.frame.height {
            (self.emit)(&self.output_row);
            self.rows_emitted = self.rows_emitted.saturating_add(1);
        }
    }
}

#[derive(Clone, Copy)]
enum RowSource {
    Carried { row: usize },
    Current { row: usize, mcu_row: usize },
}

fn row_of(plane: &[u8], stride: usize, row: usize) -> &[u8] {
    let start = row.saturating_mul(stride);
    plane
        .get(start..start.saturating_add(stride))
        .unwrap_or_default()
}

fn copy_row(plane: &[u8], stride: usize, row: usize, into: &mut [u8]) {
    let samples = row_of(plane, stride, row);
    if samples.len() == into.len() {
        into.copy_from_slice(samples);
    }
}

fn copy_into(samples: &[u8], target: &mut [u8]) {
    for (slot, sample) in target.iter_mut().zip(samples) {
        *slot = *sample;
    }
}

fn upsample_across(samples: &[u8], target: &mut [u8]) {
    let blend = |near: u8, far: u8| {
        let level = NEAR_WEIGHT
            .wrapping_mul(i16::from(near))
            .wrapping_add(i16::from(far))
            .wrapping_add(BLEND_ROUNDING)
            .wrapping_shr(BLEND_SHIFT);
        u8::try_from(level).unwrap_or(u8::MAX)
    };
    let last = samples.len().saturating_sub(1);
    for (index, pair) in target.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let near = samples.get(index).copied().unwrap_or(0);
        let left = samples.get(index.saturating_sub(1)).copied().unwrap_or(0);
        let right = samples.get(index.saturating_add(1)).copied().unwrap_or(0);
        let [even, odd] = pair;
        *even = if index == 0 { near } else { blend(near, left) };
        *odd = if index == last {
            near
        } else {
            blend(near, right)
        };
    }
}

fn convert_colours(
    colours: InputColours,
    rows: &[Vec<u8>],
    width: usize,
    output: &mut [u8],
) -> Result<bool, Corrupt> {
    let row = |index: usize| rows.get(index).map_or(&[][..], Vec::as_slice);
    let has_a_fourth = rows.len() > 3;
    if rows.len() == 1 {
        return match colours {
            InputColours::Grey | InputColours::YCbCr => {
                copy_into(row(0), output.get_mut(..width).unwrap_or_default());
                Ok(true)
            }
            InputColours::Cmyk | InputColours::Ycck | InputColours::Rgb => Err(Corrupt),
        };
    }
    let pixels = output.as_chunks_mut::<RGB_BYTES>().0.iter_mut().take(width);
    match colours {
        InputColours::Rgb => {
            for (((pixel, red), green), blue) in pixels.zip(row(0)).zip(row(1)).zip(row(2)) {
                pixel.copy_from_slice(&[*red, *green, *blue]);
            }
            Ok(true)
        }
        InputColours::YCbCr => {
            for (((pixel, luma), blue), red) in pixels.zip(row(0)).zip(row(1)).zip(row(2)) {
                pixel.copy_from_slice(&rgb_of(*luma, *blue, *red));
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
                pixel.copy_from_slice(&rgb_of(*luma, *blue, *red));
            }
            if has_a_fourth {
                let pixels = output.as_chunks_mut::<RGB_BYTES>().0.iter_mut().take(width);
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

fn rgb_of(luma: u8, blue: u8, red: u8) -> [u8; 3] {
    let red_difference = i32::from(red).wrapping_sub(CHROMA_CENTRE);
    let blue_difference = i32::from(blue).wrapping_sub(CHROMA_CENTRE);
    let base = i32::from(luma)
        .wrapping_mul(LUMA_WEIGHT)
        .wrapping_add(COLOUR_ROUNDING);
    let red = base.wrapping_add(red_difference.wrapping_mul(RED_FROM_CR));
    let green = base
        .wrapping_add(red_difference.wrapping_mul(GREEN_FROM_CR))
        .wrapping_add(blue_difference.wrapping_mul(GREEN_FROM_CB));
    let blue = base.wrapping_add(blue_difference.wrapping_mul(BLUE_FROM_CB));
    [red, green, blue].map(|level| level_byte(level.wrapping_shr(COLOUR_PRECISION)))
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

fn next_marker(cursor: &mut ByteCursor<'_>) -> Option<Marker> {
    while !cursor.at_the_end() {
        if cursor.byte().ok()? == MARK {
            let mut next = cursor.byte().ok()?;
            while next == MARK {
                next = cursor.byte().ok()?;
            }
            if next != STUFFING {
                return Some(Marker::of(next));
            }
        }
    }
    None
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
