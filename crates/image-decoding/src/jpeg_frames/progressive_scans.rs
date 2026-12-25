use super::block_grid::BlockGrid;
use super::coded_units::CodedUnits;
use super::{Decoding, Stopped, UNWRITTEN_ROW_LEVEL};
use crate::jpeg_entropy::{BLOCK_SAMPLES, Band, Block, CoefficientBlock, NonzeroPlaces};
use crate::jpeg_inverse_transform::{BLOCK_SIDE, Samples, flat_samples_of, varied_samples_of};
use crate::jpeg_segments::{Corrupt, DecoderState, MOST_COMPONENTS, Marker};

const MOST_SCANS_DECODED: usize = 100;
const UNITS_LEFT_WITHOUT_RESTARTS: usize = usize::MAX;

#[derive(PartialEq, Eq)]
pub(super) enum ScanEnd {
    Whole,
    Damaged,
}

struct ScanToRead {
    units: ScanUnits,
    rows: usize,
    band: Band,
}

enum ScanUnits {
    BlocksOf {
        position: usize,
        columns: usize,
    },
    Interleaved {
        order: [usize; MOST_COMPONENTS],
        count: usize,
    },
}

pub(super) struct ProgressiveScans<'grid, 'object> {
    grid: &'grid BlockGrid,
    coded: CodedUnits<'object>,
    kept: Vec<KeptBlocks>,
}

pub(crate) enum ScansFollowed {
    AllThatAreDecoded,
    None,
}

pub(crate) fn follow_the_scans<Unpaid>(
    state: DecoderState,
    object: &[u8],
    entropy_start: usize,
    pay_for_places: impl FnMut(u64) -> Result<(), Unpaid>,
) -> Result<ScansFollowed, Unpaid> {
    let tables_are_filled_in_by_the_whole_decoder = state.motion_jpeg;
    if tables_are_filled_in_by_the_whole_decoder {
        return Ok(ScansFollowed::None);
    }
    let Some(grid) = BlockGrid::of(&state) else {
        return Ok(ScansFollowed::None);
    };
    let mut scans = ProgressiveScans::at(state, &grid, object, entropy_start);
    match scans.read(pay_for_places) {
        Ok(ScanEnd::Whole | ScanEnd::Damaged) | Err(Stopped::Corrupt) => {
            Ok(ScansFollowed::AllThatAreDecoded)
        }
        Err(Stopped::Unpaid(unpaid)) => Err(unpaid),
    }
}

impl<Emit: FnMut(&[u8])> Decoding<'_, Emit> {
    pub(super) fn every_row_of(&mut self, kept: &[KeptBlocks]) -> Result<(), Corrupt> {
        let last = self.frame.grid.mcu_rows.saturating_sub(1);
        for mcu_row in 0..self.frame.grid.mcu_rows {
            for (position, kept) in kept.iter().enumerate() {
                self.transform_the_blocks(position, kept, mcu_row);
            }
            self.emit_the_unit_row(mcu_row, mcu_row == last)?;
        }
        self.fill_the_rest(UNWRITTEN_ROW_LEVEL);
        Ok(())
    }

    fn transform_the_blocks(&mut self, position: usize, kept: &KeptBlocks, mcu_row: usize) {
        let (Some(layout), Some(plane)) = (
            self.frame.components.get(position),
            self.planes.get_mut(position),
        ) else {
            return;
        };
        let quantised = NonzeroPlaces::of_a_quantisation(&layout.quantisation);
        let blocks_across = (layout.stride / BLOCK_SIDE).max(1);
        let first = mcu_row
            .saturating_mul(layout.blocks_down)
            .saturating_mul(blocks_across);
        let rows_of_blocks = kept
            .coefficients
            .get(first..)
            .unwrap_or_default()
            .chunks(blocks_across)
            .zip(
                kept.nonzero
                    .get(first..)
                    .unwrap_or_default()
                    .chunks(blocks_across),
            )
            .take(layout.blocks_down);
        for (row, (blocks, nonzero)) in rows_of_blocks.enumerate() {
            for (column, (block, nonzero)) in blocks.iter().zip(nonzero).enumerate() {
                let nonzero = nonzero.also_in(quantised);
                plane.place(
                    row,
                    column,
                    &samples_kept_as(block, nonzero, &layout.quantisation),
                );
            }
        }
    }
}

impl<'grid, 'object> ProgressiveScans<'grid, 'object> {
    pub(super) fn at(
        state: DecoderState,
        grid: &'grid BlockGrid,
        object: &'object [u8],
        entropy_start: usize,
    ) -> Self {
        Self {
            grid,
            coded: CodedUnits::at(state, object, entropy_start),
            kept: grid
                .components
                .iter()
                .map(|component| KeptBlocks::all_zero(grid.blocks_of(component)))
                .collect(),
        }
    }

    pub(super) fn into_coded_units_and_kept_blocks(self) -> (CodedUnits<'object>, Vec<KeptBlocks>) {
        (self.coded, self.kept)
    }

    pub(super) fn read<Unpaid>(
        &mut self,
        mut pay_for_places: impl FnMut(u64) -> Result<(), Unpaid>,
    ) -> Result<ScanEnd, Stopped<Unpaid>> {
        if self
            .read_a_scan(&mut pay_for_places)
            .map_err(Stopped::Unpaid)?
            == ScanEnd::Damaged
        {
            return Ok(ScanEnd::Damaged);
        }
        let mut marker = self.coded.reader.marker.take().ok_or(Corrupt)?;
        let mut scans_seen = 1_usize;
        while marker != Marker::EndOfImage {
            match marker {
                Marker::StartOfScan => {
                    self.coded
                        .state
                        .read_segment(marker, &mut self.coded.cursor)?;
                    if self
                        .read_a_scan(&mut pay_for_places)
                        .map_err(Stopped::Unpaid)?
                        == ScanEnd::Damaged
                    {
                        return Ok(ScanEnd::Damaged);
                    }
                    let Some(next) = self.marker_met() else {
                        return Ok(ScanEnd::Whole);
                    };
                    marker = next;
                    scans_seen = scans_seen.saturating_add(1);
                    if scans_seen > MOST_SCANS_DECODED {
                        return Err(Stopped::Corrupt);
                    }
                    self.coded.reader.restart();
                    continue;
                }
                Marker::Restart => {
                    self.coded.state.units_left = self.coded.state.restart_interval;
                }
                _ => self
                    .coded
                    .state
                    .read_segment(marker, &mut self.coded.cursor)?,
            }
            let Some(next) = self.marker_met() else {
                return Ok(ScanEnd::Whole);
            };
            marker = next;
        }
        Ok(ScanEnd::Whole)
    }

    fn marker_met(&mut self) -> Option<Marker> {
        self.coded
            .reader
            .marker
            .take()
            .or_else(|| self.coded.cursor.next_marker())
    }

    fn read_a_scan<Unpaid>(
        &mut self,
        pay_for_places: &mut impl FnMut(u64) -> Result<(), Unpaid>,
    ) -> Result<ScanEnd, Unpaid> {
        self.coded.reader.restart();
        self.coded.dc_predictions = [0; MOST_COMPONENTS];
        let state = &mut self.coded.state;
        state.units_left = if state.restart_interval == 0 {
            UNITS_LEFT_WITHOUT_RESTARTS
        } else {
            state.restart_interval
        };
        let Ok(scan) = self.scan_to_read() else {
            return Ok(ScanEnd::Damaged);
        };
        for row in 0..scan.rows {
            let read = self.read_a_row_of(&scan, row);
            pay_for_places(self.coded.reader.take_places_walked())?;
            if read.is_err() {
                return Ok(ScanEnd::Damaged);
            }
        }
        Ok(ScanEnd::Whole)
    }

    fn scan_to_read(&self) -> Result<ScanToRead, Corrupt> {
        let state = &self.coded.state;
        let scan = &state.scan;
        let count = usize::from(scan.components);
        if count > state.colours.components() {
            return Err(Corrupt);
        }
        let band = Band::of(scan);
        let scanned = scan.order.get(..count).ok_or(Corrupt)?;
        if let [position] = *scanned {
            if scan.spectral_end != 0 && scan.spectral_start == 0 {
                return Err(Corrupt);
            }
            let layout = self.grid.components.get(position).ok_or(Corrupt)?;
            let (columns, rows) = if (layout.across, layout.down) == (1, 1) {
                (self.grid.mcu_columns, self.grid.mcu_rows)
            } else {
                (
                    self.grid.width.div_ceil(BLOCK_SIDE),
                    self.grid.height.div_ceil(BLOCK_SIDE),
                )
            };
            return Ok(ScanToRead {
                units: ScanUnits::BlocksOf { position, columns },
                rows,
                band,
            });
        }
        let every_table_is_there = scanned.iter().all(|position| {
            state
                .components
                .get(*position)
                .and_then(|component| state.dc_tables.get(component.dc_table))
                .is_some_and(Option::is_some)
        });
        if scan.spectral_end != 0 || !every_table_is_there {
            return Err(Corrupt);
        }
        Ok(ScanToRead {
            units: ScanUnits::Interleaved {
                order: scan.order,
                count,
            },
            rows: self.grid.mcu_rows,
            band: band.over_the_first(),
        })
    }

    fn read_a_row_of(&mut self, scan: &ScanToRead, row: usize) -> Result<(), Corrupt> {
        match &scan.units {
            ScanUnits::BlocksOf { position, columns } => {
                self.row_of_one_component(*position, *columns, row, scan.band)
            }
            ScanUnits::Interleaved { order, count } => self.row_of_several_components(
                order.get(..*count).unwrap_or_default(),
                row,
                scan.band,
            ),
        }
    }

    fn row_of_one_component(
        &mut self,
        position: usize,
        columns: usize,
        row: usize,
        band: Band,
    ) -> Result<(), Corrupt> {
        let layout = self.grid.components.get(position).ok_or(Corrupt)?;
        let blocks_across = layout.in_a_row;
        let mut column = 0;
        while column < columns {
            let blocks = columns
                .saturating_sub(column)
                .min(self.coded.state.units_left.max(1));
            let first = row.saturating_mul(blocks_across).saturating_add(column);
            self.read_blocks(position, first, blocks, band)?;
            column = column.saturating_add(blocks);
            self.count_units(blocks)?;
        }
        Ok(())
    }

    fn row_of_several_components(
        &mut self,
        scanned: &[usize],
        mcu_row: usize,
        band: Band,
    ) -> Result<(), Corrupt> {
        for mcu_column in 0..self.grid.mcu_columns {
            for position in scanned {
                let layout = self.grid.components.get(*position).ok_or(Corrupt)?;
                let (across, down) = (layout.across, layout.down);
                let blocks_across = layout.in_a_row;
                for block_row in 0..down {
                    for block_column in 0..across {
                        let index = mcu_row
                            .saturating_mul(down)
                            .saturating_add(block_row)
                            .saturating_mul(blocks_across)
                            .saturating_add(mcu_column.saturating_mul(across))
                            .saturating_add(block_column);
                        self.read_blocks(*position, index, 1, band)?;
                    }
                }
            }
            self.count_units(1)?;
        }
        Ok(())
    }

    fn count_units(&mut self, units: usize) -> Result<(), Corrupt> {
        self.coded.state.units_left = self.coded.state.units_left.wrapping_sub(units);
        if self.coded.state.units_left == 0 {
            self.coded.restart_where_due()?;
        }
        Ok(())
    }

    fn read_blocks(
        &mut self,
        position: usize,
        first: usize,
        count: usize,
        band: Band,
    ) -> Result<(), Corrupt> {
        let state = &self.coded.state;
        let component = state.components.get(position).ok_or(Corrupt)?;
        let kept = self.kept.get_mut(position).ok_or(Corrupt)?;
        let kept_from_the_first = kept.nonzero.len().saturating_sub(first);
        let read = first..first.saturating_add(count.min(kept_from_the_first));
        let past_the_kept = count.saturating_sub(kept_from_the_first);
        let mut blocks = kept.coefficients.get_mut(read.clone()).unwrap_or_default();
        let mut nonzero = kept.nonzero.get_mut(read).unwrap_or_default();
        if band.holds_the_first() {
            let table = state
                .dc_tables
                .get(component.dc_table % MOST_COMPONENTS)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?;
            let prediction = self.coded.dc_predictions.get_mut(position).ok_or(Corrupt)?;
            for block in blocks {
                self.coded.reader.decode_dc(
                    &mut self.coded.cursor,
                    table,
                    prediction,
                    block,
                    band,
                )?;
            }
            return if past_the_kept == 0 {
                Ok(())
            } else {
                Err(Corrupt)
            };
        }
        loop {
            let left = self.coded.reader.blocks_left_as_they_are(nonzero, band);
            let ([block, rest @ ..], [places, places_of_the_rest @ ..]) = (
                blocks.get_mut(left..).unwrap_or_default(),
                nonzero.get_mut(left..).unwrap_or_default(),
            ) else {
                return self
                    .coded
                    .reader
                    .pass_over_past_the_kept(past_the_kept, band);
            };
            let table = state
                .ac_tables
                .get(component.ac_table)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?;
            self.coded
                .reader
                .decode_ac(&mut self.coded.cursor, table, block, places, band)?;
            blocks = rest;
            nonzero = places_of_the_rest;
        }
    }
}

pub(super) struct KeptBlocks {
    coefficients: Vec<CoefficientBlock>,
    nonzero: Vec<NonzeroPlaces>,
}

impl KeptBlocks {
    pub(super) fn held_bytes(grid: &BlockGrid) -> usize {
        grid.components
            .iter()
            .map(|component| {
                grid.blocks_of(component)
                    .saturating_mul(size_of::<CoefficientBlock>())
                    .saturating_add(
                        grid.blocks_of(component)
                            .saturating_mul(size_of::<NonzeroPlaces>()),
                    )
            })
            .fold(0, usize::saturating_add)
    }

    pub(super) fn all_zero(blocks: usize) -> Self {
        Self {
            coefficients: vec![[0; BLOCK_SAMPLES]; blocks],
            nonzero: vec![NonzeroPlaces::NONE; blocks],
        }
    }
}

fn samples_kept_as(
    block: &CoefficientBlock,
    nonzero: NonzeroPlaces,
    quantisation: &Block,
) -> Samples {
    if nonzero.are_only_the_first() {
        return flat_samples_of(i32::from(block[0]).wrapping_mul(quantisation[0]));
    }
    varied_samples_of(
        &dequantised(block, quantisation),
        nonzero.lie_in_the_first_four_rows(),
        nonzero.lie_in_the_first_four_columns(),
    )
}

fn dequantised(block: &CoefficientBlock, quantisation: &Block) -> Block {
    let mut values: Block = [0; BLOCK_SAMPLES];
    for ((value, coefficient), quantiser) in values.iter_mut().zip(block).zip(quantisation) {
        *value = i32::from(*coefficient).wrapping_mul(*quantiser);
    }
    values
}
