use debar_platform::widest_vectors::{VectorWork, with_the_widest_vectors};

use super::{Decoding, UNWRITTEN_ROW_LEVEL, next_marker};
use crate::jpeg_entropy::{BLOCK_SAMPLES, Band, Block, CoefficientBlock, NonzeroPlaces};
use crate::jpeg_inverse_transform::{BLOCK_SIDE, Samples, flat_samples_of, varied_samples_of};
use crate::jpeg_segments::{Corrupt, MOST_COMPONENTS, Marker};

const MOST_SCANS_DECODED: usize = 100;
const UNITS_LEFT_WITHOUT_RESTARTS: usize = usize::MAX;

impl<Emit: FnMut(&[u8])> Decoding<'_, Emit> {
    pub(super) fn every_progressive_scan(&mut self) -> Result<(), Corrupt> {
        self.read_the_scans()?;
        let last = self.frame.mcu_rows.saturating_sub(1);
        for mcu_row in 0..self.frame.mcu_rows {
            for position in 0..self.frame.components.len() {
                self.transform_the_blocks(position, mcu_row);
            }
            self.emit_the_unit_row(mcu_row, mcu_row == last)?;
        }
        self.fill_the_rest(UNWRITTEN_ROW_LEVEL);
        Ok(())
    }

    fn read_the_scans(&mut self) -> Result<(), Corrupt> {
        if self.read_a_scan().is_err() {
            return Ok(());
        }
        let mut marker = self.reader.marker.take().ok_or(Corrupt)?;
        let mut scans_seen = 1_usize;
        while marker != Marker::EndOfImage {
            match marker {
                Marker::StartOfScan => {
                    self.frame.state.read_segment(marker, &mut self.cursor)?;
                    if self.read_a_scan().is_err() {
                        return Ok(());
                    }
                    let Some(next) = self.marker_met() else {
                        return Ok(());
                    };
                    marker = next;
                    scans_seen = scans_seen.saturating_add(1);
                    if scans_seen > MOST_SCANS_DECODED {
                        return Err(Corrupt);
                    }
                    self.reader.restart();
                    continue;
                }
                Marker::Restart => {
                    self.frame.state.units_left = self.frame.state.restart_interval;
                }
                _ => self.frame.state.read_segment(marker, &mut self.cursor)?,
            }
            let Some(next) = self.marker_met() else {
                return Ok(());
            };
            marker = next;
        }
        Ok(())
    }

    fn marker_met(&mut self) -> Option<Marker> {
        self.reader
            .marker
            .take()
            .or_else(|| next_marker(&mut self.cursor))
    }

    fn read_a_scan(&mut self) -> Result<(), Corrupt> {
        self.reader.restart();
        self.dc_predictions = [0; MOST_COMPONENTS];
        let state = &mut self.frame.state;
        state.units_left = if state.restart_interval == 0 {
            UNITS_LEFT_WITHOUT_RESTARTS
        } else {
            state.restart_interval
        };
        let scan = state.scan.clone();
        if usize::from(scan.components) > state.colours.components() {
            return Err(Corrupt);
        }
        let band = Band::of(&scan);
        let scanned = scan
            .order
            .get(..usize::from(scan.components))
            .ok_or(Corrupt)?;
        if let [position] = *scanned {
            if scan.spectral_end != 0 && scan.spectral_start == 0 {
                return Err(Corrupt);
            }
            return self.scan_of_one_component(position, band);
        }
        let every_table_is_there = scanned.iter().all(|position| {
            let state = &self.frame.state;
            state
                .components
                .get(*position)
                .and_then(|component| state.dc_tables.get(component.dc_table))
                .is_some_and(Option::is_some)
        });
        if scan.spectral_end != 0 || !every_table_is_there {
            return Err(Corrupt);
        }
        self.scan_of_several_components(scanned, band.over_the_first())
    }

    fn scan_of_one_component(&mut self, position: usize, band: Band) -> Result<(), Corrupt> {
        let layout = self.frame.components.get(position).ok_or(Corrupt)?;
        let (columns, rows) = if (layout.blocks_across, layout.blocks_down) == (1, 1) {
            (self.frame.mcu_columns, self.frame.mcu_rows)
        } else {
            (
                self.frame.width.div_ceil(BLOCK_SIDE),
                self.frame.height.div_ceil(BLOCK_SIDE),
            )
        };
        let blocks_across = layout.stride / BLOCK_SIDE;
        for row in 0..rows {
            let mut column = 0;
            while column < columns {
                let blocks = columns
                    .saturating_sub(column)
                    .min(self.frame.state.units_left.max(1));
                let first = row.saturating_mul(blocks_across).saturating_add(column);
                self.read_blocks(position, first, blocks, band)?;
                column = column.saturating_add(blocks);
                self.count_units(blocks)?;
            }
        }
        Ok(())
    }

    fn scan_of_several_components(&mut self, scanned: &[usize], band: Band) -> Result<(), Corrupt> {
        for mcu_row in 0..self.frame.mcu_rows {
            for mcu_column in 0..self.frame.mcu_columns {
                for position in scanned {
                    let layout = self.frame.components.get(*position).ok_or(Corrupt)?;
                    let (across, down) = (layout.blocks_across, layout.blocks_down);
                    let blocks_across = layout.stride / BLOCK_SIDE;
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
        }
        Ok(())
    }

    fn count_units(&mut self, units: usize) -> Result<(), Corrupt> {
        self.frame.state.units_left = self.frame.state.units_left.wrapping_sub(units);
        if self.frame.state.units_left == 0 {
            self.restart_where_due()?;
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
        let state = &self.frame.state;
        let component = state.components.get(position).ok_or(Corrupt)?;
        let read = first..first.saturating_add(count);
        let kept = self.kept.get_mut(position).ok_or(Corrupt)?;
        let mut blocks = kept.coefficients.get_mut(read.clone()).ok_or(Corrupt)?;
        let mut nonzero = kept.nonzero.get_mut(read).ok_or(Corrupt)?;
        if band.holds_the_first() {
            let table = state
                .dc_tables
                .get(component.dc_table % MOST_COMPONENTS)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?;
            let prediction = self.dc_predictions.get_mut(position).ok_or(Corrupt)?;
            for block in blocks {
                self.reader
                    .decode_dc(&mut self.cursor, table, prediction, block, band)?;
            }
            return Ok(());
        }
        loop {
            let left = self.reader.blocks_left_as_they_are(nonzero, band);
            let ([block, rest @ ..], [places, places_of_the_rest @ ..]) = (
                blocks.get_mut(left..).unwrap_or_default(),
                nonzero.get_mut(left..).unwrap_or_default(),
            ) else {
                return Ok(());
            };
            let table = state
                .ac_tables
                .get(component.ac_table)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?;
            self.reader
                .decode_ac(&mut self.cursor, table, block, places, band)?;
            blocks = rest;
            nonzero = places_of_the_rest;
        }
    }

    fn transform_the_blocks(&mut self, position: usize, mcu_row: usize) {
        let (Some(layout), Some(kept), Some(plane)) = (
            self.frame.components.get(position),
            self.kept.get(position),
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

pub(super) struct KeptBlocks {
    coefficients: Vec<CoefficientBlock>,
    nonzero: Vec<NonzeroPlaces>,
}

impl KeptBlocks {
    pub(super) const BYTES_OF_A_BLOCK: usize =
        size_of::<CoefficientBlock>() + size_of::<NonzeroPlaces>();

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
        &with_the_widest_vectors(Dequantised(block, quantisation)),
        nonzero.lie_in_the_first_four_rows(),
        nonzero.lie_in_the_first_four_columns(),
    )
}

struct Dequantised<'block>(&'block CoefficientBlock, &'block Block);

impl VectorWork for Dequantised<'_> {
    type Outcome = Block;

    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn done(self) -> Block {
        let mut values: Block = [0; BLOCK_SAMPLES];
        for ((value, coefficient), quantiser) in values.iter_mut().zip(self.0).zip(self.1) {
            *value = i32::from(*coefficient).wrapping_mul(*quantiser);
        }
        values
    }
}
