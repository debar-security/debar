use super::{
    COEFFICIENT_BYTES, DAMAGED_ROW_LEVEL, Decoding, FrameCoding, RowEnd, UNWRITTEN_ROW_LEVEL,
    next_marker,
};
use crate::jpeg_entropy::{BLOCK_SAMPLES, Band, Block, CoefficientBlock};
use crate::jpeg_huffman_tables::HuffmanTable;
use crate::jpeg_inverse_transform::{BLOCK_SIDE, samples_of};
use crate::jpeg_segments::{Corrupt, MOST_COMPONENTS, Marker};
use crate::picture_planes::{PicturePlanes, Plane};

const MOST_SCANS_DECODED: usize = 100;
const MASK_OF_A_TABLE_INDEX: usize = MOST_COMPONENTS - 1;
const BLOCK_BYTES: usize = BLOCK_SAMPLES * COEFFICIENT_BYTES;
const UNITS_LEFT_WITHOUT_RESTARTS: usize = usize::MAX;

pub(crate) enum Stopped<E> {
    Damaged,
    PlanesNotKept(E),
}

impl<E> From<Corrupt> for Stopped<E> {
    fn from(_: Corrupt) -> Self {
        Self::Damaged
    }
}

#[derive(PartialEq, Eq)]
enum SamplesDecoded {
    AsFarAsTheScansGo,
    EndedOnDamage,
}

impl<Emit: FnMut(&[u8])> Decoding<'_, Emit> {
    pub(super) fn every_scan_kept<E>(
        &mut self,
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
        let kept = self.planes_made(planes)?;
        match self.frame.coding {
            FrameCoding::OneScan => Ok(self.every_mcu_row()?),
            FrameCoding::Progressive => {
                self.progressive_scans(&kept, planes)?;
                self.emit_coefficients_kept(&kept, planes)
            }
            FrameCoding::ScanPerComponent => {
                match self.scans_per_component(&kept, planes)? {
                    SamplesDecoded::AsFarAsTheScansGo => self.emit_samples_kept(&kept, planes)?,
                    SamplesDecoded::EndedOnDamage => self.fill_the_rest(DAMAGED_ROW_LEVEL),
                }
                Ok(())
            }
        }
    }

    fn planes_made<E>(&self, planes: &mut impl PicturePlanes<E>) -> Result<Vec<Plane>, Stopped<E>> {
        let lengths: Vec<u64> = (0..self.frame.components.len())
            .map(|position| {
                offset_of(
                    self.kept_band_bytes(position)
                        .saturating_mul(self.frame.mcu_rows),
                )
            })
            .collect();
        planes.planes(&lengths).map_err(Stopped::PlanesNotKept)
    }

    fn kept_band_bytes(&self, position: usize) -> usize {
        self.frame.components.get(position).map_or(0, |layout| {
            layout
                .stride
                .saturating_mul(layout.rows)
                .saturating_mul(self.frame.coding.kept_bytes_per_sample())
        })
    }

    fn band_offset(&self, position: usize, mcu_row: usize) -> u64 {
        offset_of(self.kept_band_bytes(position).saturating_mul(mcu_row))
    }

    fn progressive_scans<E>(
        &mut self,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
        match self.progressive_scan(kept, planes) {
            Err(Stopped::Damaged) => return Ok(()),
            outcome => outcome?,
        }
        let Some(mut marker) = self.reader.marker.take() else {
            return Err(Stopped::Damaged);
        };
        let mut scans_seen = 1_usize;
        while marker != Marker::EndOfImage {
            match marker {
                Marker::StartOfScan => {
                    self.frame.state.read_segment(marker, &mut self.cursor)?;
                    match self.progressive_scan(kept, planes) {
                        Err(Stopped::Damaged) => return Ok(()),
                        outcome => outcome?,
                    }
                    let Some(next) = self.marker_met() else {
                        return Ok(());
                    };
                    marker = next;
                    scans_seen = scans_seen.saturating_add(1);
                    if scans_seen > MOST_SCANS_DECODED {
                        return Err(Stopped::Damaged);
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

    fn progressive_scan<E>(
        &mut self,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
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
            return Err(Stopped::Damaged);
        }
        let band = Band::of(
            scan.spectral_start,
            scan.spectral_end,
            scan.approximation_low,
        );
        let refining = scan.approximation_high != 0;
        let scanned = scan
            .order
            .get(..usize::from(scan.components))
            .ok_or(Corrupt)?;
        if let [position] = *scanned {
            if scan.spectral_end != 0 && scan.spectral_start == 0 {
                return Err(Stopped::Damaged);
            }
            if position >= self.frame.components.len() {
                return Err(Stopped::Damaged);
            }
            return self.component_scan(position, band, refining, kept, planes);
        }
        if scan.spectral_end != 0 {
            return Err(Stopped::Damaged);
        }
        if !scanned
            .iter()
            .all(|position| self.dc_table_of(*position).is_some())
        {
            return Err(Stopped::Damaged);
        }
        self.dc_scan(scanned, band, refining, kept, planes)
    }

    fn dc_table_of(&self, position: usize) -> Option<&HuffmanTable> {
        let state = &self.frame.state;
        let component = state.components.get(position)?;
        state.dc_tables.get(component.dc_table)?.as_ref()
    }

    fn component_scan<E>(
        &mut self,
        position: usize,
        band: Band,
        refining: bool,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
        let Some(layout) = self.frame.components.get(position) else {
            return Err(Stopped::Damaged);
        };
        let (columns, rows) = if (layout.blocks_across, layout.blocks_down) == (1, 1) {
            (self.frame.mcu_columns, self.frame.mcu_rows)
        } else {
            (
                self.frame.width.div_ceil(BLOCK_SIDE),
                self.frame.height.div_ceil(BLOCK_SIDE),
            )
        };
        let row_bytes = (layout.stride / BLOCK_SIDE).saturating_mul(BLOCK_BYTES);
        let plane = *kept.get(position).ok_or(Corrupt)?;
        let mut bands = std::mem::take(&mut self.coefficient_bands);
        let outcome = (|| {
            let row = bands
                .get_mut(position)
                .and_then(|band_bytes| band_bytes.get_mut(..row_bytes))
                .ok_or(Stopped::Damaged)?;
            for block_row in 0..rows {
                let at = offset_of(row_bytes.saturating_mul(block_row));
                planes
                    .read(plane, at, row)
                    .map_err(Stopped::PlanesNotKept)?;
                let decoded = self.component_row(position, columns, band, refining, row);
                planes
                    .write(plane, at, row)
                    .map_err(Stopped::PlanesNotKept)?;
                decoded?;
            }
            Ok(())
        })();
        self.coefficient_bands = bands;
        outcome
    }

    fn component_row(
        &mut self,
        position: usize,
        columns: usize,
        band: Band,
        refining: bool,
        row: &mut [u8],
    ) -> Result<(), Corrupt> {
        for column in 0..columns {
            if band.start != 0 && !refining && self.reader.eob_run > 0 {
                self.reader.eob_run = self.reader.eob_run.wrapping_sub(1);
            } else {
                let start = column.saturating_mul(BLOCK_BYTES);
                let bytes = row
                    .get_mut(start..start.saturating_add(BLOCK_BYTES))
                    .ok_or(Corrupt)?;
                let mut block = coefficients_of(bytes);
                let decoded = self.decode_component_block(position, band, refining, &mut block);
                keep_coefficients(&block, bytes);
                decoded?;
            }
            self.frame.state.units_left = self.frame.state.units_left.wrapping_sub(1);
            if self.frame.state.units_left == 0 {
                self.restart_where_due()?;
            }
        }
        Ok(())
    }

    fn decode_component_block(
        &mut self,
        position: usize,
        band: Band,
        refining: bool,
        block: &mut CoefficientBlock,
    ) -> Result<(), Corrupt> {
        let state = &self.frame.state;
        let component = state.components.get(position).ok_or(Corrupt)?;
        if band.start == 0 {
            let table = state
                .dc_tables
                .get(component.dc_table & MASK_OF_A_TABLE_INDEX)
                .and_then(Option::as_ref)
                .ok_or(Corrupt)?;
            let [dc, ..] = block;
            if refining {
                return self
                    .reader
                    .decode_dc_refinement(&mut self.cursor, dc, band.bit);
            }
            let prediction = self.dc_predictions.get_mut(position).ok_or(Corrupt)?;
            *dc = self
                .reader
                .decode_dc_first(&mut self.cursor, table, prediction, band.bit)?;
            return Ok(());
        }
        let table = state
            .ac_tables
            .get(component.ac_table)
            .and_then(Option::as_ref)
            .ok_or(Corrupt)?;
        if refining {
            self.reader
                .decode_ac_refinement(&mut self.cursor, table, block, band)
        } else {
            self.reader
                .decode_ac_first(&mut self.cursor, table, block, band)
        }
    }

    fn dc_scan<E>(
        &mut self,
        scanned: &[usize],
        band: Band,
        refining: bool,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
        let mut bands = std::mem::take(&mut self.coefficient_bands);
        let outcome = (|| {
            for mcu_row in 0..self.frame.mcu_rows {
                for position in scanned {
                    let at = self.band_offset(*position, mcu_row);
                    let plane = *kept.get(*position).ok_or(Stopped::Damaged)?;
                    let band_bytes = bands.get_mut(*position).ok_or(Stopped::Damaged)?;
                    planes
                        .read(plane, at, band_bytes)
                        .map_err(Stopped::PlanesNotKept)?;
                }
                let decoded = self.dc_row(scanned, band, refining, &mut bands);
                for position in scanned {
                    let at = self.band_offset(*position, mcu_row);
                    let plane = *kept.get(*position).ok_or(Stopped::Damaged)?;
                    let band_bytes = bands.get(*position).ok_or(Stopped::Damaged)?;
                    planes
                        .write(plane, at, band_bytes)
                        .map_err(Stopped::PlanesNotKept)?;
                }
                decoded?;
            }
            Ok(())
        })();
        self.coefficient_bands = bands;
        outcome
    }

    fn dc_row(
        &mut self,
        scanned: &[usize],
        band: Band,
        refining: bool,
        bands: &mut [Vec<u8>],
    ) -> Result<(), Corrupt> {
        for mcu_column in 0..self.frame.mcu_columns {
            for position in scanned {
                let layout = self.frame.components.get(*position).ok_or(Corrupt)?;
                let (across, down) = (layout.blocks_across, layout.blocks_down);
                let blocks_per_row = layout.stride / BLOCK_SIDE;
                let band_bytes = bands.get_mut(*position).ok_or(Corrupt)?;
                for block_row in 0..down {
                    for block_column in 0..across {
                        let index = block_row
                            .saturating_mul(blocks_per_row)
                            .saturating_add(mcu_column.saturating_mul(across))
                            .saturating_add(block_column);
                        let start = index.saturating_mul(BLOCK_BYTES);
                        let dc_bytes = band_bytes
                            .get_mut(start..start.saturating_add(COEFFICIENT_BYTES))
                            .ok_or(Corrupt)?;
                        let mut dc = i16::from_le_bytes([
                            dc_bytes.first().copied().unwrap_or(0),
                            dc_bytes.get(1).copied().unwrap_or(0),
                        ]);
                        let decoded =
                            self.decode_interleaved_dc(*position, band, refining, &mut dc);
                        dc_bytes.copy_from_slice(&dc.to_le_bytes());
                        decoded?;
                    }
                }
            }
            self.frame.state.units_left = self.frame.state.units_left.wrapping_sub(1);
            if self.frame.state.units_left == 0 {
                self.restart_where_due()?;
            }
        }
        Ok(())
    }

    fn decode_interleaved_dc(
        &mut self,
        position: usize,
        band: Band,
        refining: bool,
        dc: &mut i16,
    ) -> Result<(), Corrupt> {
        let state = &self.frame.state;
        let component = state.components.get(position).ok_or(Corrupt)?;
        let table = state
            .dc_tables
            .get(component.dc_table)
            .and_then(Option::as_ref)
            .ok_or(Corrupt)?;
        if refining {
            return self
                .reader
                .decode_dc_refinement(&mut self.cursor, dc, band.bit);
        }
        let prediction = self.dc_predictions.get_mut(position).ok_or(Corrupt)?;
        *dc = self
            .reader
            .decode_dc_first(&mut self.cursor, table, prediction, band.bit)?;
        Ok(())
    }

    fn emit_coefficients_kept<E>(
        &mut self,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
        let last = self.frame.mcu_rows.saturating_sub(1);
        for mcu_row in 0..self.frame.mcu_rows {
            for position in 0..self.frame.components.len() {
                let at = self.band_offset(position, mcu_row);
                let plane = *kept.get(position).ok_or(Stopped::Damaged)?;
                let band_bytes = self
                    .coefficient_bands
                    .get_mut(position)
                    .ok_or(Stopped::Damaged)?;
                planes
                    .read(plane, at, band_bytes)
                    .map_err(Stopped::PlanesNotKept)?;
                self.transform_band(position);
            }
            self.emit_mcu_row(mcu_row, mcu_row == last)?;
        }
        self.fill_the_rest(UNWRITTEN_ROW_LEVEL);
        Ok(())
    }

    fn transform_band(&mut self, position: usize) {
        let (Some(layout), Some(coefficients), Some(samples_plane)) = (
            self.frame.components.get(position),
            self.coefficient_bands.get(position),
            self.planes.get_mut(position),
        ) else {
            return;
        };
        let blocks_per_row = layout.stride / BLOCK_SIDE;
        for (index, block_bytes) in coefficients
            .as_chunks::<BLOCK_BYTES>()
            .0
            .iter()
            .take(blocks_per_row.saturating_mul(layout.blocks_down))
            .enumerate()
        {
            let mut block: Block = [0; BLOCK_SAMPLES];
            for ((slot, pair), quantiser) in block
                .iter_mut()
                .zip(block_bytes.as_chunks::<COEFFICIENT_BYTES>().0)
                .zip(&layout.quantisation)
            {
                *slot = i32::from(i16::from_le_bytes(*pair)).wrapping_mul(*quantiser);
            }
            let samples = samples_of(&block, BLOCK_SAMPLES);
            let column = index
                .checked_rem(blocks_per_row)
                .unwrap_or(0)
                .saturating_mul(BLOCK_SIDE);
            let first_row = index
                .checked_div(blocks_per_row)
                .unwrap_or(0)
                .saturating_mul(BLOCK_SIDE);
            for (row, block_samples) in samples.as_chunks::<BLOCK_SIDE>().0.iter().enumerate() {
                let start = first_row
                    .saturating_add(row)
                    .saturating_mul(layout.stride)
                    .saturating_add(column);
                if let Some(slot) = samples_plane.get_mut(start..start.saturating_add(BLOCK_SIDE)) {
                    slot.copy_from_slice(block_samples);
                }
            }
        }
    }

    fn scans_per_component<E>(
        &mut self,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<SamplesDecoded, Stopped<E>> {
        'scans: loop {
            for mcu_row in 0..self.frame.mcu_rows {
                if self.reader.overread {
                    break 'scans;
                }
                let scan = &self.frame.state.scan;
                let scanned: Vec<usize> = scan
                    .order
                    .iter()
                    .take(usize::from(scan.components))
                    .copied()
                    .collect();
                for position in &scanned {
                    let at = self.band_offset(*position, mcu_row);
                    let plane = *kept.get(*position).ok_or(Stopped::Damaged)?;
                    let band_samples = self.planes.get_mut(*position).ok_or(Stopped::Damaged)?;
                    planes
                        .read(plane, at, band_samples)
                        .map_err(Stopped::PlanesNotKept)?;
                }
                let end = self.decode_mcu_row()?;
                for position in &scanned {
                    let at = self.band_offset(*position, mcu_row);
                    let plane = *kept.get(*position).ok_or(Stopped::Damaged)?;
                    let band_samples = self.planes.get(*position).ok_or(Stopped::Damaged)?;
                    planes
                        .write(plane, at, band_samples)
                        .map_err(Stopped::PlanesNotKept)?;
                }
                match end {
                    RowEnd::Continue => {}
                    RowEnd::AnotherScan => continue 'scans,
                    RowEnd::Terminate => return Ok(SamplesDecoded::EndedOnDamage),
                }
            }
            break;
        }
        Ok(SamplesDecoded::AsFarAsTheScansGo)
    }

    fn emit_samples_kept<E>(
        &mut self,
        kept: &[Plane],
        planes: &mut impl PicturePlanes<E>,
    ) -> Result<(), Stopped<E>> {
        let last = self.frame.mcu_rows.saturating_sub(1);
        for mcu_row in 0..self.frame.mcu_rows {
            for position in 0..self.frame.components.len() {
                let at = self.band_offset(position, mcu_row);
                let plane = *kept.get(position).ok_or(Stopped::Damaged)?;
                let band_samples = self.planes.get_mut(position).ok_or(Stopped::Damaged)?;
                planes
                    .read(plane, at, band_samples)
                    .map_err(Stopped::PlanesNotKept)?;
            }
            self.emit_mcu_row(mcu_row, mcu_row == last)?;
        }
        self.fill_the_rest(UNWRITTEN_ROW_LEVEL);
        Ok(())
    }
}

fn coefficients_of(bytes: &[u8]) -> CoefficientBlock {
    let mut block: CoefficientBlock = [0; BLOCK_SAMPLES];
    for (slot, pair) in block
        .iter_mut()
        .zip(bytes.as_chunks::<COEFFICIENT_BYTES>().0)
    {
        *slot = i16::from_le_bytes(*pair);
    }
    block
}

fn keep_coefficients(block: &CoefficientBlock, bytes: &mut [u8]) {
    for (coefficient, pair) in block
        .iter()
        .zip(bytes.as_chunks_mut::<COEFFICIENT_BYTES>().0)
    {
        *pair = coefficient.to_le_bytes();
    }
}

fn offset_of(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
