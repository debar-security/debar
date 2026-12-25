use crate::jpeg_inverse_transform::{BLOCK_SIDE, Samples};
use crate::luma_as_grey::Extremes;

pub(super) struct SamplePlane {
    samples: Vec<u8>,
    stride: usize,
    blocks_across: usize,
    extremes: Vec<Extremes>,
}

impl SamplePlane {
    pub(super) fn dark(stride: usize, rows: usize) -> Self {
        let blocks_across = stride / BLOCK_SIDE;
        let blocks = blocks_across.saturating_mul(rows / BLOCK_SIDE);
        Self {
            samples: vec![0; stride.saturating_mul(rows)],
            stride,
            blocks_across,
            extremes: vec![Extremes::only(0); blocks],
        }
    }

    pub(super) const fn held_bytes(stride: usize, rows: usize) -> usize {
        let samples = stride.saturating_mul(rows);
        samples.saturating_add((samples / 64).saturating_mul(size_of::<Extremes>()))
    }

    pub(super) fn place(&mut self, block_row: usize, block_column: usize, block: &Samples) {
        let index = block_row
            .saturating_mul(self.blocks_across)
            .saturating_add(block_column);
        let start = block_row
            .saturating_mul(BLOCK_SIDE)
            .saturating_mul(self.stride)
            .saturating_add(block_column.saturating_mul(BLOCK_SIDE));
        let mut below = self.samples.get_mut(start..).unwrap_or_default();
        let mut place_a_row = |samples: &[u8; BLOCK_SIDE]| {
            if let Some(row) = below.first_chunk_mut::<BLOCK_SIDE>() {
                *row = *samples;
            }
            below = std::mem::take(&mut below)
                .get_mut(self.stride..)
                .unwrap_or_default();
        };
        let extremes = match block {
            Samples::Flat(level) => {
                for _ in 0..BLOCK_SIDE {
                    place_a_row(&[*level; BLOCK_SIDE]);
                }
                Extremes::only(*level)
            }
            Samples::Varied(samples) => {
                for row in samples.as_chunks::<BLOCK_SIDE>().0 {
                    place_a_row(row);
                }
                Extremes::of(samples)
            }
        };
        if let Some(slot) = self.extremes.get_mut(index) {
            *slot = extremes;
        }
    }

    pub(super) fn row(&self, row: usize) -> &[u8] {
        let start = row.saturating_mul(self.stride);
        self.samples
            .get(start..start.saturating_add(self.stride))
            .unwrap_or_default()
    }

    pub(super) fn last_rows(&self, rows: usize) -> &[u8] {
        let length = rows.saturating_mul(self.stride);
        self.samples
            .get(self.samples.len().saturating_sub(length)..)
            .unwrap_or_default()
    }

    pub(super) fn extremes_of_unit_columns(&self, blocks_in_a_unit: usize, units: &mut [Extremes]) {
        units.fill(Extremes::NONE);
        for blocks in self.extremes.chunks_exact(self.blocks_across.max(1)) {
            for (unit, blocks) in units
                .iter_mut()
                .zip(blocks.chunks_exact(blocks_in_a_unit.max(1)))
            {
                *unit = blocks
                    .iter()
                    .fold(*unit, |unit, block| unit.joined_with(*block));
            }
        }
    }
}
