use crate::jpeg_inverse_transform::BLOCK_SIDE;
use crate::jpeg_segments::DecoderState;

pub(super) struct ComponentBlocks {
    pub(super) across: usize,
    pub(super) down: usize,
    pub(super) in_a_row: usize,
}

pub(super) struct BlockGrid {
    pub(super) width: usize,
    pub(super) height: usize,
    pub(super) mcu_columns: usize,
    pub(super) mcu_rows: usize,
    pub(super) largest_across: usize,
    pub(super) largest_down: usize,
    pub(super) components: Vec<ComponentBlocks>,
}

impl BlockGrid {
    pub(super) fn of(state: &DecoderState) -> Option<Self> {
        let across = state
            .components
            .iter()
            .map(|component| usize::from(component.horizontal));
        let down = state
            .components
            .iter()
            .map(|component| usize::from(component.vertical));
        let (widest, tallest) = (across.max()?, down.max()?);
        let interleaved = (widest != 1 || tallest != 1) && state.components.len() != 1;
        let (largest_across, largest_down) = if interleaved {
            (widest, tallest)
        } else {
            (1, 1)
        };
        let width = usize::from(state.width);
        let height = usize::from(state.height);
        let mcu_columns = width.div_ceil(largest_across.checked_mul(BLOCK_SIDE)?);
        let mcu_rows = height.div_ceil(largest_down.checked_mul(BLOCK_SIDE)?);
        let components = state
            .components
            .iter()
            .map(|component| {
                let (across, down) = if interleaved {
                    (
                        usize::from(component.horizontal),
                        usize::from(component.vertical),
                    )
                } else {
                    (1, 1)
                };
                Some(ComponentBlocks {
                    across,
                    down,
                    in_a_row: across.checked_mul(mcu_columns)?,
                })
            })
            .collect::<Option<_>>()?;
        Some(Self {
            width,
            height,
            mcu_columns,
            mcu_rows,
            largest_across,
            largest_down,
            components,
        })
    }

    pub(super) fn blocks_of(&self, component: &ComponentBlocks) -> usize {
        component
            .in_a_row
            .saturating_mul(component.down)
            .saturating_mul(self.mcu_rows)
    }
}
