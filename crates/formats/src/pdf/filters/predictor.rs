use debar_platform::input::InputError;

use crate::pdf::filters::{Decoder, StageOutcome, step_full};

const ROW_HELD_TO_UNDO_THE_NEXT: u64 = 64 * 1024;
const NO_PREDICTION: u64 = 1;
const DIFFERENCES_BY_TIFF: u64 = 2;
const FIRST_OF_PNG: u64 = 10;
const LAST_OF_PNG: u64 = 15;
const BITS_OF_A_BYTE: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prediction {
    pub predictor: u64,
    pub colours: u64,
    pub bits_per_component: u64,
    pub columns: u64,
}

impl Default for Prediction {
    fn default() -> Self {
        Self {
            predictor: NO_PREDICTION,
            colours: 1,
            bits_per_component: BITS_OF_A_BYTE,
            columns: 1,
        }
    }
}

impl Prediction {
    pub const fn changes_the_data(&self) -> bool {
        self.predictor > NO_PREDICTION
    }

    pub fn can_be_undone(&self) -> bool {
        let known = match self.predictor {
            0 | NO_PREDICTION => return true,
            DIFFERENCES_BY_TIFF => self.bits_per_component == BITS_OF_A_BYTE,
            FIRST_OF_PNG..=LAST_OF_PNG => true,
            _ => false,
        };
        known && self.row_bytes().is_some()
    }

    fn bits_per_pixel(&self) -> Option<u64> {
        self.colours.checked_mul(self.bits_per_component)
    }

    fn row_bytes(&self) -> Option<usize> {
        let bytes = self
            .bits_per_pixel()?
            .checked_mul(self.columns)?
            .div_ceil(BITS_OF_A_BYTE);
        (1..=ROW_HELD_TO_UNDO_THE_NEXT)
            .contains(&bytes)
            .then(|| usize::try_from(bytes).ok())?
    }

    fn pixel_bytes(&self) -> usize {
        self.bits_per_pixel()
            .map(|bits| bits.div_ceil(BITS_OF_A_BYTE))
            .and_then(|bytes| usize::try_from(bytes).ok())
            .unwrap_or(1)
    }
}

pub struct Predictor {
    pixel_bytes: usize,
    row_bytes: usize,
    each_row_names_its_own: bool,
    above: Vec<u8>,
    finished: Option<StageOutcome>,
}

impl Predictor {
    pub fn undoing(prediction: Prediction) -> Self {
        let row_bytes = prediction.row_bytes().unwrap_or(1);
        Self {
            pixel_bytes: prediction.pixel_bytes(),
            row_bytes,
            each_row_names_its_own: prediction.predictor >= FIRST_OF_PNG,
            above: vec![0; row_bytes],
            finished: None,
        }
    }

    fn undo(&mut self, kind: u8, row: &[u8], output: &mut Vec<u8>) {
        let row_from = output.len();
        for (position, byte) in row.iter().enumerate() {
            let left_at = position.checked_sub(self.pixel_bytes);
            let left = left_at
                .and_then(|at| output.get(row_from.saturating_add(at)))
                .copied()
                .unwrap_or(0);
            let up = self.above.get(position).copied().unwrap_or(0);
            let up_left = left_at
                .and_then(|at| self.above.get(at))
                .copied()
                .unwrap_or(0);
            let predicted = match kind {
                1 => left,
                2 => up,
                3 => left.midpoint(up),
                4 => nearest_of(left, up, up_left),
                _ => 0,
            };
            output.push(byte.wrapping_add(predicted));
        }
        for (held, made) in self
            .above
            .iter_mut()
            .zip(output.get(row_from..).unwrap_or_default())
        {
            *held = *made;
        }
    }
}

fn nearest_of(left: u8, up: u8, up_left: u8) -> u8 {
    let estimate = i16::from(left)
        .saturating_add(i16::from(up))
        .saturating_sub(i16::from(up_left));
    let distance = |value: u8| estimate.abs_diff(i16::from(value));
    if distance(left) <= distance(up) && distance(left) <= distance(up_left) {
        left
    } else if distance(up) <= distance(up_left) {
        up
    } else {
        up_left
    }
}

impl Decoder for Predictor {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        let named = usize::from(self.each_row_names_its_own);
        let mut at = 0usize;
        while !step_full(output) {
            let left = input.get(at..).unwrap_or_default();
            let wanted = self.row_bytes.saturating_add(named);
            if left.len() < wanted && !last {
                return Ok(at);
            }
            if left.is_empty() {
                self.finished = Some(StageOutcome::Decoded);
                return Ok(at);
            }
            let stored = left.get(..wanted).unwrap_or(left);
            let kind = if self.each_row_names_its_own {
                stored.first().copied().unwrap_or(0)
            } else {
                1
            };
            self.undo(kind, stored.get(named..).unwrap_or_default(), output);
            at = at.saturating_add(stored.len());
        }
        Ok(at)
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn undone(prediction: Prediction, stored: &[u8]) -> Vec<u8> {
        let mut predictor = Predictor::undoing(prediction);
        let mut output = Vec::new();
        assert_eq!(
            predictor.decode(stored, true, &mut output).unwrap(),
            stored.len()
        );
        output
    }

    #[test]
    fn each_kind_of_row_is_undone_from_its_left_and_the_row_above() {
        let prediction = Prediction {
            predictor: 15,
            columns: 4,
            ..Prediction::default()
        };
        let rows = [
            &[0, 1, 2, 3, 4][..],
            &[1, 5, 1, 1, 1],
            &[2, 1, 1, 1, 1],
            &[3, 7, 4, 4, 4],
            &[4, 1, 1, 1, 1],
            &[0, 9, 9],
        ]
        .concat();
        assert_eq!(
            undone(prediction, &rows),
            [
                1, 2, 3, 4, 5, 6, 7, 8, 6, 7, 8, 9, 10, 12, 14, 15, 11, 13, 15, 16, 9, 9
            ]
        );
    }

    #[test]
    fn differences_run_along_each_row_by_colour() {
        let prediction = Prediction {
            predictor: 2,
            colours: 2,
            columns: 2,
            ..Prediction::default()
        };
        assert_eq!(
            undone(prediction, &[1, 10, 1, 10, 5, 50, 1, 1]),
            [1, 10, 2, 20, 5, 50, 6, 51]
        );
    }

    #[test]
    fn a_prediction_without_a_row_to_hold_cannot_be_undone() {
        for (predictor, columns, undone) in [
            (1, 0, true),
            (12, 8, true),
            (12, 0, false),
            (12, u64::MAX, false),
            (7, 8, false),
        ] {
            let prediction = Prediction {
                predictor,
                columns,
                ..Prediction::default()
            };
            assert_eq!(prediction.can_be_undone(), undone, "{predictor} {columns}");
        }
    }
}
