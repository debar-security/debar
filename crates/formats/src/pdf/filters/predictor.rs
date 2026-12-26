use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::pdf::filters::{Decoder, EndOfTheData, StageOutcome, step_full};

const ROW_HELD_TO_UNDO_THE_NEXT: u64 = 64 * 1024;
const NO_PREDICTION: u64 = 1;
const DIFFERENCES_BY_TIFF: u64 = 2;
const FIRST_OF_PNG: u64 = 10;
const LAST_OF_PNG: u64 = 15;
const BITS_OF_A_BYTE: u64 = 8;
const LEFT: u8 = 1;
const UP: u8 = 2;
const AVERAGE: u8 = 3;
const NEAREST: u8 = 4;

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
    work: WorkMeter,
}

impl Predictor {
    pub fn undoing(prediction: Prediction, work: &WorkMeter) -> Self {
        let row_bytes = prediction.row_bytes().unwrap_or(1);
        Self {
            pixel_bytes: prediction.pixel_bytes(),
            row_bytes,
            each_row_names_its_own: prediction.predictor >= FIRST_OF_PNG,
            above: vec![0; row_bytes],
            finished: None,
            work: work.clone(),
        }
    }

    fn undo(&mut self, kind: u8, row: &[u8], output: &mut Vec<u8>) {
        let row_from = output.len();
        output.extend_from_slice(row);
        let made = output.get_mut(row_from..).unwrap_or_default();
        match kind {
            UP => {
                for (byte, up) in made.iter_mut().zip(&self.above) {
                    *byte = byte.wrapping_add(*up);
                }
            }
            LEFT | AVERAGE | NEAREST => self.undo_from_the_left(kind, made),
            _ => {}
        }
        if let Some(held) = self.above.get_mut(..made.len()) {
            held.copy_from_slice(made);
        }
    }

    fn undo_from_the_left(&self, kind: u8, made: &mut [u8]) {
        for position in 0..made.len() {
            let left_at = position.checked_sub(self.pixel_bytes);
            let left = left_at.and_then(|at| made.get(at)).copied().unwrap_or(0);
            let up = self.above.get(position).copied().unwrap_or(0);
            let up_left = left_at
                .and_then(|at| self.above.get(at))
                .copied()
                .unwrap_or(0);
            let predicted = match kind {
                AVERAGE => left.midpoint(up),
                NEAREST => nearest_of(left, up, up_left),
                _ => left,
            };
            if let Some(byte) = made.get_mut(position) {
                *byte = byte.wrapping_add(predicted);
            }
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

struct Undone {
    rows: usize,
    consumed: usize,
}

impl Predictor {
    fn rows_undone(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> Undone {
        let named = usize::from(self.each_row_names_its_own);
        let wanted = self.row_bytes.saturating_add(named);
        let mut undone = Undone {
            rows: 0,
            consumed: 0,
        };
        while !step_full(output) {
            let left = input.get(undone.consumed..).unwrap_or_default();
            if left.len() < wanted && !last {
                break;
            }
            if left.is_empty() {
                self.finished = Some(StageOutcome::Decoded);
                break;
            }
            let stored = left.get(..wanted).unwrap_or(left);
            let kind = if self.each_row_names_its_own {
                stored.first().copied().unwrap_or(0)
            } else {
                LEFT
            };
            self.undo(kind, stored.get(named..).unwrap_or_default(), output);
            undone.rows = undone.rows.saturating_add(1);
            undone.consumed = undone.consumed.saturating_add(stored.len());
        }
        undone
    }
}

impl Decoder for Predictor {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        let undone = self.rows_undone(input, last, output);
        self.work
            .charge_setup_within_the_budget(SetupWork::PredictionsUndone {
                rows: undone.rows,
                bytes: undone.consumed,
            })?;
        Ok(undone.consumed)
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished
    }

    fn ends(&self) -> EndOfTheData {
        EndOfTheData::WhereTheInputEnds
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn undone(prediction: Prediction, stored: &[u8]) -> Vec<u8> {
        let mut predictor = Predictor::undoing(prediction, &WorkMeter::unlimited());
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
