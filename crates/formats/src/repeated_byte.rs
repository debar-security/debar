use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;

pub const BYTES_READ_AT_ONCE: usize = 4096;
pub const UNITS_FOR_A_PIECE: u64 = 64;
pub const FEWEST_BYTES_OF_PADDING: u64 = 16;

#[derive(Debug, Clone, Copy)]
pub struct FirstRun {
    pub value: u8,
    pub ends_at: u64,
}

pub fn holds_more_than_one_byte_value(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    Ok(first_run_before_another_value(object, window)?.is_some())
}

pub fn first_run_before_another_value(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<Option<FirstRun>, InputError> {
    let mut piece = vec![0u8; BYTES_READ_AT_ONCE];
    let mut at = window.offset;
    let mut value = None;
    while at < window.end() {
        let length = usize::try_from(window.end().saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(BYTES_READ_AT_ONCE);
        let piece = piece.get_mut(..length).unwrap_or_default();
        object.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        object.read_at(at, piece)?;
        let value = *value.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.first() != Some(&value) || !is_of_one_value(piece) {
            object.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
            let run = piece.iter().take_while(|byte| **byte == value).count();
            return Ok(Some(FirstRun {
                value,
                ends_at: at.saturating_add(u64::try_from(run).unwrap_or(u64::MAX)),
            }));
        }
        at = at.saturating_add(piece.length());
    }
    Ok(None)
}

pub fn is_of_one_value(piece: &[u8]) -> bool {
    let (_, behind_the_first) = piece.split_first().unwrap_or((&0, &[]));
    let before_the_last = piece.get(..behind_the_first.len()).unwrap_or_default();
    behind_the_first == before_the_last
}
