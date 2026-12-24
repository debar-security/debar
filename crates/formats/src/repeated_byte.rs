use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;

pub const BYTES_READ_AT_ONCE: usize = 4096;
pub const UNITS_FOR_A_PIECE: u64 = 64;

pub fn holds_more_than_one_byte_value(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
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
        let first = *value.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.first() != Some(&first) || !is_of_one_value(piece) {
            return Ok(true);
        }
        at = at.saturating_add(piece.length());
    }
    Ok(false)
}

pub fn is_of_one_value(piece: &[u8]) -> bool {
    let (_, behind_the_first) = piece.split_first().unwrap_or((&0, &[]));
    let before_the_last = piece.get(..behind_the_first.len()).unwrap_or_default();
    behind_the_first == before_the_last
}
