use debar_platform::input::{InputError, ObjectBytes as _};

use crate::module::ObjectWindow;
use crate::object::Object;

const BYTES_READ_AT_ONCE: usize = 4096;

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
        object.read_at(at, piece)?;
        let first = *value.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.iter().any(|byte| *byte != first) {
            return Ok(true);
        }
        at = at.saturating_add(piece.length());
    }
    Ok(false)
}
