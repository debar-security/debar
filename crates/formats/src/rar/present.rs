use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

pub fn bytes_present(object: &Object<'_>, at: u64, wanted: u64) -> Result<Vec<u8>, InputError> {
    let present = object.length().saturating_sub(at).min(wanted);
    let mut bytes = vec![0u8; usize::try_from(present).unwrap_or(0)];
    if !bytes.is_empty() {
        object.read_at(at, &mut bytes)?;
    }
    Ok(bytes)
}

const PIECE: u64 = 64 * 1024;

pub fn each_piece_present(
    object: &Object<'_>,
    at: u64,
    wanted: u64,
    each: &mut dyn FnMut(&[u8]) -> Result<(), InputError>,
) -> Result<(), InputError> {
    let end = at.saturating_add(object.length().saturating_sub(at).min(wanted));
    let mut piece_at = at;
    while piece_at < end {
        let piece = bytes_present(object, piece_at, PIECE.min(end.saturating_sub(piece_at)))?;
        each(&piece)?;
        piece_at = piece_at.saturating_add(PIECE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn nothing_is_read_from_past_the_end() {
        let object = Object::held(b"Rar!".to_vec(), WorkMeter::unlimited());
        assert_eq!(bytes_present(&object, 7, 10).unwrap(), b"");
        assert_eq!(bytes_present(&object, 2, 10).unwrap(), b"r!");
    }
}
