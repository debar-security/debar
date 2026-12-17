use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ModuleError;
use crate::object::Object;

pub fn bytes_present(object: &Object<'_>, at: u64, wanted: u64) -> Result<Vec<u8>, ModuleError> {
    let present = object.length().saturating_sub(at).min(wanted);
    let mut bytes = vec![0u8; usize::try_from(present).unwrap_or(0)];
    if !bytes.is_empty() {
        object.read_at(at, &mut bytes)?;
    }
    Ok(bytes)
}

const CRC_PIECE: u64 = 64 * 1024;

pub fn crc32_of_present(object: &Object<'_>, at: u64, wanted: u64) -> Result<u32, ModuleError> {
    crc32_of_pieces(object, at, wanted, |_| Ok(()))
}

pub fn crc32_of_present_charged_as_digested(
    object: &Object<'_>,
    at: u64,
    wanted: u64,
) -> Result<u32, ModuleError> {
    let work = object.work();
    crc32_of_pieces(object, at, wanted, |piece| {
        work.charge_bytes_within_the_budget(ByteWork::Digested, piece)
    })
}

fn crc32_of_pieces(
    object: &Object<'_>,
    at: u64,
    wanted: u64,
    charge_a_piece: impl Fn(u64) -> Result<(), InputError>,
) -> Result<u32, ModuleError> {
    let mut crc = flate2::Crc::new();
    let end = at.saturating_add(object.length().saturating_sub(at).min(wanted));
    let mut piece_at = at;
    while piece_at < end {
        let piece = bytes_present(
            object,
            piece_at,
            CRC_PIECE.min(end.saturating_sub(piece_at)),
        )?;
        charge_a_piece(u64::try_from(piece.len()).unwrap_or(u64::MAX))?;
        crc.update(&piece);
        piece_at = piece_at.saturating_add(CRC_PIECE);
    }
    Ok(crc.sum())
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
