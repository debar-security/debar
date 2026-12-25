use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::module::ObjectWindow;
use crate::object::Object;

const DIGESTED_AT_ONCE: u64 = 64 * 1024;

pub fn crc_of(archive: &Object<'_>, window: ObjectWindow) -> Result<u32, InputError> {
    let mut crc = Crc::new();
    let mut piece = Vec::new();
    let mut at = window.offset;
    while at < window.end() {
        let length = window.end().saturating_sub(at).min(DIGESTED_AT_ONCE);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, length)?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        crc.update(&piece);
        at = at.saturating_add(length);
    }
    Ok(crc.sum())
}
