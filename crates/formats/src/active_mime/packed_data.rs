use debar_platform::input::ObjectBytes;

use crate::byte_store::Production;
use crate::deflate_decoder::DeflateDecoder;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::unpacking::{Unpacking, UnpackingEnd};

const READ_AT_ONCE: u64 = 16 * 1024;

pub struct PackedData {
    pub lies: ObjectWindow,
    pub ended: UnpackingEnd,
}

pub fn unpack_into(
    file: &Object<'_>,
    start: u64,
    most_written: Option<u64>,
    production: &mut dyn Production,
) -> Result<PackedData, ModuleError> {
    let mut inflating = Unpacking::new(
        DeflateDecoder::zlib(file.work()),
        most_written,
        production,
        file.work(),
    );
    let mut piece = Vec::new();
    let mut at = start;
    while at < file.length() && !inflating.has_ended() {
        let length = file.length().saturating_sub(at).min(READ_AT_ONCE);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        file.read_at(at, &mut piece)?;
        inflating.read(&piece)?;
        at = at.saturating_add(length);
    }
    let end = at.saturating_sub(inflating.input_after_the_end);
    Ok(PackedData {
        lies: ObjectWindow {
            offset: start,
            length: end.saturating_sub(start),
        },
        ended: inflating.finish()?,
    })
}
