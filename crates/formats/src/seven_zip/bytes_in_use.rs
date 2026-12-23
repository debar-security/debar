use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::seven_zip::opening::{START_HEADER_BYTES, StartHeader, next_header, start_header};

const ROMVAULT_MARK: [u8; 11] = *b"RomVault7Z0";
const ROMVAULT_RECORD_BYTES: u64 = 32;

pub fn bytes_in_use(
    archive: &Object<'_>,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some(next) = next_header(archive)? else {
        return Ok(BytesInUse::Stated);
    };
    let Some(header) = next.within(archive) else {
        return Ok(BytesInUse::Stated);
    };
    if start_header(archive)? == StartHeader::Fails && !next.check_holds_over(archive, header)? {
        return Ok(BytesInUse::Stated);
    }
    let end = start_of_a_romvault_record_before(archive, header)?.unwrap_or(header.offset);
    each(ObjectWindow {
        offset: START_HEADER_BYTES,
        length: end.saturating_sub(START_HEADER_BYTES),
    });
    Ok(BytesInUse::Stated)
}

fn start_of_a_romvault_record_before(
    archive: &Object<'_>,
    header: ObjectWindow,
) -> Result<Option<u64>, InputError> {
    let mut mark = [0u8; ROMVAULT_MARK.len()];
    let Some(start) = header
        .offset
        .checked_sub(ROMVAULT_RECORD_BYTES)
        .filter(|start| *start >= START_HEADER_BYTES)
    else {
        return Ok(None);
    };
    archive.read_at(start, &mut mark)?;
    Ok((mark == ROMVAULT_MARK).then_some(start))
}
