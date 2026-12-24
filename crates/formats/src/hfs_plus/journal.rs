use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::{big_endian_u32, big_endian_u64};
use crate::hfs_plus::volume::Volume;
use crate::object::Object;

const INFORMATION_BYTES: usize = 52;
const JOURNAL_AT: usize = 36;
const LIES_IN_THE_VOLUME: u32 = 1;
const HEADER_BYTES: usize = 24;
const MARK: u32 = 0x4a4e_4c78;
const STARTS_AT: usize = 8;
const ENDS_AT: usize = 16;

pub fn waits_to_be_replayed(object: &Object<'_>, volume: &Volume) -> Result<bool, InputError> {
    let Some(block) = volume.journal_block else {
        return Ok(false);
    };
    let at = u64::from(block).saturating_mul(u64::from(volume.block_size));
    let Some(information) = bytes_at::<INFORMATION_BYTES>(object, at)? else {
        return Ok(false);
    };
    let flags = big_endian_u32(&information, 0);
    if flags & LIES_IN_THE_VOLUME == 0 {
        return Ok(false);
    }
    let Some(header) = bytes_at::<HEADER_BYTES>(object, big_endian_u64(&information, JOURNAL_AT))?
    else {
        return Ok(false);
    };
    let is_marked = [
        big_endian_u32(&header, 0),
        big_endian_u32(&header, 0).swap_bytes(),
    ]
    .contains(&MARK);
    Ok(is_marked && big_endian_u64(&header, STARTS_AT) != big_endian_u64(&header, ENDS_AT))
}

fn bytes_at<const BYTES: usize>(
    object: &Object<'_>,
    at: u64,
) -> Result<Option<[u8; BYTES]>, InputError> {
    let mut bytes = [0u8; BYTES];
    if at.saturating_add(bytes.length()) > object.length() {
        return Ok(None);
    }
    object.read_at(at, &mut bytes)?;
    Ok(Some(bytes))
}
