use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::object::Object;

const ARJ_MARK: [u8; 2] = [0x60, 0xea];
const LARGEST_BASIC_HEADER: u64 = 2600;
const MARK_AND_SIZE_BYTES: u64 = 4;
const CHECK_BYTES: u64 = 4;

pub fn starts_with_an_arj_main_header(from: &Object<'_>) -> Result<bool, InputError> {
    let mut mark_and_size = [0u8; 4];
    if from.length() < MARK_AND_SIZE_BYTES {
        return Ok(false);
    }
    from.read_at(0, &mut mark_and_size)?;
    let [first, second, low, high] = mark_and_size;
    if [first, second] != ARJ_MARK {
        return Ok(false);
    }
    let header_size = u64::from(u16::from_le_bytes([low, high]));
    if header_size == 0 || header_size > LARGEST_BASIC_HEADER {
        return Ok(false);
    }
    let checked_length = header_size.saturating_add(CHECK_BYTES);
    if from.length().saturating_sub(MARK_AND_SIZE_BYTES) < checked_length {
        return Ok(false);
    }
    let mut header_and_check = vec![0u8; usize::try_from(checked_length).unwrap_or(0)];
    from.read_at(MARK_AND_SIZE_BYTES, &mut header_and_check)?;
    let (header, check) = header_and_check.split_at(header_and_check.len().saturating_sub(4));
    let Ok(check) = <[u8; 4]>::try_from(check) else {
        return Ok(false);
    };
    let mut crc = Crc::new();
    crc.update(header);
    Ok(crc.sum() == u32::from_le_bytes(check))
}
