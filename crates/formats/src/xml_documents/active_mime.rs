use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::deflate_decoder::DeflateDecoder;
use crate::module::ModuleError;
use crate::object::Object;
use crate::xml_documents::inflating::{Inflating, InflatingEnd};

const SIGNATURE: &[u8; 10] = b"ActiveMime";
const USUAL_STARTS: [u64; 2] = [0x32, 0x22a];
const START_SOUGHT_WITHIN: u64 = 4 * 1024;
const READ_AT_ONCE: u64 = 16 * 1024;
const BYTES_SOUGHT_FOR_A_UNIT: u64 = 16;

pub fn is_active_mime(object: &Object<'_>) -> Result<bool, InputError> {
    let mut start = [0u8; SIGNATURE.len()];
    if object.length() < start.length() {
        return Ok(false);
    }
    object.read_at(0, &mut start)?;
    Ok(start == *SIGNATURE)
}

pub fn unpack_into(
    object: &Object<'_>,
    most_written: Option<u64>,
    production: &mut dyn Production,
) -> Result<Option<InflatingEnd>, ModuleError> {
    let Some(start) = start_of_the_stream(object)? else {
        return Ok(None);
    };
    let mut inflating = Inflating::new(
        DeflateDecoder::zlib(object.work()),
        most_written,
        production,
        object.work(),
    );
    let mut piece = Vec::new();
    let mut at = start;
    while at < object.length() {
        let length = object.length().saturating_sub(at).min(READ_AT_ONCE);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        inflating.read(&piece)?;
        at = at.saturating_add(length);
    }
    inflating.finish().map(Some)
}

fn start_of_the_stream(object: &Object<'_>) -> Result<Option<u64>, InputError> {
    let length = object.length().min(START_SOUGHT_WITHIN);
    object
        .work()
        .charge_within_the_budget(length.div_ceil(BYTES_SOUGHT_FOR_A_UNIT))?;
    let mut header = vec![0u8; usize::try_from(length).unwrap_or(0)];
    object.read_at(0, &mut header)?;
    let starts_at = |at: u64| {
        usize::try_from(at)
            .ok()
            .and_then(|at| header.get(at..at.checked_add(2)?))
            .is_some_and(starts_a_zlib_stream)
    };
    if let Some(usual) = USUAL_STARTS.into_iter().find(|start| starts_at(*start)) {
        return Ok(Some(usual));
    }
    Ok((SIGNATURE.length()..length).find(|at| starts_at(*at)))
}

fn starts_a_zlib_stream(bytes: &[u8]) -> bool {
    let [method, flags] = *bytes else {
        return false;
    };
    method & 0x0f == 8
        && method >> 4 <= 7
        && flags & 0x20 == 0
        && u16::from_be_bytes([method, flags]).is_multiple_of(31)
}
